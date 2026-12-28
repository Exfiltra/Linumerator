# T-12 — Container runtime privilege escalation

ATT&CK: TA0004. Package: `checks/pkg/docker`.

Covers privilege escalation and container escape through container runtime
sockets, `docker` group membership, and privileged containers. Despite the file
name, it is not limited to Docker: Podman, containerd (including k3s), CRI-O and
cri-dockerd are checked too.

## What it looks for

1. **Rootful daemon sockets.** For each runtime in `rootRuntimes` every candidate
   socket path is stat'ed with `t.Stat` and used only if it is a Unix socket
   (`os.ModeSocket`). Each is resolved with `filepath.EvalSymlinks` and reported
   once (`seenReal`), so the usual `/var/run -> /run` symlink does not produce two
   findings. A socket writable by a non-root audience (`t.Writable`, membership-
   and read-only-mount-aware) is reported; the stock `0660 root:<group>` socket is
   not reported by this branch — for Docker its group members are reported by
   step 3 instead. **The socket owner decides who is gained:** the daemon owns its
   own listening socket, so a socket owned by a non-zero UID belongs to a *rootless*
   daemon (rootless Docker/Podman pointed at this path). Such a socket escalates to
   that owner (`t.WritableFor` with the owner as victim), **HIGH**, not root — a
   rootful daemon's socket is owned by root and gives root. The runtimes and their
   socket paths:
   - **Docker** — `/var/run/docker.sock`, `/run/docker.sock`
   - **Podman** (rootful API) — `/run/podman/podman.sock`, `/var/run/podman/podman.sock`
   - **containerd** — `/run/containerd/containerd.sock`, `/var/run/containerd/containerd.sock`, `/run/k3s/containerd/containerd.sock`
   - **CRI-O** — `/run/crio/crio.sock`, `/var/run/crio/crio.sock`
   - **cri-dockerd** — `/run/cri-dockerd.sock`, `/var/run/cri-dockerd.sock`

   Each prints a runtime-specific abuse command (`docker run`, `podman --url`,
   `ctr -a`, `crictl --runtime-endpoint`).

   **Stale sockets are skipped (`socketStale`).** A socket file left behind by a
   daemon that is no longer running grants nothing, whatever its mode. This
   happens with a stopped socket unit (CentOS Stream 10 ships a stale
   `/run/podman/podman.sock` with `podman.socket` inactive), a crash, or Docker
   live-restore after `systemctl stop docker`. A socket listed as listening
   (`SO_ACCEPTCON`) in `/proc/net/unix` is live, and is never connected to; this
   also covers a systemd socket unit listening for the daemon. Otherwise a bare
   `connect(2)` is made: no bytes are sent and the connection is closed at once.
   Only `ECONNREFUSED`, which the kernel returns when nothing is bound to the
   socket inode, counts as stale. Success, `EACCES` or a timeout keep the
   finding. The check applies to every socket finding: the rootful, non-root-owner
   and mounted-socket findings of steps 1 and 4, the rootless Podman sockets of
   step 2, and the socket test of step 3.

2. **Rootless Podman sockets.** `/run/user/<uid>/podman/podman.sock` is checked
   per `/run/user/<uid>` entry (`scanRootlessPodman`). Connecting grants the
   socket **owner's** UID, not root — so the finding escalates to that user
   (`t.WritableFor` with the owner as victim), which is user-to-user when the
   owner is unprivileged and root only when the owner is uid 0. The default
   `0700 /run/user/<uid>` blocks cross-user traversal, so `probe.Reach` keeps the
   stock layout quiet.

3. **docker group members.** Gated by `dockerInstalled` (socket, `docker`/`dockerd`
   binary or `daemon.json`) **and** by `dockerGroupReachesDaemon`, so group
   membership is reported only when it actually reaches a rootful daemon:
   - If a live (not stale) Docker socket exists, it must be owned by group `docker` and be
     group-writable, and `/etc/docker/daemon.json` must not hand the socket to a
     different `"group"`. A socket group other than `docker` means docker-group
     members cannot connect.
   - If no socket exists, or only a stale one (daemon stopped), the daemon must be set to start on its
     own: `docker.socket` or `docker.service` enabled under
     `/etc/systemd/system/*.wants/`, or a SysV `S*docker` link in `/etc/rc?.d`.
   - A docker binary alone — rootless Docker, or the daemon disabled — grants
     nothing and is **not** reported.

   Every qualifying account in the `docker` group — explicit members plus accounts
   whose primary GID is `docker` — except uid 0 (`t.UnprivilegedMembers("docker")`)
   is reported, one finding per account. If `/etc/docker/daemon.json` contains
   `userns-remap` **and**
   `/etc/subuid` is non-empty (`remapped`), the evidence gains
   ` (userns-remap is set, but a daemon client can disable it per container)`; the
   setting annotates but never clears the finding, because any client that reaches
   the daemon can start a container with `--userns=host`.

4. **Container escape (only when the scan runs inside a container).**
   `inContainer` detects a container via `/.dockerenv`, `/run/.containerenv`,
   `container=` in `/proc/1/environ`, or a container marker in `/proc/1/cgroup`,
   and returns a short runtime label. Two confirmed escape paths are then reported:
   - **Mounted host runtime socket.** A root-owned runtime socket bind-mounted in
     from the host is a container-root → host-root escape whatever its mode, so
     inside a container it is reported as exactly **one** finding, "host <runtime>
     socket is mounted inside this <kind> container". This is decided *before* the
     generic writable-socket rule of step 1: the host's stock `0660 root:docker`
     socket appears in the container with a GID that has no name there (e.g.
     `0660 root:129`), which the generic rule would otherwise report as "members
     of group gid 129 -> root" and miss the escape. Any non-root writers that
     `t.Writable` finds are folded into the actor ("container root and members of
     group gid 129"); otherwise the actor is "container root". Verified live on
     Docker 18.09: container root, and a `--user 65534 --group-add 129` process,
     both get `200 OK` from the host daemon's `/version` through the mount, and
     a `:ro` bind mount does not stop `connect(2)`. It is reported only when
     container UID 0 is host UID 0 (`mapsHostRoot`). In a rootless or
     user-namespaced container, a socket owned by the mapped host UID also appears
     root-owned. For example, uid 1001's rootless `podman system service` socket,
     mounted into uid 1001's rootless container with `uid_map` `0 1001 1`, shows
     as `0600 0:0`, but connecting to it gives host uid 1001, not root. The socket
     must also be live (see `socketStale` above): `/proc/net/unix` is per network
     namespace and does not list the host daemon's listener inside the container
     (verified: 0 entries inside versus 2 on the host for Docker), so `connect(2)`
     decides. The socket must be a **mount point of its own** (`isMountPoint`): a socket that is not — a
     dockerd/containerd running *inside* the container (Docker-in-Docker, kind/k3s
     node containers) — is the inner daemon's, not the host's, and is not
     reported.
   - **Privileged container (`privilegedContainerFinding`).** CAP_SYS_ADMIN alone
     is not treated as an escape: `--cap-add SYS_ADMIN` under the default seccomp
     filter and an enforcing LSM profile still has `mount(2)` blocked and no host
     disks in `/dev`. All of the following must hold:
     - CAP_SYS_ADMIN (bit 21) in `/proc/self/status` `CapEff`;
     - container UID 0 maps to host UID 0 (`mapsHostRoot`, `/proc/self/uid_map`),
       excluding rootless / user-namespaced containers whose caps apply only in a
       child namespace;
     - no seccomp filter (`Seccomp: 0` in `/proc/self/status`);
     - no confining LSM profile (`lsmUnconfined`: `/proc/self/attr/current` is
       empty, `unconfined`, or has the SELinux type (third field, exact match)
       `spc_t`, `unconfined_t` or `container_runtime_t` — an AppArmor
       `docker-default` or SELinux `container_t` / `container_init_t` /
       `container_engine_t` / `container_kvm_t` label suppresses it).
       `container_runtime_t` is what `--privileged` Podman (and Docker) on an
       SELinux host gives PID 1 when it is a host-mounted binary that was not
       relabelled with `:Z`: `spc_t` has no `entrypoint` permission on `usr_t` /
       `user_tmp_t`, so the process stays in the runtime's own domain, which is
       unconfined. Verified on CentOS Stream 10 (SELinux enforcing): in that
       domain, with full caps and no seccomp, the container read sector 0 of
       `/dev/sda` and mounted the host's `/dev/sda2` (`/boot`);
     - a host whole-disk block device is visible (`hostDiskDevice`: an entry in
       `/sys/block` with a node in `/dev`, excluding `loop`/`ram`/`zram`, optical
       `sr*`, floppy `fd*`, removable media and size-0 devices).

     The escape is a host-disk mount of that device.

Findings are sorted by path then evidence and de-duplicated.

## Severity
No explicit `Sev` on the socket/group findings — each has an actor and `Gains`,
so the computed severity is **CRITICAL** for a root-granting path and **HIGH** for
a rootless-Podman user-to-user path. The mounted-socket and privileged-container
escape findings set `Sev: probe.SevCritical` explicitly (`Gains: host root`).

## Not reported
- No runtime installed / no socket present.
- A regular file (or anything that is not a socket) at a socket path.
- A stock `0660 root:<group>` daemon socket on the host — only docker-group
  members are reported (step 3); other runtimes' stock root-only sockets stay
  quiet on the host.
- A socket writable only by root, an admin group, or a group with no non-root
  member, or on a read-only mount (`t.Writable`).
- The same socket reached through both `/var/run` and `/run` — reported once.
- A rootless Podman socket under a `0700 /run/user/<uid>` another user cannot
  traverse.
- `root` / any uid-0 account in the docker group; an empty docker group.
- docker-group members when membership does not reach a rootful daemon
  (`dockerGroupReachesDaemon` is false): rootless Docker, the daemon disabled, or
  the socket handed to a different group via `daemon.json` `"group"` or a non-`docker`
  socket group.
- A **bind-mounted** host runtime socket owned by a non-root UID: it belongs to a
  rootless daemon, so (like a non-root-owned socket on the host) it is reported as
  a path to that owner, never as host root.
- A **rootless or user-namespaced** container holding full caps only inside its
  own user namespace (`mapsHostRoot` is false).
- `CAP_SYS_ADMIN` held by a host process when the scan is **not** inside a
  container.
- A container with CAP_SYS_ADMIN that is still confined: a seccomp filter is
  applied (`Seccomp` non-zero), an AppArmor/SELinux profile confines it
  (`docker-default`, `container_t`, …), or no host disk block device is visible.
- A container running its **own** daemon whose socket is not bind-mounted from the
  host (Docker-in-Docker).
- A **stale** runtime socket: nothing listens on it and `connect(2)` returns
  `ECONNREFUSED`. This holds on the host (e.g. a `0666` socket of a stopped
  daemon) and for one bind-mounted into a container.
- A host socket bind-mounted into a **rootless / user-namespaced** container
  (`uid_map` does not map 0 to 0). Connecting gives the host UID the container is
  mapped to, not host root. That container-to-host-user path is not reported
  (see *Known limits*).
- A host socket bind-mounted into an SELinux `container_t` container: the policy
  denies even `stat` of the socket, and `connect` returns `EACCES` (verified on
  CentOS 10). Nothing is reported, which is correct: the escape needs
  `--security-opt label=disable` or `--privileged`.
- A **non-root user inside a `--privileged` container** (e.g. `--user
  65534:65534`): its `CapEff` is `0`, so it cannot `mount(2)`, and the host disk
  nodes are `0660 root:disk`. Verified on Docker (AppArmor `unconfined`) and Podman
  (`container_runtime_t`): opening `/dev/sda` gives `EACCES` and `mount` gives
  `EPERM`. That user first has to become container root — through a SUID binary,
  `sudo` rule, or a writable root-run file in the image, which the SUID/sudo/file checks
  report as a path to root (and in a privileged container, root is host root) —
  so T-12 itself reports nothing for it.

## Expected output

### Positive — a user in the docker group
Assumed: `/usr/bin/docker` exists; `/etc/group` has `docker:x:998:alice`; no
`userns-remap`.
```
[+] T-12 - Container runtime privilege escalation (Docker, Podman, containerd, CRI-O, privileged container)
[!] /var/run/docker.sock account alice is in the docker group
      severity: CRITICAL
      effect: start a container that mounts the host filesystem and become root
      who:    user alice -> root
      abuse:  docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers
```

### Positive — writable rootful Podman socket
Assumed: `/run/podman/podman.sock` is a `0666` Unix socket.
```
[!] /run/podman/podman.sock is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: talk to the rootful Podman API socket to start a container mounting the host filesystem and become root
      who:    any user on the system -> root
      abuse:  podman --url unix:///run/podman/podman.sock run -v /:/mnt --rm -it alpine chroot /mnt sh   # or via curl --unix-socket /run/podman/podman.sock
```

### Positive — non-root-owned daemon socket (HIGH, gains the owner)
Assumed: a rootless daemon's `/var/run/docker.sock` is `0666` and owned by `ci`.
```
[!] /var/run/docker.sock is writable by any user on the system (0666 ci:ci)
      severity: HIGH
      effect: talk to the Docker daemon running as ci (socket owned by ci) and execute commands with ci's privileges
      who:    any user on the system -> ci
      abuse:  docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # runs with ci's privileges, not root
```

### Positive — rootless Podman socket (user-to-user, HIGH)
Assumed: `/run/user/1001` is loosened to `0755` and `bob`'s
`/run/user/1001/podman/podman.sock` is `0666`. With the default `0700
/run/user/1001` the socket is unreachable and nothing is reported.
```
[!] /run/user/1001/podman/podman.sock is writable by any user on the system (0666 bob:bob)
      severity: HIGH
      effect: talk to bob's Podman API socket to start a container bind-mounting bob's files and execute commands as bob
      who:    any user on the system -> bob
      abuse:  podman --url unix:///run/user/1001/podman/podman.sock run -v /:/mnt --rm -it alpine chroot /mnt sh   # runs with bob's host privileges
```

### Positive — privileged container escape (run from inside the container)
```
[!] /proc/self/status running inside a privileged Docker container: effective CAP_SYS_ADMIN (CapEff=000001ffffffffff) in the host user namespace, no seccomp filter, no confining LSM profile, and host disk /dev/vda is visible
      severity: CRITICAL
      effect: mount the host disk /dev/vda and modify the host root filesystem
      who:    container root -> host root
      abuse:  lsblk /dev/vda   # pick the host root partition, then: mkdir -p /mnt/host && mount /dev/<partition> /mnt/host && chroot /mnt/host sh
```

### Positive — host runtime socket mounted into a container
Live output on Ubuntu 16.04 / Docker 18.09 for `docker run --rm -v
/var/run/docker.sock:/var/run/docker.sock -v <scanner>:/lin:ro busybox /lin`
(the host socket is the stock `0660 root:docker`, gid 129, which has no name
inside `busybox`). With `:ro` on the socket mount the `who:` line is just
`container root -> host root` (the read-only-mount gate of `t.Writable` drops the
group), although the group's members can still connect.
```
[!] /var/run/docker.sock host Docker socket is mounted inside this Docker container (0660 root:129)
      severity: CRITICAL
      effect: talk to the host Docker daemon from inside the container to mount the host root filesystem and escape to host root
      who:    container root and members of group gid 129 -> host root
      abuse:  docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers
```

### Clean
No runtime installed, an empty docker group with a stock `0660 root:docker`
socket, or a regular file at a socket path:
```
[+] T-12 - Container runtime privilege escalation (Docker, Podman, containerd, CRI-O, privileged container)
```
```
false  T-12   Container runtime privilege escalation (Docker, Podman, containerd, CRI-O, privileged container)
```

### Error
This check never returns `probe.Unavailable`. `error` only appears if it panics.

## Confirm by hand
`getent group docker`; `id <user>`;
`ls -l /var/run/docker.sock /run/podman/podman.sock /run/containerd/containerd.sock /run/crio/crio.sock`
(the first character should be `s`); inside a container
`grep -E 'Cap|Seccomp' /proc/self/status`, `cat /proc/self/uid_map`,
`cat /proc/self/attr/current`, and `ls -l /dev/sd* /dev/vda* /dev/nvme*`.

## Exploit
Each finding prints the exact command. For the privileged-container path,
`lsblk` the named host disk, `mount` its root partition and `chroot` into it.

## Fix
Remove users from the `docker` group (`gpasswd -d <user> docker`); keep daemon
sockets `0660 root:<group>` and restrict the group to trusted admins; consider
rootless Docker/Podman. Do not bind-mount a host runtime socket into a container,
and do not run containers `--privileged` unless required. `userns-remap` alone
does not fix docker-group membership.

## Known limits
- Only the socket paths listed above are checked. TCP (`-H tcp://`) daemon
  endpoints and LXD/Incus sockets are not covered.
- The userns-remap note is a substring match on `daemon.json`; it only changes
  the evidence text, never the verdict.
- Admin users (members of `sudo`/`wheel`) in the docker group are still reported;
  T-15 excludes them.
- Docker-group membership comes from `/etc/group` and `/etc/passwd` only (no
  LDAP/SSSD).
- The privileged-container check keys on `CAP_SYS_ADMIN` plus a visible host disk;
  other single capabilities that enable escape (e.g. `CAP_DAC_READ_SEARCH` for
  `shocker`-style reads, or a writable `release_agent` via a mounted cgroupfs) are
  not individually enumerated.
- The LSM check reads `/proc/self/attr/current` only; a custom AppArmor profile
  that is permissive but not named `unconfined` is still treated as confining.
  Of the SELinux unconfined domains only `spc_t`, `unconfined_t` and
  `container_runtime_t` are accepted — the ones a container process has been
  seen to run in. Other unconfined domains (e.g. `unconfined_service_t`) are not,
  so a container left in one of them is missed (a false negative, not a false
  positive).
- The privileged-container escape is reported only for container root. A
  non-root user in a `--privileged` container holds no effective capabilities
  and gets no T-12 finding (see *Not reported*); its route to container root is
  left to the other checks.
- The stale-socket test connects (no bytes sent) to a socket that is not listed
  in `/proc/net/unix`. On the host that only happens for a stale socket or a
  listener in another network namespace. Inside a container it happens for every
  mounted host socket. If that socket belongs to a systemd **socket-activated**
  unit (e.g. `podman.socket`), the connect starts the daemon (`podman.service`
  exits again after its idle timeout). This is the same thing any client does,
  and it shows the path is real, but it is a side effect of the scan.
- A host socket owned by a non-root user and mounted into that user's rootless
  container (a container-to-host-user escape to that UID) is not reported: the
  UID it maps to is not resolved.
- For a mounted host socket on a **read-only** bind mount (`-v sock:sock:ro`),
  the read-only-mount gate in `t.Writable` drops the socket's group from the
  actor, although `connect(2)` on a Unix socket ignores `ro` and the group's
  members can still reach the daemon. The finding itself is still reported for
  container root.

## Tests
`docker_test.go`:
- `TestDockerAbsentIsClean` — nothing installed → clean.
- `TestDockerGroupMemberCanEscalate` — explicit docker-group member, daemon enabled → reported.
- `TestPrimaryGroupDockerMemberCounts` — member via primary GID, daemon enabled → reported.
- `TestDockerGroupWithoutEnabledDaemonIsQuiet` — group + binary but no socket and no enabled unit → quiet.
- `TestDockerGroupReportedWithStockSocket` — member of the stock `0660 root:docker` socket group → reported.
- `TestDockerGroupQuietWhenSocketBelongsToOtherGroup` — socket group (or `daemon.json` `group`) is not `docker` → quiet.
- `TestWritableSocket` — a real `0666` Unix socket at `docker.sock` reported as writable.
- `TestRegularFileAtSocketPathIgnored` — a `0666` regular file at the socket path → clean.
- `TestStockSocketNotReported` — `0660 root:docker` socket, empty group → clean.
- `TestUsernsRemapDoesNotHideGroupMember` — remap set, `alice` in docker → reported, evidence mentions userns-remap.
- `TestDaemonPresentButNoMembersIsClean` — installed, empty group → clean.
- `TestWritablePodmanAndContainerdSocketsReported` — writable rootful Podman and containerd sockets reported.
- `TestStockRootOnlyPodmanSocketOnHostIsQuiet` — `0660 root:root` Podman socket on the host → quiet.
- `TestRootlessPodmanSocketEscalatesToOwnerNotRoot` — rootless socket escalates to the owner (HIGH), not root.
- `TestNonRootOwnedRuntimeSocketGrantsOwnerNotRoot` — a `0666` `docker.sock` owned by `ci` → HIGH gaining `ci`, not root.
- `TestPrivilegedContainerReportedCritical` — CAP_SYS_ADMIN, host userns, no seccomp, unconfined, host disk → CRITICAL.
- `TestRootlessContainerWithFullCapsInUserNSIsQuiet` — full caps in a child user namespace → quiet.
- `TestUnprivilegedContainerWithoutCapSysAdminIsQuiet` — container without CAP_SYS_ADMIN → quiet.
- `TestHostCapSysAdminNotInContainerIsQuiet` — CAP_SYS_ADMIN on the host (not in a container) → quiet.
- `TestCapAddSysAdminUnderDefaultAppArmorIsQuiet` — `--cap-add SYS_ADMIN` under seccomp + `docker-default` → quiet.
- `TestCapSysAdminWithSeccompFilterIsQuiet` — a seccomp filter (`Seccomp` non-zero) → quiet.
- `TestCapSysAdminUnderSELinuxContainerTypeIsQuiet` — SELinux `container_t` confinement → quiet.
- `TestPrivilegedWithoutHostDiskIsQuiet` — only loop devices visible, no host disk → quiet.
- `TestPrivilegedUnderSELinuxSpcTypeReported` — `spc_t` super-privileged label with a host disk → reported.
- `TestOpticalRemovableAndEmptyDevicesAreNotHostDisks` — `sr0`, a removable disk and a size-0 disk are not host disks; a real `vda` listed after `sr0` is named.
- `TestPrivilegedUnderSELinuxUnconfinedTypeReported` — SELinux `unconfined_t` is treated as unconfined.
- `TestMountedRuntimeSocketInsideUnprivilegedContainerReported` — bind-mounted host socket inside a container → reported.
- `TestInnerDaemonSocketInsideContainerIsQuiet` — a container's own (non-mounted) daemon socket → quiet.
- `TestMountedRootlessDaemonSocketInContainerIsQuiet` — a bind-mounted socket owned by a non-root UID → gains that owner, never host root.
- `TestMountedStockSocketWithUnnamedHostGroupIsContainerEscape` — bind-mounted `0660 root:129` socket whose GID has no name in the container → exactly one finding, the mounted-socket escape, actor "container root and members of group gid 129" (not the generic "is writable by members of group gid 129 -> root").
- `TestReadOnlyMountedStockSocketIsContainerEscape` — the same socket on a `ro` bind mount is still the escape.
- `TestPrivilegedUnderSELinuxContainerRuntimeTypeReported` — `--privileged` with PID 1 left in SELinux `container_runtime_t` (host-mounted binary, no `:Z`) → reported.
- `TestStaleWritableSocketOnHostIsQuiet` — a `0666` rootful Podman socket with nothing listening (`ECONNREFUSED`) → quiet; the same path with a live listener → CRITICAL.
- `TestSocketListedInProcNetUnixIsLiveWithoutConnecting` — a socket listed as listening in `/proc/net/unix` counts as live even though connecting would be refused.
- `TestStaleMountedHostSocketInContainerIsQuiet` — a stale host socket bind-mounted into a container → quiet.
- `TestMountedSocketInUserNamespacedContainerIsQuiet` — `uid_map` `0 1001 1`; a mounted socket that shows as root-owned → quiet, no host-root claim.
- `TestDockerGroupStaleSocketFallsBackToUnitCheck` — a stale `0660 root:docker` socket with no enabled unit → the docker-group member is quiet; with `docker.socket` enabled → reported.
- `TestCapSysAdminUnderConfinedSELinuxContainerTypesIsQuiet` — `container_t`, `container_init_t`, `container_engine_t`, `container_kvm_t` and a `container_runtime_tmpfs_t` substring trap stay quiet.

Socket tests use `probetest.Env.Socket`, which creates a real listening Unix socket.
