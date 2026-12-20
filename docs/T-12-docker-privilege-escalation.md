# T-12 — Docker privilege escalation

ATT&CK: TA0004. Package: `checks/pkg/docker`.

## What it looks for
1. **Is Docker installed?** Any of `/var/run/docker.sock`, `/usr/bin/docker`,
   `/usr/bin/dockerd` or `/etc/docker/daemon.json` exists (`installed`). The daemon
   does not have to be running. If none exist the check is clean.
2. **Writable socket.** `/var/run/docker.sock` and `/run/docker.sock`
   (`socketPaths`) are stat'ed with `t.Stat`; a path is used only if it is a Unix socket
   (`os.ModeSocket`). Each socket is resolved with `filepath.EvalSymlinks` and reported
   once, so the usual `/var/run -> /run` symlink does not produce two findings. The
   socket is passed to `t.Writable` (membership- and read-only-mount-aware), so the stock
   `0660 root:docker` socket is not reported by this branch — docker-group members are
   reported by step 3 instead.
3. **docker group members.** Every account in the `docker` group — explicit members in
   `/etc/group` plus accounts whose primary GID is `docker` — except uid 0
   (`t.UnprivilegedMembers("docker")`). One finding per account.
4. **userns-remap note.** If `/etc/docker/daemon.json` contains the text `userns-remap`
   and `/etc/subuid` is non-empty (`remapped`), each docker-group finding's evidence gets
   ` (userns-remap is set, but a daemon client can disable it per container)`. The
   setting does not clear the finding: remapping is a daemon default, and any client that
   can reach the daemon can start a container with `--userns=host` and land as host root.

Findings are sorted by evidence text.

## Severity
No explicit `Sev`. Every finding has an actor and `Gains: root`, so the computed
severity is **CRITICAL**.

## Not reported
- Docker absent (none of the four paths exist).
- A regular file (or anything else that is not a socket) at either socket path.
- The stock `0660 root:docker` socket — only its group members are reported (step 3).
- A socket that is writable only by root, an admin group, or a group with no non-root
  member, or that sits on a read-only mount (`t.Writable`).
- The same socket reached through both `/var/run` and `/run` — reported once.
- The `docker` group exists but has no members other than root/uid 0.
- `root` and any uid-0 account in the group.

## Expected output

### Positive — a user in the docker group
Assumed: `/usr/bin/docker` exists; `/etc/group` has `docker:x:998:alice`; no
`userns-remap`.
```
[+] T-12 - Docker privilege escalation
[!] /var/run/docker.sock account alice is in the docker group
      severity: CRITICAL
      effect: start a container that mounts the host filesystem and become root
      who:    user alice -> root
      abuse:  docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers
```
Summary line:
```
true   T-12   Docker privilege escalation
```
Confirmed findings:
```
  T-12 /var/run/docker.sock account alice is in the docker group -> start a container that mounts the host filesystem and become root
  T-12 severity: CRITICAL
  T-12 who:     user alice -> root
  T-12 abuse:   docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers
       see docs/T-12-docker-privilege-escalation.md
```
The path of a group-member finding is always `/var/run/docker.sock`, even when the
socket does not exist.

### Positive — group member with userns-remap set
Assumed: as above, plus `/etc/docker/daemon.json` = `{"userns-remap": "default"}` and
`/etc/subuid` = `dockremap:100000:65536`.
```
[+] T-12 - Docker privilege escalation
[!] /var/run/docker.sock account alice is in the docker group (userns-remap is set, but a daemon client can disable it per container)
      severity: CRITICAL
      effect: start a container that mounts the host filesystem and become root
      who:    user alice -> root
      abuse:  docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers
```

### Positive — world-writable socket
Assumed: `/var/run/docker.sock` is a Unix socket at `0666 root:root`; the docker group
is empty.
```
[+] T-12 - Docker privilege escalation
[!] /var/run/docker.sock is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: start a container that mounts the host filesystem and become root
      who:    any user on the system -> root
      abuse:  docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers
```
```
true   T-12   Docker privilege escalation
```
On a host where `/var/run` is a real directory rather than a symlink, a socket found
only at `/run/docker.sock` is reported under that path.

### Clean
Docker absent, an empty docker group with a stock `0660 root:docker` socket, or a
regular file at the socket path:
```
[+] T-12 - Docker privilege escalation
```
```
false  T-12   Docker privilege escalation
```

### Error
This check never returns `probe.Unavailable`. `error` only appears if it panics:
`[error] could not complete: the check panicked: <panic value>`.

## Confirm by hand
`getent group docker`; `id <user>`; `ls -l /var/run/docker.sock /run/docker.sock`
(the first character should be `s`); `cat /etc/docker/daemon.json`.

## Exploit
`docker run -v /:/mnt --rm -it alpine chroot /mnt sh` — the command the finding prints.
With `userns-remap` set, add `--userns=host` to the same command.

## Fix
Remove users from the `docker` group (`gpasswd -d <user> docker`); keep the socket
`0660 root:docker`; consider rootless Docker. `userns-remap` alone does not fix it.

## Known limits
- Only `/var/run/docker.sock` and `/run/docker.sock` are checked: podman, containerd,
  rootless-Docker sockets and TCP (`-H tcp://`) endpoints are not.
- The userns-remap note is a substring match on `daemon.json`; it only changes the
  evidence text, never the verdict.
- Admin users (members of `sudo`/`wheel`) in the docker group are still reported; T-15
  excludes them.
- Membership comes from `/etc/group` and `/etc/passwd` only (no LDAP/SSSD).

## Tests
`docker_test.go`:
- `TestDockerAbsentIsClean` — nothing installed → clean.
- `TestDockerGroupMemberCanEscalate` — explicit docker-group member reported.
- `TestPrimaryGroupDockerMemberCounts` — member via primary GID reported.
- `TestWritableSocket` — a real `0666` Unix socket at `docker.sock` is reported as writable by any user.
- `TestRegularFileAtSocketPathIgnored` — a `0666` regular file at the socket path → clean.
- `TestStockSocketNotReported` — `0660 root:docker` socket, empty group → clean.
- `TestUsernsRemapDoesNotHideGroupMember` — remap set, `alice` in docker → reported, evidence mentions userns-remap.
- `TestDaemonPresentButNoMembersIsClean` — installed, empty group → clean.

Socket tests use `probetest.Env.Socket`, which creates a real listening Unix socket.
