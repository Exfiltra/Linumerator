// Package docker implements check T-12: privilege escalation and container
// escape through container runtime sockets (Docker, Podman, containerd, CRI-O,
// cri-dockerd, k3s), docker group membership, and privileged containers.
//
// Anyone who can reach a rootful container daemon socket can start a container
// that bind-mounts the host root filesystem and becomes host root. Beyond the
// fixed socket paths, the daemon's own configured endpoints are discovered from
// config and /proc (listeners.go): an -H tcp:// listener without TLS client
// verification (the classic 2375 open API, and the loopback port every local user
// can still reach) and a custom -H unix:///path socket. A connectable
// rootless Podman socket (/run/user/<uid>/podman/podman.sock) grants the socket
// owner's host UID. When the scanner itself runs inside a container, it also
// reports two confirmed escape paths: effective CAP_SYS_ADMIN in the host user
// namespace (a --privileged container, excluding rootless/user-namespaced
// containers where UID 0 maps to an unprivileged host UID), and a host runtime
// socket mounted into the container. On the host it also reports a
// world-traversable Docker data-root (CVE-2021-41091), where a non-root user can
// traverse into a container layer's diff and execute a SUID-root binary as host
// root.
//
// Documentation: docs/T-12-docker-privilege-escalation.md
package docker

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"linumerator/checks/probe"
)

const (
	dockerSocket   = "/var/run/docker.sock"
	dockerBinary   = "/usr/bin/docker"
	daemonJSON     = "/etc/docker/daemon.json"
	subuidFile     = "/etc/subuid"
	defaultDataDir = "/var/lib/docker"

	capSysAdminBit = 21 // Linux CAP_SYS_ADMIN
)

type runtimeDef struct {
	name    string
	sockets []string
	effect  string
	abuse   func(sock string) string
}

var rootRuntimes = []runtimeDef{
	{
		name:    "Docker",
		sockets: []string{"/var/run/docker.sock", "/run/docker.sock"},
		effect:  "start a container that mounts the host filesystem and become root",
		abuse: func(sock string) string {
			if sock == "/var/run/docker.sock" || sock == "/run/docker.sock" {
				return "docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers"
			}
			return "docker -H unix://" + sock + " run -v /:/mnt --rm -it alpine chroot /mnt sh"
		},
	},
	{
		name:    "Podman",
		sockets: []string{"/run/podman/podman.sock", "/var/run/podman/podman.sock"},
		effect:  "talk to the rootful Podman API socket to start a container mounting the host filesystem and become root",
		abuse: func(sock string) string {
			return "podman --url unix://" + sock + " run -v /:/mnt --rm -it alpine chroot /mnt sh   # or via curl --unix-socket " + sock
		},
	},
	{
		name:    "containerd",
		sockets: []string{"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock", "/run/k3s/containerd/containerd.sock"},
		effect:  "talk to the containerd gRPC socket to run a container mounting the host filesystem and become root",
		abuse: func(sock string) string {
			return "ctr -a " + sock + " run --rm --mount type=bind,src=/,dst=/mnt,options=rbind:rw -t docker.io/library/alpine:latest pwn chroot /mnt sh"
		},
	},
	{
		name:    "CRI-O",
		sockets: []string{"/run/crio/crio.sock", "/var/run/crio/crio.sock"},
		effect:  "talk to the CRI-O runtime socket to create a pod/container mounting the host filesystem and become root",
		abuse: func(sock string) string {
			return "crictl --runtime-endpoint unix://" + sock + " ps   # then run a privileged/host-mount pod spec via crictl"
		},
	},
	{
		name:    "cri-dockerd",
		sockets: []string{"/run/cri-dockerd.sock", "/var/run/cri-dockerd.sock"},
		effect:  "talk to the cri-dockerd CRI socket to create a container mounting the host filesystem and become root",
		abuse: func(sock string) string {
			return "crictl --runtime-endpoint unix://" + sock + " ps   # then run a privileged/host-mount pod spec via crictl"
		},
	},
}

// Check reports accounts that can escalate through container runtimes or escape
// a privileged container.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding

	containerKind, insideContainer := inContainer(t)

	// 1. Rootful container daemon sockets (Docker, Podman, containerd, CRI-O, cri-dockerd, k3s).
	seenReal := map[string]bool{}
	for _, rt := range rootRuntimes {
		for _, p := range rt.sockets {
			perm, err := t.Stat(p)
			if err != nil || perm.Mode&os.ModeSocket == 0 {
				continue
			}
			real, err := filepath.EvalSymlinks(t.Path(p))
			if err != nil {
				real = t.Path(p)
			}
			if seenReal[real] {
				continue // same socket reached via /var/run -> /run symlink
			}
			seenReal[real] = true

			// The daemon owns its listening socket: a rootful daemon's is owned by
			// root. A socket owned by another UID belongs to a daemon running as
			// that user (rootless Docker/Podman pointed at this path), so it
			// grants that user, not root.
			if perm.UID != 0 {
				owner := perm.Owner
				if owner == "" {
					owner = "uid " + strconv.Itoa(perm.UID)
				}
				effect := "talk to the " + rt.name + " daemon running as " + owner + " (socket owned by " + owner + ") and execute commands with " + owner + "'s privileges"
				if f, writable := t.WritableFor(perm, owner, effect); writable && !socketStale(t, p) {
					cmd := rt.abuse(p)
					if i := strings.Index(cmd, "   #"); i >= 0 {
						cmd = cmd[:i] // drop the root-specific follow-up hint
					}
					f.Exploit = cmd + "   # runs with " + owner + "'s privileges, not root"
					findings = append(findings, f)
				}
				continue
			}
			writableF, writable := t.Writable(perm, rt.effect)

			// Inside a container, even a 0660 root:root (or 0660 root:docker)
			// runtime socket bind-mounted in from the host is a container-root ->
			// host-root escape, whereas on the host itself root already owns the
			// machine. The socket must be a mount point of its own: a socket that
			// is not (Docker-in-Docker, kind/k3s node containers) belongs to a
			// daemon running inside the container, not to the host. This is
			// decided before the generic writable-socket finding: the host's
			// stock 0660 root:<docker gid> socket shows up with a GID that has no
			// name in the container, which the generic rule would report as
			// "members of group gid N -> root" and miss the escape itself. The
			// non-root writers it found are folded into the actor instead.
			if insideContainer && (isMountPoint(t, p) || isMountPoint(t, strings.TrimPrefix(real, t.Root))) {
				// "Root-owned" is only the host's root when container UID 0 is host
				// UID 0. In a rootless / user-namespaced container a socket owned by
				// the mapped host UID (e.g. a rootless "podman system service" of
				// uid 1001, uid_map "0 1001 1") also shows as owned by 0, but
				// connecting gives that host user, not root: not reported.
				if !mapsHostRoot(t) || socketStale(t, p) {
					continue
				}
				actor := "container root"
				if writable && writableF.Actor != "" {
					actor += " and " + writableF.Actor
				}
				findings = append(findings, probe.Finding{
					Path:     p,
					Evidence: fmt.Sprintf("host %s socket is mounted inside this %s container (%s %s)", rt.name, containerKind, perm.ModeString(), perm.OwnerString()),
					Actor:    actor,
					Gains:    "host root",
					Effect:   "talk to the host " + rt.name + " daemon from inside the container to mount the host root filesystem and escape to host root",
					Command:  "remove the user from the docker group, or restrict access to the runtime socket",
					Exploit:  rt.abuse(p),
					Sev:      probe.SevCritical,
				})
				continue
			}

			if writable && !socketStale(t, p) {
				writableF.Exploit = rt.abuse(p)
				findings = append(findings, writableF)
			}
		}
	}

	// 2. Rootless Podman sockets (/run/user/<uid>/podman/podman.sock): connecting
	// grants the socket owner's UID (user-to-user when non-root, root when uid 0).
	findings = append(findings, scanRootlessPodman(t, seenReal)...)

	// 2b. Daemon endpoints beyond the fixed socket paths: TCP listeners without
	// TLS client verification (e.g. dockerd -H tcp://127.0.0.1:2375), custom
	// -H unix:///path sockets, and podman "system service" listeners. See
	// listeners.go.
	findings = append(findings, scanDaemonListeners(t, seenReal)...)

	// 3. Docker group membership (gated by Docker installation so hosts without
	// Docker stay clean). userns-remap is a daemon default that a client can
	// override per container (--userns=host), so it annotates rather than suppresses.
	if dockerInstalled(t) && dockerGroupReachesDaemon(t) {
		remap := remapped(t)
		for _, user := range t.UnprivilegedMembers("docker") {
			ev := "account " + user + " is in the docker group"
			if remap {
				ev += " (userns-remap is set, but a daemon client can disable it per container)"
			}
			findings = append(findings, probe.Finding{
				Path:     dockerSocket,
				Evidence: ev,
				Actor:    "user " + user,
				Gains:    "root",
				Effect:   rootRuntimes[0].effect,
				Command:  "remove the user from the docker group, or restrict access to the runtime socket",
				Confirm:  "id " + user + "   # shows the docker group membership that grants this",
				Exploit:  rootRuntimes[0].abuse(dockerSocket),
			})
		}
	}

	// 4. Privileged container escape (CAP_SYS_ADMIN in the host user namespace).
	if insideContainer {
		if f, ok := privilegedContainerFinding(t, containerKind); ok {
			findings = append(findings, f)
		}
	}

	// 5. World-traversable Docker data-root (CVE-2021-41091): a non-root host user
	// can traverse into a container layer's diff and execute a SUID-root binary
	// stored there, becoming host root.
	findings = append(findings, overlay2TraversalFindings(t)...)

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// socketStale reports whether nothing accepts connections on the Unix socket at
// p: a socket file left behind by a daemon that is no longer running (stopped
// socket unit, crash, Docker live-restore after "systemctl stop docker"). Such
// a file grants nothing, whatever its mode.
//
// A socket listed as listening in /proc/net/unix is live (this also covers a
// systemd socket unit, which listens on the daemon's behalf), so it is never
// connected to. /proc/net/unix only lists this network namespace, so a host
// socket bind-mounted into a container is never listed there. Only then is a
// bare connect(2) made - no bytes are sent and the connection is closed at
// once. Only ECONNREFUSED, which the kernel returns when no listener is bound
// to the socket inode, means stale; success or any other error (EACCES from
// DAC or SELinux, a timeout) keeps the finding.
func socketStale(t probe.Target, p string) bool {
	listening := t.ListeningUnixSockets()
	if listening[p] {
		return false
	}
	if real, err := filepath.EvalSymlinks(t.Path(p)); err == nil && listening["/"+strings.TrimPrefix(strings.TrimPrefix(real, t.Root), "/")] {
		return false
	}
	c, err := net.DialTimeout("unix", t.Path(p), 2*time.Second)
	if err == nil {
		c.Close()
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

// isMountPoint reports whether absolute is itself a mount point (e.g. a socket
// bind-mounted into a container with -v /var/run/docker.sock:/var/run/docker.sock).
func isMountPoint(t probe.Target, absolute string) bool {
	if !strings.HasPrefix(absolute, "/") {
		return false
	}
	return t.MountOf(absolute).Point == path.Clean(absolute)
}

// scanRootlessPodman checks /run/user/<uid>/podman/podman.sock for cross-user
// connectability. Default 0700 /run/user/<uid> blocks traversal via probe.Reach.
func scanRootlessPodman(t probe.Target, seenReal map[string]bool) []probe.Finding {
	var findings []probe.Finding
	for _, e := range t.Entries("/run/user") {
		if !e.IsDir() {
			continue
		}
		p := path.Join("/run/user", e.Name(), "podman/podman.sock")
		perm, err := t.Stat(p)
		if err != nil || perm.Mode&os.ModeSocket == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(t.Path(p))
		if err != nil {
			real = t.Path(p)
		}
		if seenReal[real] {
			continue
		}
		seenReal[real] = true

		victim := perm.Owner
		if victim == "" {
			if perm.UID == 0 {
				victim = "root"
			} else {
				victim = "uid " + strconv.Itoa(perm.UID)
			}
		}
		effect := "talk to " + victim + "'s Podman API socket to start a container bind-mounting " + victim + "'s files and execute commands as " + victim
		f, writable := t.WritableFor(perm, victim, effect)
		if !writable || socketStale(t, p) {
			continue
		}
		f.Exploit = "podman --url unix://" + p + " run -v /:/mnt --rm -it alpine chroot /mnt sh   # runs with " + victim + "'s host privileges"
		findings = append(findings, f)
	}
	return findings
}

// inContainer reports whether the inspected target is inside a container, along
// with a short runtime label ("Docker", "Podman", "lxc", or "container").
func inContainer(t probe.Target) (string, bool) {
	if t.Exists("/.dockerenv") {
		return "Docker", true
	}
	if t.Exists("/run/.containerenv") {
		return "Podman", true
	}
	if env, err := t.Read("/proc/1/environ"); err == nil {
		for _, kv := range strings.Split(env, "\x00") {
			if strings.HasPrefix(kv, "container=") {
				val := strings.TrimSpace(strings.TrimPrefix(kv, "container="))
				if val != "" {
					return val, true
				}
			}
		}
	}
	if cg, err := t.Read("/proc/1/cgroup"); err == nil {
		switch {
		case strings.Contains(cg, "/docker/"), strings.Contains(cg, "docker-"):
			return "Docker", true
		case strings.Contains(cg, "libpod-"):
			return "Podman", true
		case strings.Contains(cg, "/kubepods"):
			return "Kubernetes", true
		case strings.Contains(cg, "/lxc/"):
			return "LXC", true
		case strings.Contains(cg, "/containerd/"):
			return "containerd", true
		}
	}
	return "", false
}

// privilegedContainerFinding reports a --privileged container from which the
// host root filesystem can be mounted. Effective CAP_SYS_ADMIN alone is not
// enough: "--cap-add SYS_ADMIN" under the default seccomp filter and an
// enforcing AppArmor/SELinux container profile still has mount(2) denied and no
// host disks in /dev. All of the following must hold:
//   - CAP_SYS_ADMIN in CapEff (/proc/self/status);
//   - container UID 0 is host UID 0 (/proc/self/uid_map), which excludes rootless
//     and user-namespaced containers whose caps apply only in a child namespace;
//   - no seccomp filter ("Seccomp: 0");
//   - no confining LSM profile (/proc/self/attr/current is empty, "unconfined",
//     or the SELinux super-privileged type spc_t);
//   - a host disk block device is visible in /dev (from /sys/block, excluding
//     loop, ram and zram devices).
func privilegedContainerFinding(t probe.Target, kind string) (probe.Finding, bool) {
	status, err := t.Read("/proc/self/status")
	if err != nil {
		return probe.Finding{}, false
	}
	capHex, seccomp := statusField(status, "CapEff:"), statusField(status, "Seccomp:")
	if capHex == "" {
		return probe.Finding{}, false
	}
	mask, err := strconv.ParseUint(capHex, 16, 64)
	if err != nil || mask&(uint64(1)<<capSysAdminBit) == 0 {
		return probe.Finding{}, false
	}
	if !mapsHostRoot(t) {
		return probe.Finding{}, false
	}
	if seccomp != "" && seccomp != "0" {
		return probe.Finding{}, false // a seccomp filter is applied (not --privileged)
	}
	if !lsmUnconfined(t) {
		return probe.Finding{}, false
	}
	disk := hostDiskDevice(t)
	if disk == "" {
		return probe.Finding{}, false
	}
	return probe.Finding{
		Path:     "/proc/self/status",
		Evidence: fmt.Sprintf("running inside a privileged %s container: effective CAP_SYS_ADMIN (CapEff=%s) in the host user namespace, no seccomp filter, no confining LSM profile, and host disk /dev/%s is visible", kind, capHex, disk),
		Actor:    "container root",
		Gains:    "host root",
		Effect:   "mount the host disk /dev/" + disk + " and modify the host root filesystem",
		Command:  "do not run privileged containers or expose host block devices to them",
		Confirm:  "grep CapEff /proc/self/status   # CAP_SYS_ADMIN in the host userns = privileged",
		Exploit:  "lsblk /dev/" + disk + "   # pick the host root partition, then: mkdir -p /mnt/host && mount /dev/<partition> /mnt/host && chroot /mnt/host sh",
		Sev:      probe.SevCritical,
	}, true
}

func statusField(status, key string) string {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, key) {
			return strings.TrimSpace(strings.TrimPrefix(line, key))
		}
	}
	return ""
}

// lsmUnconfined reports whether the process runs without a confining AppArmor or
// SELinux profile. Docker/Podman label non-privileged containers
// "docker-default (enforce)" / "containers-default-..." (AppArmor) or container_t
// (SELinux); --privileged runs them "unconfined" / spc_t. When PID 1 of a
// --privileged Podman/Docker container is a host-mounted binary that was not
// relabelled (no :Z), spc_t has no entrypoint permission on its file type
// (usr_t, user_tmp_t, ...), so the process stays in the runtime's own domain
// container_runtime_t - an unconfined domain (verified live: host disk readable
// and mountable from inside). Confined container domains (container_t,
// container_init_t, container_engine_t, container_kvm_t) are not accepted.
func lsmUnconfined(t probe.Target) bool {
	raw, err := t.Read("/proc/self/attr/current")
	if err != nil {
		return true // no LSM attribute interface: nothing confines the process
	}
	label := strings.TrimSpace(strings.TrimRight(raw, "\x00"))
	if label == "" || label == "unconfined" {
		return true
	}
	// SELinux user:role:type[:level] - compare the type field exactly.
	if f := strings.SplitN(label, ":", 4); len(f) >= 3 {
		switch f[2] {
		case "spc_t", "unconfined_t", "container_runtime_t":
			return true
		}
	}
	return false
}

// hostDiskDevice returns the name of a whole-disk block device listed in
// /sys/block that also has a node in /dev, or "" if none is visible. Loop, RAM,
// optical (sr) and floppy (fd) devices, removable media and empty devices
// (size 0) are not the host's disk and are skipped.
func hostDiskDevice(t probe.Target) string {
	for _, e := range t.Entries("/sys/block") {
		name := e.Name()
		skip := false
		for _, prefix := range []string{"loop", "ram", "zram", "sr", "fd"} {
			if strings.HasPrefix(name, prefix) {
				skip = true
			}
		}
		if skip {
			continue
		}
		sys := "/sys/block/" + name
		if v, err := t.Read(sys + "/removable"); err == nil && strings.TrimSpace(v) == "1" {
			continue
		}
		if v, err := t.Read(sys + "/size"); err == nil && strings.TrimSpace(v) == "0" {
			continue
		}
		if t.Exists("/dev/" + name) {
			return name
		}
	}
	return ""
}

// mapsHostRoot reports whether container UID 0 maps to host UID 0 according to
// /proc/self/uid_map. When uid_map is absent (kernels without CONFIG_USER_NS),
// UID 0 is always host UID 0.
func mapsHostRoot(t probe.Target) bool {
	raw, err := t.Read("/proc/self/uid_map")
	if err != nil {
		return !t.Exists("/proc/self/uid_map")
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		inside, err1 := strconv.ParseUint(f[0], 10, 64)
		outside, err2 := strconv.ParseUint(f[1], 10, 64)
		count, err3 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || count == 0 {
			continue
		}
		if inside == 0 {
			return outside == 0
		}
	}
	return false
}

// dockerGroupReachesDaemon reports whether membership of the docker group
// actually reaches a rootful Docker daemon. When the socket exists it must be
// group-writable by the daemon's socket group ("docker", or daemon.json
// "group"). When it does not (daemon stopped), the daemon must be set to start
// on its own: docker.socket or docker.service enabled, or a SysV S-link. A
// docker binary alone (rootless Docker, daemon disabled) grants nothing.
func dockerGroupReachesDaemon(t probe.Target) bool {
	group := "docker"
	if raw, err := t.Read(daemonJSON); err == nil {
		var cfg struct {
			Group string `json:"group"`
		}
		if json.Unmarshal([]byte(raw), &cfg) == nil && cfg.Group != "" {
			group = cfg.Group
		}
	}
	if group != "docker" {
		return false // the socket is handed to another group, not docker
	}
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		perm, err := t.Stat(p)
		if err != nil || perm.Mode&os.ModeSocket == 0 || socketStale(t, p) {
			continue // a stale socket says nothing: fall back to the unit checks
		}
		return perm.Group == group && perm.GroupWritable()
	}
	for _, p := range []string{
		"/etc/systemd/system/sockets.target.wants/docker.socket",
		"/etc/systemd/system/multi-user.target.wants/docker.service",
	} {
		if t.Exists(p) || t.IsSymlink(p) {
			return true
		}
	}
	for _, rc := range []string{"/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d"} {
		for _, e := range t.Entries(rc) {
			if n := e.Name(); strings.HasPrefix(n, "S") && strings.HasSuffix(n, "docker") {
				return true
			}
		}
	}
	return false
}

// dockerInstalled reports whether Docker is present at all - by socket, binary
// or config - rather than by running "docker version", which also fails when the
// daemon is simply stopped.
func dockerInstalled(t probe.Target) bool {
	return t.Exists(dockerSocket) || t.Exists("/run/docker.sock") || t.Exists(dockerBinary) || t.Exists(daemonJSON) || t.Exists("/usr/bin/dockerd")
}

// overlay2TraversalFindings reports a Docker data-root whose overlay2 tree a
// non-root host user can traverse into (CVE-2021-41091, exploited on MonitorsTwo).
// When the data-root and the per-layer directories are world-traversable, a
// non-root user can walk into a container layer's "diff" and execute a SUID-root
// binary stored there - the kernel honours the setuid bit on the host, so the
// user becomes host root.
//
// Default Docker keeps /var/lib/docker/overlay2 and each <id> layer 0700
// root:root, which blocks the traversal (verified live on Docker 18.09.7: a
// low-priv user gets EACCES on the diff). The fix for CVE-2021-41091 shipped in
// Docker 20.10.9 (Moby); the verdict here is derived from the actual directory
// modes via probe.Reach, not from the version, so a backport or a manual chmod
// is judged correctly either way.
//
//   - CRITICAL (confirmed): a non-root audience can traverse to a layer's diff
//     AND a SUID-root, world-executable regular file sits inside it - a usable
//     path to host root right now.
//   - LOW unconfirmed: a layer's diff is traversable by a non-root user but no
//     such binary is present. The directory exposure is real (the CVE condition),
//     but no container currently stores an executable SUID-root file there.
func overlay2TraversalFindings(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	for _, root := range dockerDataRoots(t) {
		overlay2 := root + "/overlay2"
		if perm, err := t.Stat(overlay2); err != nil || !perm.IsDir {
			continue
		}
		if f, ok := overlay2RootFinding(t, overlay2); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

// overlay2RootFinding inspects a single <data-root>/overlay2 tree and returns at
// most one finding: a confirmed CRITICAL when a reachable SUID-root binary is
// found, otherwise a LOW unconfirmed when a layer's diff is merely traversable.
func overlay2RootFinding(t probe.Target, overlay2 string) (probe.Finding, bool) {
	// Confirmed path first: a SUID-root, world-executable file inside a layer's
	// diff that a non-root user can reach. The shared set-id walk already found
	// every such file on the host; filter it to this overlay2 subtree.
	for _, f := range probe.SetIDFiles(t) {
		if !strings.HasPrefix(f.Path, overlay2+"/") {
			continue
		}
		// SUID (not just SGID) owned by uid 0 is what yields host root; the file
		// must be executable by the "other" class so any reaching user can run it.
		if !f.SetUID() || f.UID != 0 || f.Mode&0o001 == 0 {
			continue
		}
		if t.MountOf(f.Path).BlockSetUID() {
			continue // a nosuid mount neutralises the bit
		}
		r, ok := t.Reach(f.Path, probe.Audience{World: true}, "root")
		if !ok {
			continue
		}
		return probe.Finding{
			Path:     overlay2,
			Evidence: fmt.Sprintf("the Docker data-root is traversable by a non-root user, exposing a SUID-root binary from a container layer on the host (CVE-2021-41091): %s (%s %s)", f.Path, f.ModeString(), f.OwnerString()),
			Actor:    r.Scope,
			Gains:    "root",
			Effect:   "execute the container layer's SUID-root binary directly on the host and become root",
			Command:  "remove the setuid bit and rebuild the image without it; restrict the Docker data-root",
			Exploit:  f.Path + "   # SUID-root: run it on the host (e.g. with -p for a shell) to become root",
			Sev:      probe.SevCritical,
		}, true
	}

	// Unconfirmed: no SUID-root binary present now, but a layer's diff is
	// traversable by a non-root user, so one dropped later would be exploitable.
	for _, e := range t.Entries(overlay2) {
		if !e.IsDir() {
			continue
		}
		diff := overlay2 + "/" + e.Name() + "/diff"
		if perm, err := t.Stat(diff); err != nil || !perm.IsDir {
			continue
		}
		r, ok := t.Reach(diff, probe.Audience{World: true}, "root")
		if !ok {
			continue
		}
		return probe.Finding{
			Path:     diff,
			Evidence: "a Docker container layer's diff directory is traversable by a non-root user; a SUID-root binary dropped here by a container would be executable on the host (CVE-2021-41091) - unconfirmed: none present now",
			Actor:    r.Scope,
			Gains:    "root",
			Effect:   "if a container stores a SUID-root binary in this layer, execute it on the host to become root",
			Command:  "restrict the Docker data-root so non-root users cannot traverse it (chmod o-rx on /var/lib/docker and the overlay2 tree)",
			Confirm:  "ls -l " + diff + "   # check for SUID-root files a container may have left here",
			Sev:      probe.SevLow,
		}, true
	}
	return probe.Finding{}, false
}

// dockerDataRoots lists the Docker data-root directories to inspect: the default
// /var/lib/docker, plus any "data-root" (or legacy "graph") set in daemon.json
// and any --data-root / -g / --graph on the dockerd command line. Duplicates and
// empty values are dropped.
func dockerDataRoots(t probe.Target) []string {
	seen := map[string]bool{}
	var roots []string
	add := func(p string) {
		if p == "" {
			return
		}
		p = path.Clean(p)
		if !seen[p] {
			seen[p] = true
			roots = append(roots, p)
		}
	}
	add(defaultDataDir)
	if raw, err := t.Read(daemonJSON); err == nil {
		var cfg struct {
			DataRoot string `json:"data-root"`
			Graph    string `json:"graph"`
		}
		if json.Unmarshal([]byte(raw), &cfg) == nil {
			add(cfg.DataRoot)
			add(cfg.Graph)
		}
	}
	if dockerInstalled(t) {
		for _, p := range dockerdDataRootFromCmdline(t) {
			add(p)
		}
	}
	return roots
}

// dockerdDataRootFromCmdline reads the running dockerd's argument vector from
// /proc/<pid>/cmdline and returns any --data-root / --graph / -g value, so a
// daemon pointed at a non-default directory is still inspected.
func dockerdDataRootFromCmdline(t probe.Target) []string {
	var out []string
	for _, e := range t.Entries("/proc") {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue // not a pid directory
		}
		raw, err := t.Read("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		args := strings.Split(raw, "\x00")
		if len(args) == 0 || path.Base(args[0]) != "dockerd" {
			continue
		}
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--data-root" || a == "--graph" || a == "-g":
				if i+1 < len(args) {
					out = append(out, args[i+1])
				}
			case strings.HasPrefix(a, "--data-root="):
				out = append(out, strings.TrimPrefix(a, "--data-root="))
			case strings.HasPrefix(a, "--graph="):
				out = append(out, strings.TrimPrefix(a, "--graph="))
			}
		}
	}
	return out
}

// remapped reports whether userns-remap is on and the subuid map is populated.
func remapped(t probe.Target) bool {
	content, err := t.Read(daemonJSON)
	if err != nil || !strings.Contains(content, "userns-remap") {
		return false
	}
	sub, err := t.Read(subuidFile)
	return err == nil && strings.TrimSpace(sub) != ""
}
