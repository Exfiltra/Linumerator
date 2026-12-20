// Package docker implements check T-12.
//
// Anyone who can reach the Docker daemon can start a container that mounts the
// host filesystem and so becomes root. This reports the accounts that can do
// that: members of the docker group (whether listed in the group or holding it
// as their primary group) and anyone when the socket is writable.
//
// This replaces a version that reported "Docker not installed" whenever the
// daemon was merely stopped, and that missed users whose primary group is docker
// and a world-writable docker socket.
package docker

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

const (
	socket     = "/var/run/docker.sock"
	binary     = "/usr/bin/docker"
	daemonJSON = "/etc/docker/daemon.json"
	subuidFile = "/etc/subuid"
)

// socketPaths are where the daemon socket may live. /var/run is usually a symlink to
// /run, but not on every host, so both are checked and deduplicated by real path.
var socketPaths = []string{"/var/run/docker.sock", "/run/docker.sock"}

const effect = "start a container that mounts the host filesystem and become root"
const abuse = "docker run -v /:/mnt --rm -it alpine chroot /mnt sh   # then: passwd root, or edit /mnt/etc/sudoers"

// Check reports accounts that can escalate through Docker.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	if !installed(t) {
		return false, "Not exploitable"
	}
	// userns-remap is a daemon default, not a restriction on the caller: a client who
	// can reach the daemon can request --userns=host for a single container and still
	// land as host root. So it does not clear the finding; it only annotates it.
	remap := remapped(t)

	var findings []probe.Finding

	// A writable socket means any account, not just the docker group. The socket is a
	// Unix socket (StatFile would reject it as non-regular), so stat it directly and
	// require the socket mode; a plain file at this path is not the daemon.
	seen := map[string]bool{}
	for _, p := range socketPaths {
		perm, err := t.Stat(p)
		if err != nil || perm.Mode&os.ModeSocket == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(t.Path(p))
		if err != nil {
			real = t.Path(p)
		}
		if seen[real] {
			continue // same socket reached via /var/run -> /run symlink
		}
		seen[real] = true
		if f, writable := t.Writable(perm, effect); writable {
			f.Command = abuse
			findings = append(findings, f)
		}
	}

	for _, user := range t.UnprivilegedMembers("docker") {
		ev := "account " + user + " is in the docker group"
		if remap {
			ev += " (userns-remap is set, but a daemon client can disable it per container)"
		}
		findings = append(findings, probe.Finding{
			Path:     socket,
			Evidence: ev,
			Actor:    "user " + user,
			Gains:    "root",
			Effect:   effect,
			Command:  abuse,
		})
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].Evidence < findings[j].Evidence })
	return probe.Verdict(t.Report(findings))
}

// installed reports whether Docker is present at all - by socket, binary or
// config - rather than by running "docker version", which also fails when the
// daemon is simply stopped.
func installed(t probe.Target) bool {
	return t.Exists(socket) || t.Exists(binary) || t.Exists(daemonJSON) || t.Exists("/usr/bin/dockerd")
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
