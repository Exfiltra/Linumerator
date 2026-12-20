// Package pathdirs implements check T-16: writable directories on the command
// search path.
//
// A root shell, a cron job or a systemd service usually runs bare command names
// ("tar", "ip", a helper script) that the shell resolves against $PATH. If an
// unprivileged user can write to one of those directories, they can drop a binary
// under a name root will invoke — or replace an existing one — and have it run as
// root. The outcome is therefore arbitrary command execution as root.
package pathdirs

import (
	"sort"

	"linumerator/checks/probe"
)

// searchPath is the default system command search path. A writable directory here
// is a root-code-execution primitive. ~/bin and user paths are out of scope: those
// are the user's own.
var searchPath = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

const effect = "plant or replace a binary that a root cron job, service or admin shell then runs -> run any command as root"

// Check reports writable directories on the system command search path.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding
	seen := map[string]bool{}

	for _, dir := range searchPath {
		perm, err := t.Stat(dir)
		if err != nil || !perm.IsDir {
			continue // absent or not a directory: nothing to plant into
		}

		f, ok := t.Writable(perm, effect)
		if !ok {
			continue // only root (or nobody) can write it: safe
		}
		if seen[perm.Path] {
			continue
		}
		seen[perm.Path] = true

		// State the outcome explicitly: code execution as root.
		f.Capabilities = []probe.Capability{{
			Kind:    "command",
			Command: "cp /tmp/payload " + dir + "/<name-root-runs>   # executed as root when a root process invokes <name-root-runs>",
		}}
		findings = append(findings, f)
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].Path < findings[j].Path })
	return probe.Verdict(t.Report(findings))
}
