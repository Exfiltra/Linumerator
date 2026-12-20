// Package capabilities implements check T-06.
//
// Documentation: docs/T-06-dangerous-file-capabilities.md
package capabilities

import (
	"path"
	"path/filepath"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// tool is the supported way to read file capabilities without parsing xattrs.
const tool = "getcap"

// getcapPaths are where libcap installs getcap across distros. They are tried before a
// bare PATH lookup, because a normal user's PATH on Debian does not include /usr/sbin,
// so a low-privilege run would otherwise fail to find getcap even when libcap is present.
var getcapPaths = []string{"/usr/sbin/getcap", "/sbin/getcap", "/usr/bin/getcap", "/bin/getcap"}

// searchPaths are scanned recursively. They cover the system binary directories, the
// library and helper-program locations, the application and data locations where vendor
// apps and virtualenvs live, and the shared scratch directories - the places a package
// or an administrator may have set a file capability.
var searchPaths = []string{
	// system binaries
	"/usr/bin", "/bin", "/usr/sbin", "/sbin",
	"/usr/local/bin", "/usr/local/sbin",
	// libraries and helper programs
	"/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/local/lib",
	// application and data locations
	"/opt", "/srv", "/home", "/root", "/snap",
	// scratch
	"/tmp", "/var/tmp", "/dev/shm",
}

// getcapBinary resolves getcap to an absolute path when one exists, falling back to a
// PATH lookup. This keeps the check working for a low-privilege run whose PATH omits
// /usr/sbin.
func getcapBinary(t probe.Target) string {
	for _, p := range getcapPaths {
		if t.Exists(p) {
			return p
		}
	}
	return tool
}

// dangerousCap pairs a capability's effect and its severity with a description of
// how it is abused. The command describes the technique in terms of the capability
// itself, not a fabricated flag on the binary: a capability-carrying binary varies
// (an interpreter can be driven directly; a purpose-built tool needs a matching
// weakness), so we state what the capability enables through that binary rather
// than invent an invocation that may not exist.
type dangerousCap struct {
	effect  string
	sev     probe.Severity
	command func(bin string) string
	gains   string // what the actor ends up with, for the "who -> gains" line
}

// capActor is who can abuse a file capability: anyone able to execute the file.
// File capabilities are granted on the binary, so no sudo rule or group gates
// them - running the program is enough.
const capActor = "any user who can execute the file"

// dangerous lists the capabilities that cross a privilege boundary on their own.
// Narrower ones (cap_net_raw on ping, cap_sys_time on hwclock) are ordinary
// system plumbing and are deliberately not reported. Each entry carries its own
// severity and the identity the actor gains: every capability here reaches root
// except cap_dac_read_search (read-only) and cap_setgid (a privileged group, rated
// HIGH). The actor is always "anyone who can
// execute the file" (capActor); severity is set explicitly because a file
// capability has no run-as victim for the renderer to classify from.
var dangerous = map[string]dangerousCap{
	"cap_setuid": {"call setuid(0) and become root", probe.SevCritical,
		func(b string) string {
			return b + " can call setuid(0); if it runs attacker-supplied code it execs a root shell"
		}, "root"},
	"cap_setgid": {"set its gid to any group, including shadow and docker", probe.SevHigh,
		func(b string) string {
			return b + " can assume gid 0 or a powerful group (disk, shadow, docker) and escalate through it"
		}, "a privileged group (disk/shadow/docker), then root"},
	"cap_setpcap": {"grant itself any other capability, cap_setuid included", probe.SevCritical,
		func(b string) string { return b + " can add cap_setuid to its own ambient set, then setuid(0)" }, "root"},
	"cap_sys_admin": {"mount filesystems, ptrace and reboot: effectively root", probe.SevCritical,
		func(b string) string {
			return b + " with cap_sys_admin can mount a crafted device, ptrace, or escape via /proc - effectively root"
		}, "root"},
	"cap_sys_module": {"load a kernel module, whose code runs as root", probe.SevCritical,
		func(b string) string { return b + " can load a kernel module whose code runs as root" }, "root"},
	"cap_sys_rawio": {"read and write physical memory", probe.SevCritical,
		func(b string) string {
			return b + " can read and write physical memory (/dev/mem) to overwrite credentials"
		}, "root"},
	"cap_dac_override": {"read and write any file, /etc/shadow included", probe.SevCritical,
		func(b string) string {
			return b + " can overwrite any file - append a root account to /etc/passwd, or edit /etc/shadow"
		}, "root"},
	"cap_dac_read_search": {"read any file, /etc/shadow included", probe.SevMedium,
		func(b string) string { return b + " can read any file, /etc/shadow included, to crack offline" },
		"root-level read of any file (e.g. /etc/shadow, then crack offline)"},
	"cap_sys_ptrace": {"inject code into any debuggable process, root's included", probe.SevCritical,
		func(b string) string {
			return b + " can attach to a root-owned process and inject code that runs as root"
		}, "root"},
	"cap_chown": {"hand a protected file to yourself and rewrite it", probe.SevCritical,
		func(b string) string {
			return b + " can chown a sensitive file (e.g. /etc/shadow) to you, then rewrite it"
		}, "root"},
	"cap_fowner": {"bypass file-ownership checks: chmod or clear the immutable flag on any file, e.g. make /etc/passwd world-writable and add a root user", probe.SevCritical,
		func(b string) string {
			return b + " can bypass ownership checks: chmod /etc/passwd world-writable, then add a root account"
		}, "root"},
}

// allCapsEffect describes "=ep" (and "all=ep"): every capability at once.
const allCapsEffect = "hold every capability at once, which is unconstrained root"

// expectedCaps allowlists capability-carrying binaries that ship this way by design
// on RHEL/Fedora: the rootless-container helpers from shadow-utils. They carry the
// capability only to write a uid/gid map within the caller's /etc/subuid|subgid
// allocation (which root alone grants) and refuse to map uid/gid 0, so they are NOT
// an arbitrary-root primitive - flagging them is a false positive on every stock
// RHEL/Fedora install. (On Debian/Ubuntu these ship setuid-root instead, so T-06
// never sees them there.) Matched by basename AND a standard bin path below, so a
// renamed copy, or one planted outside the system directories, is still reported.
var expectedCaps = map[string]string{
	"newuidmap": "cap_setuid",
	"newgidmap": "cap_setgid",
}

// stdBinDirs are the packaged locations an allowlisted capability binary may sit in.
var stdBinDirs = map[string]bool{
	"/usr/bin": true, "/bin": true, "/usr/sbin": true, "/sbin": true,
}

// allowlistedCap reports whether file carrying capability name is a known-benign
// packaged binary (expectedCaps) at a standard path - in which case T-06 must not
// flag it. A match of the same capability on any other basename or path still fires.
func allowlistedCap(file, name string) bool {
	if want, ok := expectedCaps[path.Base(file)]; ok && want == name {
		return stdBinDirs[path.Dir(file)]
	}
	return false
}

// Check reports binaries that carry a capability which is enough to
// become root, with no password and no exploit.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	args := []string{"-r"}
	seen := map[string]bool{}
	for _, dir := range searchPaths {
		if !t.Exists(dir) {
			continue // skip missing dirs so getcap does not print errors for them
		}
		// On merged-/usr hosts /bin -> /usr/bin (etc.); resolve so the same directory
		// is not scanned twice (which would double-report via different path spellings).
		real, err := filepath.EvalSymlinks(t.Path(dir))
		if err != nil {
			real = t.Path(dir)
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		args = append(args, t.Path(dir))
	}

	output, err := t.Command(getcapBinary(t), args...)
	if err != nil && strings.TrimSpace(output) == "" {
		return probe.Unavailable("%s is unavailable: install libcap before trusting this check", tool)
	}

	findings := parse(output)

	// A nosuid mount disables file capabilities exactly as it disables the setuid
	// bit, so a capability on such a mount (a nosuid /tmp or /dev/shm) cannot
	// elevate anyone. T-04 and T-05 already apply this guard; do the same here.
	kept := findings[:0]
	for _, f := range findings {
		if t.MountOf(f.Path).BlockSetUID() {
			continue
		}
		kept = append(kept, f)
	}
	findings = kept

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path == findings[j].Path {
			return findings[i].Evidence < findings[j].Evidence
		}
		return findings[i].Path < findings[j].Path
	})

	return probe.Verdict(t.Report(findings))
}

// parse turns "getcap" output into findings. It handles every textual form the
// different libcap versions emit:
//
//	/x cap_setuid=ep                 modern, one capability
//	/x cap_setuid,cap_net_raw=ep     modern, capabilities grouped by shared flags
//	/x =ep                           modern, "all capabilities"
//	/x = cap_setuid+ep               libcap < 2.41, " = " separator and + operator
//
// Only a capability that ends up effective or permitted is reported: an
// inheritable-only set (cap_setuid=i) cannot be raised by an unprivileged caller,
// so reporting it would be a false positive.
func parse(output string) []probe.Finding {
	var findings []probe.Finding

	for _, line := range strings.Split(output, "\n") {
		file, capText, ok := splitLine(line)
		if !ok {
			continue
		}

		// libcap >= 2.41 prints a namespaced file capability with a "[rootid=N]"
		// suffix. Such a capability only applies inside the user namespace whose root
		// is uid N, so it is not a host escalation; skip the whole line.
		if strings.Contains(capText, "[rootid=") {
			continue
		}

		for _, clause := range strings.Fields(capText) {
			names, grantsEP := parseClause(clause)
			if !grantsEP {
				continue
			}
			for _, name := range names {
				if name == "all" {
					findings = append(findings, probe.Finding{
						Path: file, Evidence: "carries " + clause + " (all capabilities)",
						Actor:   capActor,
						Gains:   "root",
						Effect:  allCapsEffect,
						Command: file + " holds every capability: call setuid(0) and exec a root shell",
						Sev:     probe.SevCritical,
					})
					continue
				}
				if allowlistedCap(file, name) {
					// A packaged rootless-container helper carrying the capability it
					// ships with by design (newuidmap/cap_setuid, newgidmap/cap_setgid
					// at a standard path): not an escalation primitive - skip it.
					continue
				}
				if cap, dangerousName := dangerous[name]; dangerousName {
					// Evidence names the specific capability (not just the shared
					// clause), so a clause with several dangerous capabilities - e.g.
					// "cap_dac_override,cap_sys_ptrace+ep" - yields one finding per
					// capability instead of collapsing to one in dedupe.
					findings = append(findings, probe.Finding{
						Path: file, Evidence: "carries " + name + " (" + clause + ")",
						Actor:   capActor,
						Gains:   cap.gains,
						Effect:  cap.effect,
						Command: cap.command(file),
						Sev:     cap.sev,
					})
				}
			}
		}
	}

	return probe.Dedupe(findings)
}

// splitLine separates a getcap line into the binary and its capability text,
// absorbing the " = " separator that libcap < 2.41 prints.
func splitLine(line string) (string, string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "/") {
		return "", "", false
	}
	rest := fields[1:]
	if rest[0] == "=" { // old "file = cap_x+ep"
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return "", "", false
	}
	return fields[0], strings.Join(rest, " "), true
}

// parseClause reads one capability clause ("cap_a,cap_b=ep", "=ep",
// "cap_x+ep-i") into its capability names and whether the effective or permitted
// flag is granted. An empty name list, or the name "all", means every capability.
func parseClause(clause string) (names []string, grantsEP bool) {
	opIndex := strings.IndexAny(clause, "=+-")
	if opIndex < 0 {
		return nil, false
	}

	namePart := strings.ToLower(clause[:opIndex])
	if namePart == "" || namePart == "all" {
		names = []string{"all"}
	} else {
		for _, n := range strings.Split(namePart, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}

	return names, grantsEffectiveOrPermitted(clause[opIndex:])
}

// grantsEffectiveOrPermitted evaluates a flag action string such as "=ep",
// "+ep", "+e-i" and reports whether e or p is set once all actions are applied.
func grantsEffectiveOrPermitted(actions string) bool {
	set := map[rune]bool{}
	op := '='
	for _, c := range strings.ToLower(actions) {
		switch c {
		case '=', '+', '-':
			op = c
		case 'e', 'p', 'i':
			if op == '-' {
				delete(set, c)
			} else {
				set[c] = true
			}
		}
	}
	return set['e'] || set['p']
}
