// Package sysconfig implements check T-19: system security configuration.
//
// It merges three posture surfaces that were previously separate checks:
//
//   - Kernel sysctls (/proc/sys): fs.protected_symlinks and fs.protected_hardlinks
//     (link tricks in shared sticky directories such as /tmp that redirect a root
//     process's reads or writes), fs.suid_dumpable=1 (setuid processes dump memory
//     to a file the user can read), and kernel.randomize_va_space (ASLR).
//   - Mandatory Access Control: whether SELinux or AppArmor is enforcing.
//   - /etc/login.defs: a default UMASK that leaves new files world-writable.
//
// Every finding is a host-configuration note (Actor and Gains empty, so no "who:"
// line) with an explicit severity. Settings that only reduce kernel attack
// surface, need root or a console, or are covered by another check (ptrace_scope
// by T-03) are deliberately not reported; mount options and the /proc hidepid
// option were dropped and the real command-line-credential risk moved to T-17.
// See docs/T-19-system-security-configuration.md.
package sysconfig

import (
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// Check evaluates the host's system security configuration.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	readable := false
	var findings []probe.Finding

	kf, kernelReadable := checkKernelSysctls(t)
	readable = readable || kernelReadable
	findings = append(findings, kf...)

	mf, macInspectable := checkMACPosture(t)
	readable = readable || macInspectable
	findings = append(findings, mf...)

	lf, loginReadable := checkLoginDefs(t)
	readable = readable || loginReadable
	findings = append(findings, lf...)

	if !readable {
		return probe.Unavailable("kernel sysctls, /sys MAC state and /etc/login.defs are all unreadable; cannot evaluate system security configuration")
	}
	return probe.Verdict(t.Report(findings))
}

func readInt(t probe.Target, path string, readableCount *int) (int, bool) {
	raw, err := t.Read(path)
	if err != nil {
		return 0, false
	}
	val, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, false
	}
	*readableCount++
	return val, true
}

func postureFinding(path, evidence, effect, command string, sev probe.Severity) probe.Finding {
	return probe.Finding{
		Path:     path,
		Evidence: evidence,
		Effect:   effect,
		Command:  command,
		// The precondition is the setting's value, not the mode of the /proc or
		// /etc file, so read it rather than the default `namei -l`.
		Confirm: "cat " + probe.ShellQuote(path),
		Sev:     sev,
	}
}

func stripInlineComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx]
	}
	return line
}
