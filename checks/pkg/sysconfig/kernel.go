package sysconfig

import (
	"strconv"

	"linumerator/checks/probe"
)

const (
	knobProtectedSymlinks  = "/proc/sys/fs/protected_symlinks"
	knobProtectedHardlinks = "/proc/sys/fs/protected_hardlinks"
	knobSuidDumpable       = "/proc/sys/fs/suid_dumpable"
	knobASLR               = "/proc/sys/kernel/randomize_va_space"
)

// checkKernelSysctls evaluates the kernel sysctls that open a direct path for a
// local user. The second return reports whether at least one value was readable,
// so a host where /proc/sys is masked does not count as evaluated.
func checkKernelSysctls(t probe.Target) ([]probe.Finding, bool) {
	readableCount := 0
	var findings []probe.Finding

	if val, ok := readInt(t, knobProtectedSymlinks, &readableCount); ok && val < 1 {
		findings = append(findings, postureFinding(
			knobProtectedSymlinks,
			"is "+strconv.Itoa(val)+" (expected: 1)",
			"allows /tmp symlink race attacks in world-writable sticky directories against privileged processes",
			"cat /proc/sys/fs/protected_symlinks   # fix: sysctl -w fs.protected_symlinks=1 (persist in /etc/sysctl.d/99-security.conf)",
			probe.SevMedium,
		))
	}

	if val, ok := readInt(t, knobProtectedHardlinks, &readableCount); ok && val < 1 {
		findings = append(findings, postureFinding(
			knobProtectedHardlinks,
			"is "+strconv.Itoa(val)+" (expected: 1)",
			"allows hardlink attacks pinning setuid binaries or protected files owned by other users",
			"cat /proc/sys/fs/protected_hardlinks   # fix: sysctl -w fs.protected_hardlinks=1 (persist in /etc/sysctl.d/99-security.conf)",
			probe.SevMedium,
		))
	}

	// suid_dumpable 2 (suidsafe, the Ubuntu and RHEL default) writes the dump
	// root-only or hands it to a root crash handler, so it is not reported.
	if val, ok := readInt(t, knobSuidDumpable, &readableCount); ok && val == 1 {
		findings = append(findings, postureFinding(
			knobSuidDumpable,
			"is 1 (debug mode; expected: 0 or 2)",
			"setuid processes dump core without safety restrictions, leaking /etc/shadow hashes or key material from memory",
			"cat /proc/sys/fs/suid_dumpable   # fix: sysctl -w fs.suid_dumpable=0 (persist in /etc/sysctl.d/99-security.conf)",
			probe.SevHigh,
		))
	}

	// ASLR (formerly check T-14). 0 disables it; 1 (libraries only) and 2 (full)
	// are not reported.
	if val, ok := readInt(t, knobASLR, &readableCount); ok && val == 0 {
		findings = append(findings, postureFinding(
			knobASLR,
			"is 0 (ASLR disabled; expected: 2)",
			"address-space layout randomisation is off, making memory-corruption exploits far more reliable",
			"cat /proc/sys/kernel/randomize_va_space   # fix: sysctl -w kernel.randomize_va_space=2 (persist in /etc/sysctl.d/99-security.conf)",
			probe.SevLow,
		))
	}

	return findings, readableCount > 0
}
