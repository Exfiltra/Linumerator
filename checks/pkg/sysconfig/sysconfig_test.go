package sysconfig

import (
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

// secureSysctls writes the three fs knobs and ASLR at their secure values.
func secureSysctls(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		Write("/proc/sys/fs/protected_symlinks", 0o444, "1\n").
		Write("/proc/sys/fs/protected_hardlinks", 0o444, "1\n").
		Write("/proc/sys/fs/suid_dumpable", 0o444, "0\n").
		Write("/proc/sys/kernel/randomize_va_space", 0o444, "2\n")
}

func TestAllInputsMissingIsUnavailable(t *testing.T) {
	target := probe.Sandbox(t.TempDir(), nil)
	hit, reason := scan(target)
	if hit {
		t.Fatalf("expected hit=false when nothing is readable, got true: %s", reason)
	}
	msg, unavailable := probe.IsUnavailable(reason)
	if !unavailable {
		t.Fatalf("expected probe.Unavailable when sysctls, /sys and login.defs are absent, got: %q", reason)
	}
	if !strings.Contains(msg, "unreadable") || !strings.Contains(msg, "system security configuration") {
		t.Fatalf("unexpected unavailable message: %q", msg)
	}
}

func TestCorruptSysctlWithNothingElseIsUnavailable(t *testing.T) {
	env := probetest.New(t).
		Write("/proc/sys/fs/suid_dumpable", 0o444, "not-an-integer\n")
	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected hit=false, got true: %s", reason)
	}
	if _, ok := probe.IsUnavailable(reason); !ok {
		t.Fatalf("expected probe.Unavailable when nothing parses and no other surface is present, got %q", reason)
	}
}

func TestSecureSysctlsAloneClean(t *testing.T) {
	hit, reason := scan(secureSysctls(t).Target())
	if hit {
		t.Fatalf("expected clean verdict on secure sysctls, got: %s", probe.StripANSI(reason))
	}
	if _, unavailable := probe.IsUnavailable(reason); unavailable {
		t.Fatalf("unexpected Unavailable on a host with readable sysctls: %s", reason)
	}
}

func TestLinkProtectionsOffAreMediumAndOmitWhoLine(t *testing.T) {
	env := secureSysctls(t).
		Write("/proc/sys/fs/protected_symlinks", 0o444, "0\n").
		Write("/proc/sys/fs/protected_hardlinks", 0o444, "0\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit || strings.Count(plain, "severity: MEDIUM") != 2 ||
		!strings.Contains(plain, "/proc/sys/fs/protected_symlinks is 0") ||
		!strings.Contains(plain, "/proc/sys/fs/protected_hardlinks is 0") {
		t.Fatalf("expected two MEDIUM link-protection findings, got:\n%s", plain)
	}
	if strings.Contains(plain, "who:") {
		t.Fatalf("host-configuration finding must omit 'who:' line, got:\n%s", plain)
	}
}

func TestSuidDumpableOnlyDebugModeReported(t *testing.T) {
	env := secureSysctls(t).Write("/proc/sys/fs/suid_dumpable", 0o444, "1\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "/proc/sys/fs/suid_dumpable is 1") || !strings.Contains(plain, "severity: HIGH") {
		t.Fatalf("expected HIGH for suid_dumpable=1, got:\n%s", plain)
	}
	env = secureSysctls(t).Write("/proc/sys/fs/suid_dumpable", 0o444, "2\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("suid_dumpable=2 must not be reported, got:\n%s", probe.StripANSI(reason))
	}
}

func TestASLRReportedOnlyWhenDisabled(t *testing.T) {
	// 0 -> LOW finding.
	env := secureSysctls(t).Write("/proc/sys/kernel/randomize_va_space", 0o444, "0\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "/proc/sys/kernel/randomize_va_space is 0 (ASLR disabled") || probe.MaxSeverity(plain) != probe.SevLow {
		t.Fatalf("expected LOW ASLR finding at randomize_va_space=0, got:\n%s", plain)
	}
	// 1 (libraries only) and 2 (full) are clean.
	for _, v := range []string{"1\n", "2\n"} {
		env := secureSysctls(t).Write("/proc/sys/kernel/randomize_va_space", 0o444, v)
		if hit, reason := scan(env.Target()); hit {
			t.Fatalf("randomize_va_space=%q must be clean, got:\n%s", v, probe.StripANSI(reason))
		}
	}
}

func TestRemovedSysctlsNotReported(t *testing.T) {
	// Each at its weakest value. None is a direct path for a local user: they need
	// root or a console, only widen kernel attack surface, or are covered elsewhere
	// (ptrace_scope by T-03).
	env := secureSysctls(t).
		Write("/proc/sys/kernel/yama/ptrace_scope", 0o444, "0\n").
		Write("/proc/sys/kernel/kptr_restrict", 0o444, "0\n").
		Write("/proc/sys/kernel/dmesg_restrict", 0o444, "0\n").
		Write("/proc/sys/kernel/unprivileged_bpf_disabled", 0o444, "0\n").
		Write("/proc/sys/kernel/unprivileged_userns_clone", 0o444, "1\n").
		Write("/proc/sys/user/max_user_namespaces", 0o444, "15000\n").
		Write("/proc/sys/kernel/perf_event_paranoid", 0o444, "-1\n").
		Write("/proc/sys/kernel/kexec_load_disabled", 0o444, "0\n").
		Write("/proc/sys/fs/protected_regular", 0o444, "0\n").
		Write("/proc/sys/fs/protected_fifos", 0o444, "0\n").
		Write("/proc/sys/vm/mmap_min_addr", 0o444, "0\n").
		Write("/proc/sys/kernel/sysrq", 0o444, "1\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("removed settings must not be reported, got:\n%s", probe.StripANSI(reason))
	}
}

func TestSELinuxPermissiveAndConfigFallback(t *testing.T) {
	envLive := probetest.New(t).Write("/sys/fs/selinux/enforce", 0o444, "0\n")
	hit, reason := scan(envLive.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "/sys/fs/selinux/enforce is 0") || probe.MaxSeverity(plain) != probe.SevMedium {
		t.Fatalf("expected MEDIUM finding for permissive SELinux, got:\n%s", plain)
	}
	if strings.Count(plain, "severity:") != 1 {
		t.Fatalf("expected exactly 1 MAC finding (no double fallback), got:\n%s", plain)
	}

	envCfg := probetest.New(t).Write("/etc/selinux/config", 0o644, "# comment\nSELINUX=disabled\nSELINUXTYPE=targeted\n")
	hit2, reason2 := scan(envCfg.Target())
	plain2 := probe.StripANSI(reason2)
	if !hit2 || !strings.Contains(plain2, "neither SELinux nor AppArmor is enforcing") {
		t.Fatalf("expected generic MAC finding when SELINUX=disabled, got:\n%s", plain2)
	}
}

func TestAppArmorEnabledUnreadableProfilesCleanAndEmptyProfilesMedium(t *testing.T) {
	envActive := probetest.New(t).Write("/sys/module/apparmor/parameters/enabled", 0o444, "Y\n")
	if hit, reason := scan(envActive.Target()); hit {
		t.Fatalf("expected enabled=Y without readable profiles not to false-flag, got:\n%s", probe.StripANSI(reason))
	}

	envLoaded := probetest.New(t).
		Write("/sys/module/apparmor/parameters/enabled", 0o444, "Y\n").
		Write("/sys/kernel/security/apparmor/profiles", 0o440, "/usr/sbin/sshd (enforce)\n")
	if hit, reason := scan(envLoaded.Target()); hit {
		t.Fatalf("expected loaded AppArmor profile to pass, got:\n%s", probe.StripANSI(reason))
	}

	envEmpty := probetest.New(t).
		Write("/sys/module/apparmor/parameters/enabled", 0o444, "Y\n").
		Write("/sys/kernel/security/apparmor/profiles", 0o440, "\n")
	hit, reason := scan(envEmpty.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "zero profiles are loaded") || probe.MaxSeverity(plain) != probe.SevMedium {
		t.Fatalf("expected MEDIUM finding for empty AppArmor profiles, got:\n%s", plain)
	}
}

func TestNeitherMACActiveWhenSysInspectable(t *testing.T) {
	env := probetest.New(t).Write("/sys/module/apparmor/parameters/enabled", 0o444, "N\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "/sys/kernel/security neither SELinux nor AppArmor is enforcing") {
		t.Fatalf("expected neither-MAC finding when AppArmor=N and SELinux absent, got:\n%s", plain)
	}
	if probe.MaxSeverity(plain) != probe.SevMedium {
		t.Fatalf("expected MEDIUM severity, got %v", probe.MaxSeverity(plain))
	}
	if strings.Contains(plain, "cat '/sys/kernel/security'") {
		t.Fatalf("confirm must not cat a directory (/sys/kernel/security), got:\n%s", plain)
	}
}

func TestSELinuxConfigEnforcingAndPermissiveWhenSysAbsent(t *testing.T) {
	envEnf := probetest.New(t).Write("/etc/selinux/config", 0o644, "SELINUX=enforcing\n")
	if hit, reason := scan(envEnf.Target()); hit {
		t.Fatalf("expected SELINUX=enforcing config fallback to pass, got:\n%s", probe.StripANSI(reason))
	}

	envPerm := probetest.New(t).Write("/etc/selinux/config", 0o644, "SELINUX=\"permissive\"\n")
	hit, reason := scan(envPerm.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "/etc/selinux/config sets SELINUX=permissive") || probe.MaxSeverity(plain) != probe.SevMedium {
		t.Fatalf("expected MEDIUM finding for SELINUX=permissive in config, got:\n%s", plain)
	}
}

func TestLoginDefsWorldWritableUmaskHighOnly(t *testing.T) {
	for _, mask := range []string{"000", "020"} {
		env := probetest.New(t).Write("/etc/login.defs", 0o644, "UMASK "+mask+"\n")
		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || !strings.Contains(plain, "sets UMASK "+mask) || probe.MaxSeverity(plain) != probe.SevHigh {
			t.Fatalf("expected HIGH finding for UMASK %s, got:\n%s", mask, plain)
		}
	}
	for _, body := range []string{"# UMASK 000\nUMASK 022\n", "UMASK 002\n", "UMASK 027\n", "UMASK 077\n"} {
		env := probetest.New(t).Write("/etc/login.defs", 0o644, body)
		if hit, reason := scan(env.Target()); hit {
			t.Fatalf("login.defs %q must be clean, got:\n%s", body, probe.StripANSI(reason))
		}
	}
}

func TestRemovedLoginDefsItemsNotReported(t *testing.T) {
	// UMASK 022 (world-write bit masked), ENCRYPT_METHOD DES and PASS_MIN_LEN 4
	// are no longer evaluated.
	env := probetest.New(t).
		Write("/sys/fs/selinux/enforce", 0o444, "1\n").
		Write("/etc/login.defs", 0o644, "UMASK 022\nENCRYPT_METHOD DES\nPASS_MIN_LEN 4\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("removed items must not be reported, got:\n%s", probe.StripANSI(reason))
	}
}

func TestSecureAcrossAllSurfacesClean(t *testing.T) {
	env := secureSysctls(t).
		Write("/sys/fs/selinux/enforce", 0o444, "1\n").
		Write("/etc/login.defs", 0o644, "UMASK 027\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("expected a fully secure host to be clean, got:\n%s", probe.StripANSI(reason))
	}
}

func TestAllThreeSurfacesInsecureAreMergedIntoOneCheck(t *testing.T) {
	// One sysctl (suid_dumpable=1 HIGH), ASLR off (LOW), MAC permissive (MEDIUM),
	// and a world-writable UMASK (HIGH) must all appear from the single check.
	env := secureSysctls(t).
		Write("/proc/sys/fs/suid_dumpable", 0o444, "1\n").
		Write("/proc/sys/kernel/randomize_va_space", 0o444, "0\n").
		Write("/sys/fs/selinux/enforce", 0o444, "0\n").
		Write("/etc/login.defs", 0o644, "UMASK 000\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit {
		t.Fatalf("expected findings, got clean:\n%s", plain)
	}
	for _, want := range []string{
		"/proc/sys/fs/suid_dumpable is 1",
		"randomize_va_space is 0 (ASLR disabled",
		"/sys/fs/selinux/enforce is 0",
		"sets UMASK 000",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("expected merged check to report %q, got:\n%s", want, plain)
		}
	}
	if probe.MaxSeverity(plain) != probe.SevHigh {
		t.Fatalf("expected max severity HIGH, got %v:\n%s", probe.MaxSeverity(plain), plain)
	}
}
