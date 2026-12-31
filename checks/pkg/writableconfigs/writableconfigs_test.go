package writableconfigs

import (
	"strings"
	"testing"
	"unsafe"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

// stockEnv is a distribution-default layout: every critical config and
// drop-in directory is root-owned and not writable by others.
func stockEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001, "bob": 1002, "devs": 1500}).
		Mkdir("/etc", 0o755).
		Write("/etc/sudoers", 0o440, "root ALL=(ALL) ALL\n").
		Mkdir("/etc/sudoers.d", 0o750).
		Mkdir("/etc/pam.d", 0o755).
		Write("/etc/pam.d/sshd", 0o644, "auth required pam_unix.so\n").
		Write("/etc/pam.d/su", 0o644, "auth sufficient pam_rootok.so\n").
		Mkdir("/etc/security", 0o755).
		Write("/etc/security/limits.conf", 0o644, "# limits\n").
		Mkdir("/etc/udev/rules.d", 0o755).
		Mkdir("/etc/apt/apt.conf.d", 0o755).
		Write("/etc/apt/apt.conf.d/20auto-upgrades", 0o644, "APT::Periodic::Update-Package-Lists \"1\";\n").
		Mkdir("/etc/polkit-1/rules.d", 0o755).
		Mkdir("/boot/grub", 0o755).
		Write("/boot/grub/grub.cfg", 0o444, "menuentry 'x' {}\n")
}

func plain(reason string) string { return probe.StripANSI(reason) }

func mustFind(t *testing.T, name string, env *probetest.Env, wantSev probe.Severity, wants ...string) string {
	t.Helper()
	hit, reason := scan(env.Target())
	p := plain(reason)
	if !hit {
		t.Fatalf("%s: expected a finding, got:\n%s", name, p)
	}
	if got := probe.MaxSeverity(p); got != wantSev {
		t.Errorf("%s: max severity %v, want %v:\n%s", name, got, wantSev, p)
	}
	for _, w := range wants {
		if !strings.Contains(p, w) {
			t.Errorf("%s: output missing %q:\n%s", name, w, p)
		}
	}
	return p
}

func TestStockLayoutIsClean(t *testing.T) {
	if hit, reason := scan(stockEnv(t).Target()); hit {
		t.Fatalf("stock root-owned layout must be clean:\n%s", plain(reason))
	}
}

func TestEmptySandboxIsClean(t *testing.T) {
	if hit, reason := scan(probetest.New(t).Target()); hit {
		t.Fatalf("absent configuration must be clean:\n%s", plain(reason))
	}
}

func TestWorldWritablePamServiceFileIsCritical(t *testing.T) {
	mustFind(t, "pam-file", stockEnv(t).Chmod("/etc/pam.d/sshd", 0o666), probe.SevCritical,
		"/etc/pam.d/sshd is writable by any user on the system", "pam_permit.so")
}

func TestWritableSudoersSurfacesNotReported(t *testing.T) {
	// sudo refuses any sudoers file an unprivileged user can write (world-writable,
	// other-group-writable, or not root-owned), and a drop-in planted in a writable
	// /etc/sudoers.d is attacker-owned, which sudo also refuses. None is a root path,
	// so none is reported. Verified on all four VMs.
	cases := []struct {
		name string
		env  *probetest.Env
	}{
		{"writable sudoers.d dir", stockEnv(t).Chmod("/etc/sudoers.d", 0o777)},
		{"world-writable /etc/sudoers", stockEnv(t).Chmod("/etc/sudoers", 0o666)},
		{"world-writable sudoers.d file", stockEnv(t).Write("/etc/sudoers.d/custom", 0o666, "# x\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if hit, reason := scan(c.env.Target()); hit {
				t.Fatalf("%s must be suppressed (sudo ignores it):\n%s", c.name, plain(reason))
			}
		})
	}
}

func TestWritableLogrotateSurfacesNotReported(t *testing.T) {
	// logrotate is stricter than sudo: it refuses a group-root, world-writable, or
	// non-root-owned config and a planted drop-in. No non-root write is honoured, so
	// writable logrotate config is never a root path (VM-verified on all four VMs).
	withLogrotate := func() *probetest.Env {
		return stockEnv(t).
			Write("/etc/logrotate.conf", 0o644, "weekly\n").
			Mkdir("/etc/logrotate.d", 0o755).
			Write("/etc/logrotate.d/rsyslog", 0o644, "/var/log/syslog {}\n")
	}
	cases := []struct {
		name string
		env  *probetest.Env
	}{
		{"writable logrotate.d dir", withLogrotate().Chmod("/etc/logrotate.d", 0o777)},
		{"world-writable logrotate.conf", withLogrotate().Chmod("/etc/logrotate.conf", 0o666)},
		{"group-root-writable logrotate.conf", withLogrotate().Chmod("/etc/logrotate.conf", 0o664)},
		{"world-writable logrotate.d file", withLogrotate().Chmod("/etc/logrotate.d/rsyslog", 0o666)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if hit, reason := scan(c.env.Target()); hit {
				t.Fatalf("%s must be suppressed (logrotate ignores it):\n%s", c.name, plain(reason))
			}
		})
	}
}

func TestWritableEtcUsesLdPreloadPrimitive(t *testing.T) {
	// A writable /etc is root, but via /etc/ld.so.preload (the sudoers swap does not
	// work - the replacement is attacker-owned). The finding must describe that path.
	p := mustFind(t, "etc-writable", stockEnv(t).Chmod("/etc", 0o777), probe.SevCritical,
		"ld.so.preload")
	if strings.Contains(p, "ALL=(ALL) NOPASSWD") || strings.Contains(p, "mv /etc/sudoers") {
		t.Errorf("writable /etc command should use ld.so.preload, not a sudoers swap:\n%s", p)
	}
}

func TestWritableDirSuppressesDuplicateFileFindings(t *testing.T) {
	// A writable /etc/pam.d plus a writable file inside it: one directory
	// finding covers the same audience, the file finding is not repeated.
	p := mustFind(t, "pam-dir+file",
		stockEnv(t).Chmod("/etc/pam.d", 0o777).Chmod("/etc/pam.d/sshd", 0o666),
		probe.SevCritical, "/etc/pam.d is writable by any user on the system")
	if strings.Contains(p, "/etc/pam.d/sshd is writable") {
		t.Errorf("file finding inside an already-reported writable dir is duplicate noise:\n%s", p)
	}
}

func TestGroupWritableByAdminGroupNotReported(t *testing.T) {
	// root:sudo 0664: members of an admin group already hold root.
	env := stockEnv(t).WriteOwned("/etc/pam.d/custom", 0o664, 0, 27, "auth required pam_unix.so\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("group write by an admin group is not an escalation:\n%s", plain(reason))
	}
}

func TestGroupWritableByUnprivilegedGroupReported(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:\ndevs:x:1500:bob\n").
		WriteOwned("/etc/pam.d/custom", 0o664, 0, 1500, "auth required pam_unix.so\n")
	mustFind(t, "pam-group", env, probe.SevCritical, "/etc/pam.d/custom", "members of group devs")
}

func TestWritablePamExecHelperIsCritical(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/pam.d/common-session", 0o644, "session optional pam_exec.so /usr/local/bin/hook.sh\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/hook.sh", 0o777, "#!/bin/sh\n")
	mustFind(t, "pam_exec", env, probe.SevCritical,
		"/usr/local/bin/hook.sh is writable by any user on the system", "pam_exec.so (/etc/pam.d/common-session)")
}

func TestCommentedPamExecHelperIgnored(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/pam.d/common-session", 0o644, "# session optional pam_exec.so /usr/local/bin/hook.sh\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/hook.sh", 0o777, "#!/bin/sh\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("a commented-out pam_exec line runs nothing:\n%s", plain(reason))
	}
}

func TestWritableUdevRunHelperIsCritical(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/udev/rules.d/99-x.rules", 0o644, `ACTION=="add", KERNEL=="sdz", RUN+="/opt/u/run.sh %k"`+"\n").
		Mkdir("/opt/u", 0o755).
		Write("/opt/u/run.sh", 0o757, "#!/bin/sh\n")
	mustFind(t, "udev", env, probe.SevCritical,
		"/opt/u/run.sh is writable by any user on the system", "RUN+= (/etc/udev/rules.d/99-x.rules)")
}

func TestUdevBuiltinRunIgnored(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/udev/rules.d/60-x.rules", 0o644, `RUN{builtin}+="kmod load $env{MODALIAS}"`+"\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("RUN{builtin} names no external program:\n%s", plain(reason))
	}
}

func TestWritableGrubConfigIsHigh(t *testing.T) {
	// A GRUB change only runs after a reboot (or update-grub), which the writer
	// usually cannot trigger: HIGH, not CRITICAL.
	mustFind(t, "grub", stockEnv(t).Chmod("/boot/grub/grub.cfg", 0o666), probe.SevHigh,
		"/boot/grub/grub.cfg is writable by any user on the system")
	mustFind(t, "grub.d", stockEnv(t).Mkdir("/etc/grub.d", 0o777), probe.SevHigh,
		"/etc/grub.d is writable by any user on the system")
}

func TestSecurityConfWithoutRootPathNotReported(t *testing.T) {
	// limits, access/time rules, password quality and lockout policy weaken
	// defences but give no root: a writable copy is not a T-18 finding.
	for _, name := range []string{"limits.conf", "access.conf", "time.conf", "pwquality.conf", "faillock.conf"} {
		env := stockEnv(t).Write("/etc/security/"+name, 0o666, "# x\n")
		if hit, reason := scan(env.Target()); hit {
			t.Errorf("writable /etc/security/%s must not be reported:\n%s", name, plain(reason))
		}
	}
	env := stockEnv(t).Mkdir("/etc/security/limits.d", 0o755).Write("/etc/security/limits.d/90-x.conf", 0o666, "* hard core 0\n")
	if hit, reason := scan(env.Target()); hit {
		t.Errorf("writable limits.d drop-in must not be reported:\n%s", plain(reason))
	}
}

func TestSecurityConfWithRootPathReported(t *testing.T) {
	for _, name := range []string{"pam_env.conf", "namespace.conf", "group.conf"} {
		mustFind(t, name, stockEnv(t).Write("/etc/security/"+name, 0o666, "# x\n"), probe.SevCritical,
			"/etc/security/"+name+" is writable by any user on the system")
	}
}

func TestModulesLoadDirNotReported(t *testing.T) {
	// modules-load.d can only name modules already installed under /lib/modules.
	env := stockEnv(t).Mkdir("/etc/modules-load.d", 0o777).Write("/etc/modules-load.d/x.conf", 0o666, "dummy\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("writable modules-load.d must not be reported:\n%s", plain(reason))
	}
}

func TestWritableAptHookDirIsCritical(t *testing.T) {
	mustFind(t, "apt.conf.d", stockEnv(t).Chmod("/etc/apt/apt.conf.d", 0o777), probe.SevCritical,
		"/etc/apt/apt.conf.d is writable by any user on the system")
}

// --- /etc/security/capability.conf (pam_cap) ---
// VM-verified 2026-12-21 (Ubuntu 16.04, CentOS Stream 10): a cap_setuid grant
// was reported CRITICAL although no PAM stack loaded pam_cap.so.

func TestCapabilityConfDormantWithoutPamCap(t *testing.T) {
	env := stockEnv(t).Write("/etc/security/capability.conf", 0o644, "cap_setuid alice\n^cap_sys_admin bob\nnone *\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("capability.conf grants are dormant when no PAM file loads pam_cap.so:\n%s", plain(reason))
	}
}

func TestCapabilityConfCommentedPamCapIsDormant(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/pam.d/su", 0o644, "#auth optional pam_cap.so\nauth sufficient pam_rootok.so\n").
		Write("/etc/security/capability.conf", 0o644, "cap_setuid alice\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("a commented pam_cap.so line does not load the module:\n%s", plain(reason))
	}
}

func TestCapabilityConfAmbientGrantIsCritical(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/pam.d/su", 0o644, "auth optional pam_cap.so\nauth sufficient pam_rootok.so\n").
		Write("/etc/security/capability.conf", 0o644, "^cap_setuid alice\n")
	mustFind(t, "ambient", env, probe.SevCritical,
		"grants ^cap_setuid to alice (ambient; pam_cap.so loaded by /etc/pam.d/su)", "user alice -> root")
}

func TestCapabilityConfInheritableGrantIsMedium(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/pam.d/su", 0o644, "auth optional /usr/lib64/security/pam_cap.so\n").
		Write("/etc/security/capability.conf", 0o644, "cap_setuid alice\n")
	mustFind(t, "inheritable", env, probe.SevMedium,
		"grants cap_setuid to alice (inheritable only", "file inheritable set includes cap_setuid")
}

func TestCapabilityConfAdminAndHarmlessGrantsIgnored(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n").
		Write("/etc/pam.d/su", 0o644, "auth optional pam_cap.so\n").
		// alice is an admin (sudo group); cap_net_bind_service is not on the dangerous list;
		// "!cap_sys_module" drops a capability rather than granting it.
		Write("/etc/security/capability.conf", 0o644, "^cap_setuid alice\ncap_net_bind_service bob\n!cap_sys_module bob\nnone *\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("admin grants, harmless caps and bounding-set drops are not findings:\n%s", plain(reason))
	}
}

// --- append-only (chattr +a / FS_APPEND_FL) pam_exec helper targets (machine "Late") ---
// VM-verified on ext4 (Ubuntu 16.04) and XFS (CentOS Stream 10): an append-only
// file can be appended to (>>) by a writer but not overwritten (>) or renamed.

// withAppendOnly makes appendOnlyProbe report the given absolute paths as
// append-only for the duration of one test.
func withAppendOnly(t *testing.T, paths ...string) {
	t.Helper()
	orig := appendOnlyProbe
	set := map[string]bool{}
	for _, p := range paths {
		set[p] = true
	}
	appendOnlyProbe = func(_ probe.Target, abs string) (bool, bool) { return set[abs], true }
	t.Cleanup(func() { appendOnlyProbe = orig })
}

func TestAppendOnlyPamExecScriptAppends(t *testing.T) {
	// A writable, append-only pam_exec script is still a root path: append (>>) a
	// payload line, which runs when the script runs. The command must append, not
	// truncate, and the evidence must flag chattr +a.
	env := stockEnv(t).
		Write("/etc/pam.d/common-session", 0o644, "session optional pam_exec.so /usr/local/bin/hook.sh\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/hook.sh", 0o777, "#!/bin/sh\n")
	withAppendOnly(t, "/usr/local/bin/hook.sh")
	p := mustFind(t, "append-script", env, probe.SevCritical,
		"/usr/local/bin/hook.sh is writable by any user on the system", "append-only, chattr +a", ">> /usr/local/bin/hook.sh")
	if strings.Contains(p, "> /usr/local/bin/hook.sh && chmod +x") {
		t.Errorf("append-only helper must not use a truncating (>) command:\n%s", p)
	}
}

func TestAppendOnlyNonScriptSuppressed(t *testing.T) {
	// A writable, append-only file that is NOT a script (no shebang, e.g. an ELF):
	// it cannot be overwritten and appending bytes does not execute, so it is inert.
	env := stockEnv(t).
		Write("/etc/pam.d/common-session", 0o644, "session optional pam_exec.so /usr/local/bin/hook\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/hook", 0o777, "\x7fELF\x02\x01\x01\x00binary")
	withAppendOnly(t, "/usr/local/bin/hook")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("append-only non-script helper is inert, must not be reported:\n%s", plain(reason))
	}
}

func TestAppendOnlyInterpreterOperandNoShebangReported(t *testing.T) {
	// udev RUN+="/bin/sh <script>" runs the script through sh, so it needs no #!
	// line: appending a line to a writable chattr +a script runs it as root
	// (VM-verified, Ubuntu 16.04). It must not be suppressed as "not a script".
	env := stockEnv(t).
		Write("/etc/udev/rules.d/99-x.rules", 0o644, `ACTION=="add", KERNEL=="sdz", RUN+="/bin/sh /opt/u/helper"`+"\n").
		Mkdir("/opt/u", 0o755).
		Write("/opt/u/helper", 0o666, "logger plugged\n")
	withAppendOnly(t, "/opt/u/helper")
	mustFind(t, "append-interp", env, probe.SevCritical,
		"/opt/u/helper is writable by any user on the system", "no #! line is needed", ">> /opt/u/helper")
}

func TestAppendOnlyPamExecInterpreterOperandNoShebangReported(t *testing.T) {
	env := stockEnv(t).
		Write("/etc/pam.d/common-session", 0o644, "session optional pam_exec.so /bin/sh /usr/local/bin/hook\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/hook", 0o666, "logger session\n")
	withAppendOnly(t, "/usr/local/bin/hook")
	mustFind(t, "append-pam-interp", env, probe.SevCritical,
		"/usr/local/bin/hook is writable by any user on the system", "no #! line is needed")
}

func TestAppendOnlyDirectTextNoShebangSuppressed(t *testing.T) {
	// Negative control: a shebang-less text helper executed DIRECTLY (RUN+="/opt/u/helper")
	// fails with ENOEXEC; an appended line never runs, so it stays suppressed.
	env := stockEnv(t).
		Write("/etc/udev/rules.d/99-x.rules", 0o644, `ACTION=="add", KERNEL=="sdz", RUN+="/opt/u/helper"`+"\n").
		Mkdir("/opt/u", 0o755).
		Write("/opt/u/helper", 0o666, "logger plugged\n")
	withAppendOnly(t, "/opt/u/helper")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("directly-executed shebang-less append-only helper must stay suppressed:\n%s", plain(reason))
	}
}

func TestAppendOnlyReplaceViaParentSuppressed(t *testing.T) {
	// A non-writable but append-only file in a writable parent directory: chattr +a
	// blocks the rename the writable-parent replace path relies on, so no finding.
	env := stockEnv(t).
		Write("/etc/pam.d/common-session", 0o644, "session optional pam_exec.so /usr/local/bin/hook.sh\n").
		Mkdir("/usr/local/bin", 0o777).
		Write("/usr/local/bin/hook.sh", 0o755, "#!/bin/sh\n")
	withAppendOnly(t, "/usr/local/bin/hook.sh")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("append-only file cannot be renamed/replaced via its parent, must be suppressed:\n%s", plain(reason))
	}
}

func TestAppendOnlyUnreadableIsLowUnconfirmed(t *testing.T) {
	// When an append-only writable target cannot be read, it cannot be confirmed to
	// be a script, so it is reported LOW with the word "unconfirmed" rather than
	// claimed CRITICAL.
	f := probe.Finding{Path: "/x", Actor: "any user on the system", Gains: "root", Effect: "e"}
	out := appendOnlyHelperFinding(probetest.New(t).Target(), f, "/nonexistent-val-wc", "run", false)
	if len(out) != 1 {
		t.Fatalf("expected one finding, got %d", len(out))
	}
	if out[0].Severity() != probe.SevLow {
		t.Errorf("unreadable append-only target must be LOW, got %v", out[0].Severity())
	}
	if !strings.Contains(out[0].Evidence, "unconfirmed") || !strings.Contains(out[0].Exploit, ">>") {
		t.Errorf("want unconfirmed evidence and an append exploit, got %q / %q", out[0].Evidence, out[0].Exploit)
	}
}

// --- fail2ban action hooks (machine "Fail") ---
// VM-verified on CentOS Stream 10 / fail2ban 1.1.0: a referenced action's
// actionban ran as uid 0 on a ban, and action.d/*.local overrode *.conf.

func fail2banEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return stockEnv(t).
		Mkdir("/etc/fail2ban", 0o755).
		Mkdir("/etc/fail2ban/jail.d", 0o755).
		Mkdir("/etc/fail2ban/action.d", 0o755).
		Write("/etc/fail2ban/fail2ban.conf", 0o644, "[Definition]\nsocket = /var/run/fail2ban/fail2ban.sock\n").
		Write("/etc/fail2ban/jail.conf", 0o644,
			"[DEFAULT]\nenabled = false\nbanaction = iptables-multiport\naction_ = %(banaction)s[name=%(__name__)s]\naction = %(action_)s\n\n[sshd]\nport = ssh\n").
		Write("/etc/fail2ban/action.d/iptables-multiport.conf", 0o644, "[Definition]\nactionban = iptables -I f2b\n")
}

func f2bRunning(e *probetest.Env) *probetest.Env {
	return e.Write("/var/run/fail2ban/fail2ban.sock", 0o644, "")
}
func f2bEnableSshd(e *probetest.Env) *probetest.Env {
	return e.Write("/etc/fail2ban/jail.d/local.conf", 0o644, "[sshd]\nenabled = true\n")
}

func TestFail2banWritableActionIsCritical(t *testing.T) {
	env := f2bEnableSshd(f2bRunning(fail2banEnv(t))).
		Chmod("/etc/fail2ban/action.d/iptables-multiport.conf", 0o666)
	mustFind(t, "f2b-action", env, probe.SevCritical,
		"/etc/fail2ban/action.d/iptables-multiport.conf is writable by any user on the system",
		"actionban", "iptables-multiport")
}

func TestFail2banActionWritableByGroupIsCritical(t *testing.T) {
	env := f2bEnableSshd(fail2banEnv(t)).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:\nfail2ban:x:1600:fox\n").
		Write("/etc/systemd/system/multi-user.target.wants/fail2ban.service", 0o644, "").
		WriteOwned("/etc/fail2ban/action.d/iptables-multiport.conf", 0o664, 0, 1600, "[Definition]\nactionban = x\n")
	mustFind(t, "f2b-group", env, probe.SevCritical,
		"/etc/fail2ban/action.d/iptables-multiport.conf", "members of group fail2ban")
}

func TestFail2banWritableDirPlantsLocalOverride(t *testing.T) {
	env := f2bEnableSshd(f2bRunning(fail2banEnv(t))).
		Chmod("/etc/fail2ban/action.d", 0o777)
	p := mustFind(t, "f2b-dir", env, probe.SevCritical,
		"/etc/fail2ban/action.d is writable by any user on the system", ".local")
	// The writable-dir finding covers the per-file one; it must not repeat.
	if strings.Count(p, "/etc/fail2ban/action.d/iptables-multiport.conf is writable") > 0 {
		t.Errorf("per-file finding inside an already-reported writable dir is duplicate noise:\n%s", p)
	}
}

func TestFail2banUnreferencedActionNotReported(t *testing.T) {
	// sshd enabled references iptables-multiport; a writable sendmail action no jail
	// references is never loaded, so it is not a root path.
	env := f2bEnableSshd(f2bRunning(fail2banEnv(t))).
		Chmod("/etc/fail2ban/action.d/iptables-multiport.conf", 0o666).
		Write("/etc/fail2ban/action.d/sendmail.conf", 0o666, "[Definition]\nactionban = mail\n")
	p := mustFind(t, "f2b-ref", env, probe.SevCritical, "iptables-multiport")
	if strings.Contains(p, "sendmail.conf") {
		t.Errorf("an unreferenced action must not be reported:\n%s", p)
	}
}

func TestFail2banInactiveServiceNotReported(t *testing.T) {
	// Writable referenced action, but fail2ban is neither running nor enabled: it
	// bans nothing and runs nothing.
	env := f2bEnableSshd(fail2banEnv(t)).
		Chmod("/etc/fail2ban/action.d/iptables-multiport.conf", 0o666)
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("an inactive fail2ban runs no actionban, must be clean:\n%s", plain(reason))
	}
}

func TestFail2banDisabledJailNotReported(t *testing.T) {
	// Service running, but no jail enabled: no action is loaded, and the action.d
	// directory is not writable, so a writable unreferenced action is not reported.
	env := f2bRunning(fail2banEnv(t)).
		Chmod("/etc/fail2ban/action.d/iptables-multiport.conf", 0o666)
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("no enabled jail loads the action, must be clean:\n%s", plain(reason))
	}
}

func TestFail2banStockLayoutIsClean(t *testing.T) {
	// Stock root-owned fail2ban, running, sshd enabled: nothing writable, no finding.
	env := f2bEnableSshd(f2bRunning(fail2banEnv(t)))
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("stock fail2ban layout must be clean:\n%s", plain(reason))
	}
}

func TestFsIOCGetFlagsMatchesArch(t *testing.T) {
	var want uintptr
	switch unsafe.Sizeof(uintptr(0)) {
	case 4:
		want = 0x80046601
	case 8:
		want = 0x80086601
	default:
		t.Fatalf("unexpected uintptr size %d", unsafe.Sizeof(uintptr(0)))
	}
	if fsIOCGetFlags != want {
		t.Fatalf("fsIOCGetFlags = %#x, want %#x for %d-byte uintptr", fsIOCGetFlags, want, unsafe.Sizeof(uintptr(0)))
	}
}
