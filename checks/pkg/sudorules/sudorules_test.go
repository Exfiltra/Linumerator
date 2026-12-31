package sudorules

import (
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

func env(t *testing.T, sudoers string) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002, "svc": 1003}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "devs": 1500, "alice": 1001, "bob": 1002, "svc": 1003}).
		Mkdir("/etc/sudoers.d", 0o755).
		Write("/etc/sudoers", 0o440, sudoers).
		// a binary the rules can point at, present so exploitableCommand resolves it
		Mkdir("/usr/bin", 0o755).
		Write("/usr/bin/find", 0o755, "x").
		Write("/usr/bin/vim", 0o755, "x").
		Write("/usr/bin/id", 0o755, "x").
		Write("/usr/bin/systemctl", 0o755, "x").
		Write("/usr/bin/journalctl", 0o755, "x")
}

func TestCleanSudoersPasses(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("stock sudoers reported: %s", reason)
	}
}

func TestExplicitRootRunAs(t *testing.T) {
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/find") || !strings.Contains(reason, "user alice") {
		t.Fatalf("explicit root run-as missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "sudo find . -exec") {
		t.Errorf("expected a GTFOBins break-out command: %s", reason)
	}
}

func TestRuleWithoutRunAsDefaultsToRoot(t *testing.T) {
	// "alice ALL= NOPASSWD: /usr/bin/find" has no run-as list; sudo defaults to root.
	e := env(t, "alice ALL= NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "as root") {
		t.Fatalf("empty run-as (defaults to root) missed: %v %q", ex, reason)
	}
}

func TestRuleGrantedToNonAdminGroup(t *testing.T) {
	e := env(t, "%devs ALL=(root) NOPASSWD: /usr/bin/vim\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "group devs") {
		t.Fatalf("group rule missed: %v %q", ex, reason)
	}
}

func TestRuleGrantedToAdminGroupIsNotEscalation(t *testing.T) {
	// %sudo already has full root; a rule for it is not an escalation path.
	e := env(t, "%sudo ALL=(root) NOPASSWD: /usr/bin/vim\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a rule for the sudo group should not be reported: %s", reason)
	}
}

func TestCmndAliasExpansion(t *testing.T) {
	e := env(t, "Cmnd_Alias SHELLS = /usr/bin/find, /usr/bin/vim\nalice ALL=(root) NOPASSWD: SHELLS\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("Cmnd_Alias not expanded: %v %q", ex, reason)
	}
}

func TestUserAndRunasAliasExpansion(t *testing.T) {
	e := env(t, "User_Alias DEVS = alice, bob\nRunas_Alias TARGETS = svc\nDEVS ALL=(TARGETS) NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice") || !strings.Contains(reason, "svc") {
		t.Fatalf("user/runas alias not expanded: %v %q", ex, reason)
	}
}

func TestUserToUserEscalation(t *testing.T) {
	// alice may run vim as bob: she gains bob, not root. This is the user->user
	// case the old code never looked for.
	e := env(t, "alice ALL=(bob) NOPASSWD: /usr/bin/vim\n")
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatalf("user-to-user sudo escalation missed: %q", reason)
	}
	if !strings.Contains(reason, "user alice -> bob") {
		t.Errorf("expected alice -> bob: %s", reason)
	}
	if !strings.Contains(reason, "sudo -u bob vim") {
		t.Errorf("expected a run-as-bob command: %s", reason)
	}
}

func TestImpersonatingYourselfIsNotEscalation(t *testing.T) {
	e := env(t, "alice ALL=(alice) NOPASSWD: /usr/bin/vim\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("running as yourself is not escalation: %s", reason)
	}
}

func TestSafeFixedCommandIsNotEscalation(t *testing.T) {
	// A specific, non-GTFOBins binary with no write access is not a shell.
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/sbin/service nginx restart\n").
		Write("/usr/sbin/service-safe", 0o755, "x")
	// /usr/bin/id is not a shell-spawner either
	e2 := env(t, "alice ALL=(root) NOPASSWD: /bin/true\n").Write("/bin/true", 0o755, "x")
	if ex, _ := scanSudo(e2.Target()); ex {
		t.Error("/bin/true should not be exploitable")
	}
	_ = e
}

func TestIgnoredDropInFiles(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/sudoers.d/disabled.bak", 0o440, "alice ALL=(root) NOPASSWD: /usr/bin/find\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a dotted (ignored) drop-in was parsed: %s", reason)
	}
}

func TestMissingSudoersDirDoesNotPanic(t *testing.T) {
	// No /etc/sudoers.d at all: the old code panicked here.
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: /usr/bin/find\n").
		Mkdir("/usr/bin", 0o755).Write("/usr/bin/find", 0o755, "x")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("rule should still be found without /etc/sudoers.d")
	}
}

func TestUnreadableSudoersIsError(t *testing.T) {
	e := probetest.New(t) // no /etc/sudoers written, no sudo command available
	_, reason := scanSudo(e.Target())
	if !strings.Contains(reason, "not readable") {
		t.Errorf("expected an unavailable result, got %q", reason)
	}
}

const sudoLOutput = `Matching Defaults entries for alice on kali:
    env_reset, mail_badpass, env_keep+=LD_PRELOAD, secure_path=/usr/bin

User alice may run the following commands on kali:
    (root) NOPASSWD: /usr/bin/find
    (zz_bob) /usr/bin/vim
    (ALL : ALL) ALL
`

func TestSudoListFallbackWhenFileUnreadable(t *testing.T) {
	// No /etc/sudoers readable (unprivileged user), but "sudo -l" works setuid and
	// reports the current user's effective rules. The scanner must use it.
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "zz_bob": 1002}).
		WithGroups(map[string]int{"root": 0, "alice": 1001, "zz_bob": 1002}).
		WithCommands(map[string]string{"sudo": sudoLOutput})
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatalf("sudo -l fallback found nothing: %q", reason)
	}
	if !strings.Contains(reason, "sudo -l") {
		t.Errorf("finding should cite the sudo -l source: %s", reason)
	}
	if !strings.Contains(reason, "/usr/bin/find") || !strings.Contains(reason, "user alice -> root") {
		t.Errorf("expected alice->root via find: %s", reason)
	}
	if !strings.Contains(reason, "zz_bob") {
		t.Errorf("expected the user->user (alice->zz_bob) rule: %s", reason)
	}
	// the "(ALL : ALL) ALL" line must be read as a full root grant
	if !strings.Contains(reason, "sudo /bin/bash") {
		t.Errorf("expected the ALL grant to yield a shell: %s", reason)
	}
}

func TestSudoListFallbackDetectsPreload(t *testing.T) {
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "alice": 1001}).
		WithCommands(map[string]string{"sudo": sudoLOutput})
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "LD_PRELOAD") {
		t.Fatalf("env_keep LD_PRELOAD from sudo -l missed: %v %q", ex, reason)
	}
}

func TestSudoListPasswordRequiredStaysError(t *testing.T) {
	// "sudo -n -l" that needs a password returns an error string, not a listing.
	e := probetest.New(t).
		WithCommands(map[string]string{"sudo": "sudo: a password is required\n"})
	// Sandbox returns this as output with nil error, so parseSudoL must reject it.
	if ex, reason := scanSudo(e.Target()); ex || !strings.Contains(reason, "not readable") {
		t.Errorf("a password-required sudo -l must not produce findings: %v %q", ex, reason)
	}
}

func TestPreloadKeptEnablesAnyCommand(t *testing.T) {
	e := env(t, "Defaults env_keep += LD_PRELOAD\nalice ALL=(root) NOPASSWD: /usr/bin/id\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "LD_PRELOAD") || !strings.Contains(reason, "user alice") {
		t.Fatalf("LD_PRELOAD rule missed: %v %q", ex, reason)
	}
}

func TestPreloadNotKeptIsClean(t *testing.T) {
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/bin/id\n")
	if ex, _ := scanPreload(e.Target()); ex {
		t.Fatal("without env_keep LD_PRELOAD there is no T-02 finding")
	}
}

func TestNopasswdTagNotParsedAsCommand(t *testing.T) {
	// Regression: splitting on ':' used to turn "NOPASSWD:" into a bogus command.
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatal("rule missed")
	}
	if strings.Contains(reason, "NOPASSWD") {
		t.Errorf("NOPASSWD tag leaked into a finding as a command: %s", reason)
	}
	if n := strings.Count(reason, "gains:"); n != 1 {
		t.Errorf("expected exactly one finding for alice, got %d:\n%s", n, reason)
	}
}

func TestPreloadOneFindingPerActorVictim(t *testing.T) {
	e := env(t, "Defaults env_keep += LD_PRELOAD\nalice ALL=(root) NOPASSWD: /usr/bin/find, /usr/bin/vim\n")
	_, reason := scanPreload(e.Target())
	if n := strings.Count(reason, "abuse:"); n != 1 {
		t.Errorf("T-02 should report one finding per actor+victim, got %d:\n%s", n, reason)
	}
	if strings.Contains(reason, "NOPASSWD") {
		t.Errorf("NOPASSWD leaked into T-02: %s", reason)
	}
}

// --- regression tests for the hardening false positives (2026-12-07) ---

func TestFixedArgsNotExploitable(t *testing.T) {
	// A rule pinned to exact arguments only permits that invocation; the GTFOBins
	// systemctl break-out needs different arguments, so it must not be reported.
	e := env(t, "alice ALL=(ALL) /usr/bin/systemctl restart nginx\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("pinned-argument rule reported as exploitable: %s", reason)
	}
}

func TestBareProgramStillExploitable(t *testing.T) {
	// Control: the same program with no arguments pinned allows any invocation.
	e := env(t, "alice ALL=(ALL) /usr/bin/systemctl\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("bare systemctl should still be exploitable")
	}
}

func TestArgAgnosticPagerExploitableWithPinnedArgs(t *testing.T) {
	// A pager/editor breaks out of its own UI regardless of arguments, so pinning
	// a file does not defuse it.
	e := env(t, "alice ALL=(ALL) /usr/bin/vim /etc/hosts\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("vim with a pinned file should still be exploitable")
	}
}

func TestWildcardArgsExploitable(t *testing.T) {
	// A wildcard lets the attacker supply their own arguments.
	e := env(t, "alice ALL=(ALL) /usr/bin/find *\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("find with a wildcard should be exploitable")
	}
}

func TestNoexecSuppressesShellKeepsRead(t *testing.T) {
	// NOEXEC blocks vim's :!sh shell escape but not its in-process file read.
	e := env(t, "alice ALL=(ALL) NOEXEC: /usr/bin/vim\n")
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatal("NOEXEC vim should still expose the file-read capability")
	}
	if strings.Contains(reason, "spawn a shell") || strings.Contains(reason, "run a command") {
		t.Fatalf("NOEXEC should have removed the exec capabilities: %s", reason)
	}
	if !strings.Contains(reason, "read any file") {
		t.Fatalf("NOEXEC vim should keep the file-read capability: %s", reason)
	}
}

func TestNoexecExecOnlyProgramNotReported(t *testing.T) {
	// su only offers a shell; under NOEXEC nothing is left, so no finding.
	e := env(t, "alice ALL=(ALL) NOEXEC: /usr/bin/su\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("NOEXEC su should leave no capability: %s", reason)
	}
}

func TestNegatedCommandNotReported(t *testing.T) {
	// "!cmd" is a denial; it must never be reported as runnable.
	e := env(t, "alice ALL=(ALL) !/usr/bin/su\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a denied command was reported as granted: %s", reason)
	}
}

func TestNegatedCommandDoesNotMaskAll(t *testing.T) {
	// "ALL, !/usr/bin/su" still grants ALL (a root shell); only the su line must
	// not appear.
	e := env(t, "alice ALL=(ALL) ALL, !/usr/bin/su\n")
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatal("ALL grant should still be reported")
	}
	if strings.Contains(reason, "!/usr/bin/su") {
		t.Fatalf("the denied command should not appear in the evidence: %s", reason)
	}
}

func TestEnvKeepMinusLDPreloadNotKept(t *testing.T) {
	e := env(t, "Defaults env_keep -= \"LD_PRELOAD\"\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("env_keep -= LD_PRELOAD should not count as kept: %s", reason)
	}
}

func TestEnvKeepPlusLDPreloadKept(t *testing.T) {
	// Control: "+=" genuinely keeps it.
	e := env(t, "Defaults env_keep += \"LD_PRELOAD\"\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, _ := scanPreload(e.Target()); !ex {
		t.Fatal("env_keep += LD_PRELOAD should be reported")
	}
}

func TestEnvKeepLaterRemovalWins(t *testing.T) {
	// A "+=" followed later by a "-=" of the same variable ends up removed.
	e := env(t, "Defaults env_keep += \"LD_PRELOAD\"\nDefaults env_keep -= \"LD_PRELOAD\"\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("a later -= should undo an earlier +=: %s", reason)
	}
}

// --- regression: global Defaults noexec / intercept ---

func TestGlobalNoexecSuppressesShell(t *testing.T) {
	// A global "Defaults noexec" blocks the exec-based break-out for every command,
	// so a GTFOBins shell must not be reported.
	e := env(t, "Defaults noexec\nalice ALL=(ALL) /usr/bin/vim\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "shell") {
		t.Fatalf("global noexec should suppress the shell break-out: %s", reason)
	}
}

func TestGlobalInterceptSuppressesShell(t *testing.T) {
	// A global "Defaults intercept" re-validates spawned commands, denying an
	// unlisted shell; the exec break-out must not be reported.
	e := env(t, "Defaults intercept\nalice ALL=(ALL) /usr/bin/vim\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "shell") {
		t.Fatalf("global intercept should suppress the shell break-out: %s", reason)
	}
}

func TestGlobalNoexecDisabledStillReports(t *testing.T) {
	// Control: "Defaults !noexec" (the default) does not suppress anything.
	e := env(t, "Defaults !noexec\nalice ALL=(ALL) /usr/bin/vim\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("with noexec off, the vim break-out should be reported")
	}
}

func TestScopedDefaultsNoexecNotGlobal(t *testing.T) {
	// A scoped "Defaults:bob noexec" applies only to bob, not to alice's grant.
	e := env(t, "Defaults:bob noexec\nalice ALL=(ALL) /usr/bin/vim\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("a scoped noexec must not suppress another user's break-out")
	}
}

// --- regression: "!" inside a Cmnd_Alias is a deny, not a grant ---

func TestNegatedAliasMemberNotReported(t *testing.T) {
	// "Cmnd_Alias X = /usr/bin/id, !/usr/bin/vim" then "alice ... X": the denied
	// vim must not be reported, only id (which is not a break-out).
	e := env(t, "Cmnd_Alias X = /usr/bin/id, !/usr/bin/vim\nalice ALL=(ALL) NOPASSWD: X\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "vim") {
		t.Fatalf("a '!'-denied alias member was reported: %s", reason)
	}
}

func TestAliasNonNegatedMemberStillReported(t *testing.T) {
	// Control: a non-negated break-out member of the alias is still reported.
	e := env(t, "Cmnd_Alias X = /usr/bin/vim, !/usr/bin/su\nalice ALL=(ALL) NOPASSWD: X\n")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "/usr/bin/vim") {
		t.Fatalf("a granted alias member should be reported, got ex=%v: %s", ex, reason)
	}
}

// --- regression: env_keep "=" replaces the whole list ---

func TestEnvKeepAssignClearsEarlierPreload(t *testing.T) {
	// "+= LD_PRELOAD" then a later "= FOO" (a full replacement) drops LD_PRELOAD.
	e := env(t, "Defaults env_keep += \"LD_PRELOAD\"\nDefaults env_keep = \"FOO BAR\"\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("a later 'env_keep =' should clear an earlier LD_PRELOAD keep: %s", reason)
	}
}

func TestEnvKeepAssignWithPreloadKept(t *testing.T) {
	// Control: "= LD_PRELOAD" sets the list to include it, so it is kept.
	e := env(t, "Defaults env_keep = \"LD_PRELOAD FOO\"\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, _ := scanPreload(e.Target()); !ex {
		t.Fatal("env_keep = with LD_PRELOAD in the list should be reported")
	}
}

// --- regression: scoped env_keep does not keep LD_PRELOAD for everyone ---

func TestScopedEnvKeepPreloadNotGlobal(t *testing.T) {
	// "Defaults:bob env_keep += LD_PRELOAD" affects only bob; it must not flag
	// alice's rule as LD_PRELOAD-exploitable.
	e := env(t, "Defaults:bob env_keep += \"LD_PRELOAD\"\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("a user-scoped env_keep must not be read as global: %s", reason)
	}
}

// --- regression: systemctl/journalctl pager break-out with pinned args ---

func TestSystemctlStatusPagerReported(t *testing.T) {
	// "systemctl status x" pages its output; a shell escapes the pager even with
	// pinned arguments, so it must be reported.
	e := env(t, "alice ALL=(ALL) NOPASSWD: /usr/bin/systemctl status nginx\n")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "systemctl") {
		t.Fatalf("systemctl status (a pager) should be reported, got ex=%v: %s", ex, reason)
	}
}

func TestSystemctlRestartNotReported(t *testing.T) {
	// "systemctl restart nginx" produces no pager; it must stay unreported (the
	// pinned-argument fix must not regress).
	e := env(t, "alice ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("systemctl restart (no pager) must not be reported: %s", reason)
	}
}

func TestJournalctlPinnedArgsReported(t *testing.T) {
	// "journalctl -u nginx" pages its output -> reportable despite pinned args.
	e := env(t, "alice ALL=(ALL) NOPASSWD: /usr/bin/journalctl -u nginx\n")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "journalctl") {
		t.Fatalf("journalctl with pinned args should be reported, got ex=%v: %s", ex, reason)
	}
}

func TestSystemctlStatusNoPagerNotReported(t *testing.T) {
	// "--no-pager" disables the pager, so there is no break-out.
	e := env(t, "alice ALL=(ALL) NOPASSWD: /usr/bin/systemctl status --no-pager nginx\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("systemctl status --no-pager must not be reported: %s", reason)
	}
}

// --- regression: noexec must NOT hide an ALL grant or a writable binary ---

func TestGlobalNoexecDoesNotHideAll(t *testing.T) {
	// noexec only stops the sudo'd program from exec()ing another; with ALL the
	// attacker picks a program that needs no exec (or uses the root shell's
	// builtins/redirection), so a full root grant must still be reported.
	e := env(t, "Defaults noexec\nbob ALL=(ALL) ALL\n")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "user bob") {
		t.Fatalf("Defaults noexec must not hide an ALL grant, got ex=%v: %s", ex, reason)
	}
}

func TestNoexecDoesNotHideWritableBinary(t *testing.T) {
	// A writable target binary is exploitable regardless of noexec: the attacker's
	// replacement file is itself the code sudo runs as root.
	e := env(t, "Defaults noexec\nalice ALL=(ALL) /usr/local/bin/wb\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/wb", 0o777, "x")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "/usr/local/bin/wb") {
		t.Fatalf("noexec must not hide a writable-binary grant, got ex=%v: %s", ex, reason)
	}
}

func TestPerCommandNoexecDoesNotHideWritableBinary(t *testing.T) {
	// Same for a per-command NOEXEC: tag.
	e := env(t, "alice ALL=(ALL) NOEXEC: /usr/local/bin/wb\n").
		Mkdir("/usr/local/bin", 0o755).
		Write("/usr/local/bin/wb", 0o777, "x")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "/usr/local/bin/wb") {
		t.Fatalf("NOEXEC: must not hide a writable-binary grant, got ex=%v: %s", ex, reason)
	}
}

// --- regression (issue 3): a scoped "Defaults:user env_keep" IS a real path for
// that user's own rules, and must be reported (not just excluded for others). ---

func TestScopedEnvKeepPreloadReportsOwnRule(t *testing.T) {
	// "Defaults:svc env_keep += LD_PRELOAD" preserves LD_PRELOAD for svc. svc's own
	// sudo rule is therefore an LD_PRELOAD escalation and must be reported, even
	// though there is no global env_keep.
	e := env(t, "Defaults:svc env_keep += \"LD_PRELOAD\"\nsvc ALL=(ALL) /usr/bin/id\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "svc") {
		t.Fatalf("a user's own scoped env_keep rule must be reported, got ex=%v: %s", ex, reason)
	}
}

func TestScopedEnvKeepMinusOverridesGlobal(t *testing.T) {
	// A global env_keep keeps LD_PRELOAD, but "Defaults:svc env_keep -= LD_PRELOAD"
	// strips it back for svc: svc's rule must NOT be reported, while alice's still is.
	e := env(t, "Defaults env_keep += \"LD_PRELOAD\"\nDefaults:svc env_keep -= \"LD_PRELOAD\"\n"+
		"svc ALL=(ALL) /usr/bin/id\nalice ALL=(ALL) /usr/bin/id\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "alice") {
		t.Fatalf("alice should still be reported under global env_keep, got ex=%v: %s", ex, reason)
	}
	if strings.Contains(reason, "user svc") {
		t.Fatalf("svc's scoped env_keep -= must suppress svc: %s", reason)
	}
}

// --- regression (issue 4): the writable-binary check must be against the VICTIM,
// not root - a binary writable only by the victim is no escalation. ---

func TestVictimOwnedBinaryNotReported(t *testing.T) {
	// alice may run /opt/svc.sh as svc, but the script is owned by (and writable
	// only by) svc. Only svc could overwrite it, and svc overwriting its own file
	// gains nothing, so there is no alice->svc escalation.
	e := env(t, "alice ALL=(svc) NOPASSWD: /opt/svc.sh\n").
		Mkdir("/opt", 0o755).
		WriteOwned("/opt/svc.sh", 0o755, 1003, 1003, "x")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a victim-owned binary must not be reported as an escalation: %s", reason)
	}
}

func TestNonVictimWritableBinaryReported(t *testing.T) {
	// Same rule, but now /opt/svc.sh is world-writable: alice (not svc) can plant
	// code that runs as svc, so it is a genuine alice->svc escalation.
	e := env(t, "alice ALL=(svc) NOPASSWD: /opt/svc.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/svc.sh", 0o777, "x")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "/opt/svc.sh") {
		t.Fatalf("a non-victim-writable binary must be reported, got ex=%v: %s", ex, reason)
	}
}

// --- T-02 SETENV / Defaults setenv coverage (2026-12-08) ---
// Three routes let a caller inject LD_PRELOAD without env_keep: a per-command
// SETENV: tag, a global "Defaults setenv", and a scoped "Defaults:user setenv".
// "!env_reset" is NOT such a route (sudo strips LD_* regardless) and stays clean.

func TestSetenvTagEnablesPreload(t *testing.T) {
	// A SETENV: tag lets the caller set LD_PRELOAD on the command line even with no
	// env_keep, so the command becomes code execution as the target.
	e := env(t, "alice ALL=(root) SETENV:NOPASSWD: /usr/bin/id\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "user alice") {
		t.Fatalf("SETENV tag should enable the LD_PRELOAD vector, got ex=%v: %s", ex, reason)
	}
	if !strings.Contains(reason, "SETENV") {
		t.Errorf("evidence should name the SETENV route: %s", reason)
	}
	if !strings.Contains(reason, "LD_PRELOAD=/tmp/hook.so") {
		t.Errorf("the exploit command should set LD_PRELOAD: %s", reason)
	}
}

func TestNosetenvTagOverridesSetenv(t *testing.T) {
	// NOSETENV: after SETENV: turns the capability back off for the commands that
	// follow it, so a rule whose only command is NOSETENV-tagged is not exploitable.
	e := env(t, "alice ALL=(root) SETENV:NOSETENV: /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("NOSETENV should turn the SETENV capability off: %s", reason)
	}
}

func TestGlobalSetenvEnablesPreload(t *testing.T) {
	// "Defaults setenv" lets every invoker pass LD_PRELOAD on the command line.
	e := env(t, "Defaults setenv\nalice ALL=(root) NOPASSWD: /usr/bin/id\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "user alice") || !strings.Contains(reason, "setenv") {
		t.Fatalf("global Defaults setenv should enable the vector, got ex=%v: %s", ex, reason)
	}
}

func TestScopedSetenvReportsOwnRule(t *testing.T) {
	// "Defaults:svc setenv" enables it for svc alone; svc's own rule is exploitable
	// even though there is no global setenv.
	e := env(t, "Defaults:svc setenv\nsvc ALL=(ALL) /usr/bin/id\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "svc") {
		t.Fatalf("scoped Defaults:svc setenv must be reported, got ex=%v: %s", ex, reason)
	}
}

func TestScopedSetenvDoesNotLeakToOtherUser(t *testing.T) {
	// "Defaults:svc setenv" must not make alice's rule exploitable.
	e := env(t, "Defaults:svc setenv\nalice ALL=(ALL) /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("Defaults:svc setenv must not apply to alice: %s", reason)
	}
}

func TestSetenvOffByNegationStaysClean(t *testing.T) {
	// "Defaults !setenv" (the default) keeps the vector closed.
	e := env(t, "Defaults !setenv\nalice ALL=(root) NOPASSWD: /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("Defaults !setenv must not be exploitable: %s", reason)
	}
}

func TestEnvResetOffAloneNotExploitable(t *testing.T) {
	// "!env_reset" alone does NOT preserve LD_PRELOAD: sudo strips LD_* regardless,
	// so without env_keep or setenv there is no T-02 finding.
	e := env(t, "Defaults !env_reset\nalice ALL=(root) NOPASSWD: /usr/bin/id\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("!env_reset alone must not be flagged as LD_PRELOAD-exploitable: %s", reason)
	}
}

func TestGroupOnlyRunAsNotRoot(t *testing.T) {
	// #3: "(:adm)" runs as the INVOKER with group adm - not root. It must not be
	// reported as a root (or other-user) escalation.
	e := env(t, "alice ALL=(:adm) NOPASSWD: /usr/bin/vim\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("(:adm) is a group-only change, not a run-as-user escalation: %s", reason)
	}
}

func TestRuleForOtherHostDropped(t *testing.T) {
	// #4: a rule scoped to another host does not apply here.
	e := env(t, "alice OTHERHOST=(root) NOPASSWD: /usr/bin/find\n").
		Write("/etc/hostname", 0o644, "thisbox\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a rule scoped to another host must not apply here: %s", reason)
	}
}

func TestRuleForThisHostKept(t *testing.T) {
	// #4 control: a rule scoped to this host's name applies.
	e := env(t, "alice thisbox=(root) NOPASSWD: /usr/bin/find\n").
		Write("/etc/hostname", 0o644, "thisbox\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatalf("a rule scoped to this host must apply")
	}
}

func TestNetgroupHostKept(t *testing.T) {
	// #4: a netgroup host (+servers) cannot be resolved, so the rule must be kept,
	// not hidden - even with a known local hostname.
	e := env(t, "alice +servers=(root) NOPASSWD: /usr/bin/find\n").
		Write("/etc/hostname", 0o644, "thisbox\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatalf("a netgroup-scoped rule is unresolvable and must be kept")
	}
}

func TestNegatedUserDropped(t *testing.T) {
	// #4: "!bob" excludes bob; it must not appear as an actor named "!bob".
	e := env(t, "alice,!bob ALL=(root) NOPASSWD: /usr/bin/vim\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice") {
		t.Fatalf("alice should still be an actor: %v %q", ex, reason)
	}
	if strings.Contains(reason, "!bob") {
		t.Errorf("a negated user must not be reported as an actor: %s", reason)
	}
}

func TestLaterDenialCancelsGrant(t *testing.T) {
	// #4: last-match-wins - a later "!cmd" for the same user cancels the grant.
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/bin/vim\nalice ALL=(root) NOPASSWD: !/usr/bin/vim\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "/usr/bin/vim") {
		t.Fatalf("a denied command must not be reported as runnable: %s", reason)
	}
}

func TestScopedNoexecSuppressesFindForThatUser(t *testing.T) {
	// #5: "Defaults:alice noexec" blocks exec break-outs for alice, so her find
	// grant is no longer an exec-based escape.
	e := env(t, "Defaults:alice noexec\nalice ALL=(root) NOPASSWD: /usr/bin/find\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "find . -exec") {
		t.Fatalf("Defaults:alice noexec should suppress the find -exec break-out: %s", reason)
	}
}

func TestPerCommandNoexecSuppressesBreakout(t *testing.T) {
	// #5: "Defaults!/usr/bin/find noexec" blocks exec break-outs for that command.
	e := env(t, "Defaults!/usr/bin/find noexec\nalice ALL=(root) NOPASSWD: /usr/bin/find\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "find . -exec") {
		t.Fatalf("Defaults!cmd noexec should suppress the find break-out: %s", reason)
	}
}

func TestExecTagReenablesUnderGlobalNoexec(t *testing.T) {
	// #5: a global "Defaults noexec" blocks break-outs, but an explicit EXEC: tag
	// re-enables exec for that command - so its break-out must still be reported.
	e := env(t, "Defaults noexec\nalice ALL=(root) EXEC: NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("EXEC: must re-enable the find break-out under global noexec: %v %q", ex, reason)
	}
}

// --- Issue 3 (2026-12-20 second pass): admin users already hold root ---

func TestDirectRuleForAdminUserNotReported(t *testing.T) {
	// alice is in sudo and already holds NOPASSWD ALL, so a direct NOPASSWD rule
	// for her is not a NEW escalation.
	e := env(t, "%sudo ALL=(ALL:ALL) NOPASSWD: ALL\nalice ALL=(ALL) NOPASSWD: /usr/bin/find\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("admin-group user with NOPASSWD ALL must not be reported: %s", reason)
	}
}

func TestNoPasswdRuleForPasswordAdminReported(t *testing.T) {
	// f1 #8 (VM-confirmed): alice is in sudo, whose ALL grant needs her password,
	// so a NOPASSWD find grant is a passwordless root path she did not have.
	e := env(t, "%sudo ALL=(ALL:ALL) ALL\nalice ALL=(root) NOPASSWD: /usr/bin/find\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice may run '/usr/bin/find' as root with no password") {
		t.Fatalf("NOPASSWD break-out for a password-gated admin must be reported: %v %q", ex, reason)
	}
}

func TestPasswordRuleForPasswordAdminNotReported(t *testing.T) {
	// Negative control: a password-required find adds nothing to alice's own
	// password-required ALL grant.
	e := env(t, "%sudo ALL=(ALL:ALL) ALL\nalice ALL=(root) /usr/bin/find\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("password-required grant for an admin must not be reported: %s", reason)
	}
}

func TestPasswdTagResetsNoPasswdForAdmin(t *testing.T) {
	// "NOPASSWD: /usr/bin/id, PASSWD: /usr/bin/find": find needs a password, so for
	// a password-gated admin it is nothing new.
	e := env(t, "%sudo ALL=(ALL:ALL) ALL\nalice ALL=(root) NOPASSWD: /usr/bin/id, PASSWD: /usr/bin/find\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("PASSWD: find for an admin must not be reported: %s", reason)
	}
}

func TestGroupRuleListsOnlyNonAdminMembers(t *testing.T) {
	// %ops grants a break-out; alice is also in sudo with NOPASSWD ALL (nothing
	// new), bob is not.
	e := env(t, "%sudo ALL=(ALL) NOPASSWD: ALL\n%ops ALL=(ALL) NOPASSWD: /usr/bin/find\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\nops:x:1600:alice,bob\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "bob") {
		t.Fatalf("non-admin group member bob must be reported: %v %q", ex, reason)
	}
	if strings.Contains(reason, "(alice") || strings.Contains(reason, "alice, bob") || strings.Contains(reason, "alice)") {
		t.Errorf("admin member alice must not be listed as an actor: %q", reason)
	}
}

func TestAdminGroupNoPasswdBreakoutReported(t *testing.T) {
	// "%sudo ... NOPASSWD: find" next to the stock password-required "%sudo ALL":
	// every sudo member gains passwordless root.
	e := env(t, "%sudo ALL=(ALL:ALL) ALL\n%sudo ALL=(root) NOPASSWD: /usr/bin/find\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "group sudo (alice)") {
		t.Fatalf("NOPASSWD break-out for %%sudo must be reported: %v %q", ex, reason)
	}
}

func TestPreloadSkipsAdminUser(t *testing.T) {
	// T-02: LD_PRELOAD kept for an admin user who already holds NOPASSWD ALL grants nothing new.
	e := env(t, "Defaults env_keep += LD_PRELOAD\n%sudo ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) NOPASSWD: /usr/bin/id\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	if ex, reason := scanPreload(e.Target()); ex {
		t.Fatalf("admin user is already passwordless root; LD_PRELOAD is not a new escalation: %s", reason)
	}
}

// --- Coverage item 4 (2026-12-20): sudoedit grants ---

func TestSudoeditSudoersReported(t *testing.T) {
	e := env(t, "alice ALL=(root) sudoedit /etc/sudoers.d/app\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "alice") {
		t.Fatalf("sudoedit of /etc/sudoers.d must be reported: %v %q", ex, reason)
	}
}

func TestSudoeditNonSensitiveNotReported(t *testing.T) {
	e := env(t, "alice ALL=(root) sudoedit /var/www/site/config.php\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("sudoedit of a non-sensitive file is not an escalation: %s", reason)
	}
}

func TestSudoeditOtherUserHome(t *testing.T) {
	e := env(t, "alice ALL=(bob) sudoedit /home/bob/.profile\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "alice") || !strings.Contains(reason, "bob") {
		t.Fatalf("sudoedit of another user's home file must be reported: %v %q", ex, reason)
	}
}

func TestSudoeditUnderNoexecStillReported(t *testing.T) {
	e := env(t, "Defaults noexec\nalice ALL=(root) sudoedit /etc/sudoers.d/app\n")
	if ex, _ := scanSudo(e.Target()); !ex {
		t.Fatal("sudoedit is not an exec; NOEXEC must not suppress it")
	}
}

func TestSudoeditAdminUserNotReported(t *testing.T) {
	e := env(t, "%sudo ALL=(ALL:ALL) ALL\nalice ALL=(root) sudoedit /etc/sudoers.d/app\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("admin user already holds root; sudoedit grant is not a new escalation: %s", reason)
	}
}

// --- readable sudoers files exposing policy ---

func TestWorldReadableSudoersDropInReported(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/sudoers.d/custom", 0o644, "Defaults lecture=never\n")
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatal("world-readable /etc/sudoers.d/custom with active Defaults must be reported")
	}
	for _, want := range []string{
		"/etc/sudoers.d/custom",
		"any user on the system",
		"0644 root:root",
		"severity: LOW",
		"chmod 0440 /etc/sudoers.d/custom",
	} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
	// T-02 (scanPreload) must remain clean on a readable sudoers file without LD_PRELOAD.
	if exPre, reasonPre := scanPreload(e.Target()); exPre {
		t.Errorf("scanPreload must not flag sudoers policy exposure: %s", reasonPre)
	}
}

func TestWorldReadableCommentsOnlyReadmeNotReported(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/sudoers.d/README", 0o644, "#\n# Debian /etc/sudoers.d/README\n# \t#includedir /etc/sudoers.d\n\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("comments-only /etc/sudoers.d/README must not be reported: %s", reason)
	}
}

func TestStockModeRootAndAdminGroupNotReported(t *testing.T) {
	// 0440 root:root and 0440 root:sudo are standard distribution modes.
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\ndevs:x:1500:\n").
		WriteOwned("/etc/sudoers", 0o440, 0, 0, "root ALL=(ALL:ALL) ALL\n").
		WriteOwned("/etc/sudoers.d/admin_rules", 0o440, 0, 27, "%sudo ALL=(ALL:ALL) ALL\n").
		WriteOwned("/etc/sudoers.d/empty_group", 0o440, 0, 1500, "Defaults mail_badpass\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("0440 root:root, 0440 root:sudo, and 0440 empty group must not be reported: %s", reason)
	}
}

func TestGroupReadableSudoersNonAdminGroupReported(t *testing.T) {
	// 0440 root:devs where devs has unprivileged member alice exposes policy to devs.
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:\ndevs:x:1500:alice\n").
		WriteOwned("/etc/sudoers.d/app", 0o440, 0, 1500, "alice ALL=(root) NOPASSWD: /bin/true\n")
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatal("0440 root:devs (with unprivileged member alice) must be reported")
	}
	for _, want := range []string{
		"/etc/sudoers.d/app",
		"members of group devs",
		"0440 root:devs",
		"severity: LOW",
	} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
}

func TestExposedDropInReportedWhenMainSudoersMissing(t *testing.T) {
	// Simulates a low-privilege scan where /etc/sudoers cannot be read and sudo -n -l
	// fails, but a misconfigured 0644 drop-in in /etc/sudoers.d is readable.
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		Mkdir("/etc/sudoers.d", 0o755).
		Write("/etc/sudoers.d/leak", 0o644, "Defaults env_reset\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "/etc/sudoers.d/leak") {
		t.Fatalf("readable drop-in should be reported even without /etc/sudoers: %v %q", ex, reason)
	}
}

// --- regression: a readable drop-in must not suppress "sudo -n -l" ---
// VM-verified on Ubuntu 16.04 (2026-12-21): with /etc/sudoers 0440 and a 0644
// /etc/sudoers.d fragment holding only Defaults, a non-root scan reported the
// LOW exposure but missed the user's own NOPASSWD find rule (in a 0440 file).

const sudoLNonAdmin = `Matching Defaults entries for alice on vm:
    env_reset, mail_badpass, !lecture

User alice may run the following commands on vm:
    (root) NOPASSWD: /usr/bin/find
`

func TestReadableDropInDoesNotSuppressSudoListFallback(t *testing.T) {
	// /etc/sudoers is a directory here so reading it fails even though the tests
	// run as root - the same outcome as a 0440 file for a non-root scan.
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "alice": 1001}).
		Mkdir("/etc/sudoers", 0o700).
		Mkdir("/etc/sudoers.d", 0o755).
		Write("/etc/sudoers.d/defaults", 0o644, "Defaults:alice !lecture\n").
		Mkdir("/usr/bin", 0o755).
		Write("/usr/bin/find", 0o755, "x").
		WithCommands(map[string]string{"sudo": sudoLNonAdmin})
	ex, reason := scanSudo(e.Target())
	if !ex {
		t.Fatalf("expected findings, got %q", reason)
	}
	for _, want := range []string{
		"sudo -l",                 // the rule came from the fallback
		"/usr/bin/find",           // the user's own NOPASSWD rule
		"severity: CRITICAL",      // find is a GTFOBins shell escape
		"/etc/sudoers.d/defaults", // the policy exposure is still reported
	} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
}

func TestPartialPolicyWithoutFindingsIsUnavailable(t *testing.T) {
	// Main file unreadable, sudo -n -l unavailable, one readable drop-in that is
	// not itself exposed (0440 root:root): the rest of the policy is unknown, so
	// the verdict must be error, never a clean false.
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		Mkdir("/etc/sudoers", 0o700).
		Mkdir("/etc/sudoers.d", 0o755).
		Write("/etc/sudoers.d/defaults", 0o440, "Defaults env_reset\n")
	for name, scan := range map[string]func(probe.Target) (bool, string){"T-01": scanSudo, "T-02": scanPreload} {
		ex, reason := scan(e.Target())
		if ex {
			t.Fatalf("%s: no finding expected: %s", name, reason)
		}
		if msg, ok := probe.IsUnavailable(reason); !ok || !strings.Contains(msg, "only readable /etc/sudoers.d files") {
			t.Errorf("%s: partial policy must be Unavailable with an explanation, got %q", name, reason)
		}
	}
}

func TestGroupReadableSudoersUnknownMembershipNotReported(t *testing.T) {
	// 0440 root:ghost where group "ghost" is not in /etc/group: membership cannot
	// be confirmed, so (as in T-09) no exposure is reported.
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		WriteOwned("/etc/sudoers.d/app", 0o440, 0, 4242, "Defaults mail_badpass\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("unknown group membership must not be reported: %s", reason)
	}
}

func TestReadableDropInInsidePrivateSudoersDirNotReported(t *testing.T) {
	// RHEL ships /etc/sudoers.d as 0750 root:root. A 0644 drop-in inside it is not
	// readable by users (no search permission on the directory; VM-verified on
	// CentOS Stream 10, where the pre-fix root scan reported it as exposed).
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/sudoers.d/app", 0o644, "Defaults mail_badpass\n").
		Chmod("/etc/sudoers.d", 0o750)
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("drop-in behind 0750 root:root sudoers.d is not readable by users: %s", reason)
	}
	e.Chmod("/etc/sudoers.d", 0o755)
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "readable by any user on the system") {
		t.Fatalf("drop-in in 0755 sudoers.d must be reported: %v %s", ex, reason)
	}
}

func TestUntrustedDropInRulesAreSkipped(t *testing.T) {
	// sudo ignores a world-writable drop-in, so a NOPASSWD rule inside one is not
	// live and must not be reported (it would be a false "you have root via sudo").
	// Main /etc/sudoers is clean, so the overall verdict is not exploitable.
	// (A world-readable 0666 drop-in may still raise the separate low-severity
	// policy-exposure finding; what must not appear is the escalation rule itself.)
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/sudoers.d/evil", 0o666, "alice ALL=(root) NOPASSWD: /usr/bin/find\n")
	_, reason := scanSudo(e.Target())
	if strings.Contains(reason, "sudo find") || strings.Contains(reason, "as root") || strings.Contains(reason, "-exec") {
		t.Fatalf("escalation rule in a world-writable drop-in sudo ignores must be skipped: %q", reason)
	}
}

func TestTrustedDropInRulesStillReported(t *testing.T) {
	// A root-owned 0440 drop-in is honoured by sudo, so its escalation rule is live.
	e := env(t, "root ALL=(ALL:ALL) ALL\n").
		Write("/etc/sudoers.d/ok", 0o440, "alice ALL=(root) NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("rule in a trusted drop-in should still be reported: %v %q", ex, reason)
	}
}

func TestWorldWritableMainSudoersNotParsedAsLive(t *testing.T) {
	// A world-writable /etc/sudoers disables sudo entirely, so its rules are not
	// live. With no sudo -l available the outcome is error, never a reported rule.
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/bin/find\n").Chmod("/etc/sudoers", 0o666)
	ex, reason := scanSudo(e.Target())
	if ex || strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("rules in a world-writable /etc/sudoers must not be reported as live: %v %q", ex, reason)
	}
}

func TestACLWriteByLDAPOnlyGroupReported(t *testing.T) {
	// VM-verified 2026-12-31 (AlmaLinux 9.6 + SSSD/LDAP): a NOPASSWD target
	// 0750 root:root with an ACL g:25002:rwx, where gid 25002 is defined only in
	// LDAP and the local invoker holds it as a supplementary group. The invoker
	// overwrote the target and ran it as root. The gid is not in /etc/group, so
	// its membership cannot be proven to exclude the invoker: keep it.
	acl := []byte{2, 0, 0, 0,
		0x01, 0, 7, 0, 0xff, 0xff, 0xff, 0xff, // USER_OBJ rwx
		0x04, 0, 5, 0, 0xff, 0xff, 0xff, 0xff, // GROUP_OBJ r-x
		0x08, 0, 7, 0, 0xaa, 0x61, 0, 0, // GROUP 25002 rwx
		0x10, 0, 7, 0, 0xff, 0xff, 0xff, 0xff, // MASK rwx
		0x20, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, // OTHER ---
	}
	e := env(t, "alice ALL=(root) NOPASSWD: /opt/target4\n").
		Write("/opt/target4", 0o770, "x").
		WithXattr("/opt/target4", "system.posix_acl_access", acl)
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "> /opt/target4") {
		t.Fatalf("NOPASSWD target writable via an LDAP-only ACL group missed: %v %q", ex, reason)
	}

	// Control: the same ACL with the LDAP group's write removed is not writable.
	acl[22] = 5 // GROUP 25002 r-x
	e2 := env(t, "alice ALL=(root) NOPASSWD: /opt/target4\n").
		Write("/opt/target4", 0o770, "x").
		WithXattr("/opt/target4", "system.posix_acl_access", acl)
	if _, reason := scanSudo(e2.Target()); strings.Contains(reason, "> /opt/target4") {
		t.Fatalf("read-only ACL group reported as a writer: %q", reason)
	}
}
