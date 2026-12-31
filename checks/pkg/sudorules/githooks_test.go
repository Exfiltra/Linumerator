package sudorules

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func gitEnv(t *testing.T, sudoers, gitVersion string) *probetest.Env {
	t.Helper()
	e := env(t, sudoers).Write("/usr/bin/git", 0o755, "x")
	if gitVersion != "" {
		e = e.WithCommands(map[string]string{"git": gitVersion})
	}
	return e
}

func TestGitPullOldGitConfirmed(t *testing.T) {
	// git < 2.35.2: no safe.directory check, so the attacker's own repo + hook runs.
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git pull\n", "git version 2.7.4\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "post-merge") || !strings.Contains(reason, "no safe.directory") {
		t.Fatalf("old-git git pull should be confirmed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") {
		t.Errorf("expected CRITICAL for root victim: %s", reason)
	}
}

func TestGitCheckoutOldGitPostCheckout(t *testing.T) {
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git checkout\n", "git version 2.7.4\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "post-checkout") {
		t.Fatalf("git checkout should map to post-checkout: %v %q", ex, reason)
	}
}

func TestGitPullNewGitUnconfirmedLow(t *testing.T) {
	// git >= 2.35.2 with no safe.directory wildcard: attacker-owned repo blocked.
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git pull\n", "git version 2.52.0\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "unconfirmed") || !strings.Contains(reason, "severity: LOW") {
		t.Fatalf("new-git git pull should be LOW unconfirmed: %v %q", ex, reason)
	}
}

func TestGitPullNewGitSafeDirectoryWildcardConfirmed(t *testing.T) {
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git pull\n", "git version 2.52.0\n").
		Write("/etc/gitconfig", 0o644, "[safe]\n\tdirectory = *\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "safe.directory = *") || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("new-git with safe.directory=* should be confirmed CRITICAL: %v %q", ex, reason)
	}
}

func TestGitPullUnknownVersionLow(t *testing.T) {
	// No git command available: version undetermined -> LOW unconfirmed.
	e := env(t, "alice ALL=(root) NOPASSWD: /usr/bin/git pull\n").Write("/usr/bin/git", 0o755, "x")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") {
		t.Fatalf("unknown git version should be LOW unconfirmed: %v %q", ex, reason)
	}
}

func TestGitFetchNotReported(t *testing.T) {
	// fetch alone runs no hook.
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git fetch\n", "git version 2.7.4\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "hook") {
		t.Fatalf("git fetch should not be a hook finding: %q", reason)
	}
}

func TestGitStatusNotReported(t *testing.T) {
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git status\n", "git version 2.7.4\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "hook") {
		t.Fatalf("git status should not be a hook finding: %q", reason)
	}
}

func TestGitPullNoexecNotReported(t *testing.T) {
	// NOEXEC blocks git from exec'ing the hook.
	e := gitEnv(t, "alice ALL=(root) NOEXEC:NOPASSWD: /usr/bin/git pull\n", "git version 2.7.4\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "hook") {
		t.Fatalf("NOEXEC git pull should not be a hook finding: %q", reason)
	}
}

func TestGitPullAdminUserNotReported(t *testing.T) {
	e := gitEnv(t, "%sudo ALL=(ALL) NOPASSWD: ALL\nalice ALL=(root) NOPASSWD: /usr/bin/git pull\n", "git version 2.7.4\n").
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "hook") {
		t.Fatalf("git pull for an admin-group user should not be reported: %q", reason)
	}
}

func TestGitPullNewGitSafeDirectorySingleQuotedConfirmed(t *testing.T) {
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git pull\n", "git version 2.52.0\n").
		Write("/etc/gitconfig", 0o644, "[safe]\n\tdirectory = '*'\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "safe.directory = *") || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("single-quoted safe.directory='*' should be confirmed CRITICAL: %v %q", ex, reason)
	}
}

func TestGitDashCWithWritableRootRepoConfirmedOnModernGit(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -C /opt/repo pull\n", "git version 2.52.0\n").
		Mkdir("/opt/repo/.git/hooks", 0o777).
		Write("/opt/repo/.git/config", 0o644, "[core]\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("pinned root-owned repo with writable .git/hooks should be confirmed CRITICAL even on git 2.52.0: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "/opt/repo/.git/hooks/post-merge") || !strings.Contains(reason, "sudo /usr/bin/git -C /opt/repo pull") {
		t.Errorf("expected pinned hook path and sudo command, got: %s", reason)
	}
}

func TestGitDashCWithWritableConfigReported(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -C /opt/repo pull\n", "git version 2.52.0\n").
		Mkdir("/opt/repo/.git/hooks", 0o755).
		WriteOwned("/opt/repo/.git/config", 0o666, 0, 0, "[core]\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "/opt/repo/.git/config") || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("pinned root-owned repo with writable .git/config should be confirmed CRITICAL: %v %q", ex, reason)
	}
}

func TestGitDashCWithCleanRootRepoNotReported(t *testing.T) {
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -C /opt/repo pull\n", "git version 2.7.4\n").
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Write("/opt/repo/.git/config", 0o644, "[core]\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("clean root-owned pinned repo must emit no finding (no mktemp -d suggestion): %q", reason)
	}
}

func TestGitDashCWithOtherOwnerVersionGated(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	// Owned by alice (not root/victim): git >= 2.35.2 without safe.directory=* -> LOW unconfirmed.
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -C /opt/repo pull\n", "git version 2.52.0\n").
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Chown("/opt/repo/.git", 1001, 1001).
		Chown("/opt/repo/.git/hooks", 1001, 1001).
		WriteOwned("/opt/repo/.git/config", 0o644, 1001, 1001, "[core]\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "unconfirmed") {
		t.Fatalf("non-root/non-victim pinned repo on git 2.52.0 should be LOW unconfirmed: %v %q", ex, reason)
	}

	// Same repo on git < 2.35.2 -> confirmed CRITICAL.
	eOld := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -C /opt/repo pull\n", "git version 2.7.4\n").
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Chown("/opt/repo/.git", 1001, 1001).
		Chown("/opt/repo/.git/hooks", 1001, 1001).
		WriteOwned("/opt/repo/.git/config", 0o644, 1001, 1001, "[core]\n")
	ex, reason = scanSudo(eOld.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("non-root pinned repo on git 2.7.4 should be confirmed CRITICAL: %v %q", ex, reason)
	}
}

func TestGitDashCAndDashCOptionParsing(t *testing.T) {
	p, ok := parseGitSpec("/usr/bin/git -C /opt/repo -c core.pager=cat --work-tree /opt/wt pull")
	if !ok || p.sub != "pull" || p.hook != "post-merge" || p.repoDir != "/opt/repo" {
		t.Fatalf("unexpected parseGitSpec result: %+v ok=%v", p, ok)
	}
	p2, ok := parseGitSpec("/usr/bin/git --git-dir=/opt/bare.git checkout")
	if !ok || p2.sub != "checkout" || p2.hook != "post-checkout" || p2.gitDir != "/opt/bare.git" {
		t.Fatalf("unexpected parseGitSpec result for --git-dir=: %+v ok=%v", p2, ok)
	}
	if _, ok := parseGitSpec("/usr/bin/git -C /opt/repo status"); ok {
		t.Fatalf("git -C ... status must not trigger hook finding")
	}
	// Unpinned -c option still triggers normal hook finding.
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -c color.ui=false pull\n", "git version 2.7.4\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "post-merge") || !strings.Contains(reason, "mktemp -d") {
		t.Fatalf("unpinned git -c ... pull should emit standard confirmed finding: %v %q", ex, reason)
	}
}

func TestGitDashCOtherUserWritableNotReported(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := gitEnv(t, "alice ALL=(root) NOPASSWD: /usr/bin/git -C /opt/repo pull\n", "git version 2.52.0\n").
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Chown("/opt/repo/.git/hooks", 1002, 1002).
		Write("/opt/repo/.git/config", 0o644, "[core]\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("alice cannot write bob-owned .git/hooks, must not report: %q", reason)
	}
}
