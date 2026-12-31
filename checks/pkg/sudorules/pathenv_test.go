package sudorules

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// sudoVUbuntu1816 is root's "sudo -V" from the Ubuntu 16.04 lab VM (sudo 1.8.16),
// trimmed to the lines parseSudoV reads. Note the 1.8 "check for sanity" wording
// and that the sudoers secure_path already appears in it.
const sudoVUbuntu1816 = `Sudo version 1.8.16
Sudoers policy plugin version 1.8.16
Sudoers file grammar version 45

Sudoers path: /etc/sudoers
Value to override user's $PATH with: /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
Reset the environment to a default set of variables
Environment variables to check for sanity:
	TZ
	TERM
	LINGUAS
	LC_*
Environment variables to remove:
	PYTHONPATH
	PERL5LIB
	BASH_ENV
Environment variables to preserve:
	XDG_CURRENT_DESKTOP
	PATH
	LS_COLORS
	COLORS
`

// sudoVCentOS10 is root's "sudo -V" from the CentOS Stream 10 lab VM (sudo
// 1.9.17p2), trimmed. The stock "Defaults env_keep = ..." already replaced the
// preserve list, so PATH is absent.
const sudoVCentOS10 = `Sudo version 1.9.17p2
Sudoers policy plugin version 1.9.17p2
Sudoers file grammar version 50

Sudoers path: /etc/sudoers
Value to override user's $PATH with: /sbin:/bin:/usr/sbin:/usr/bin
Reset the environment to a default set of variables
Environment variables to check for safety:
	TZ
	TERM
Environment variables to remove:
	PYTHONPATH
	BASH_ENV
Environment variables to preserve:
	XAUTHORITY
	LS_COLORS
	COLORS
	DISPLAY
`

// sudoVNoSecurePathNoPath is a root "sudo -V" for a build that keeps env_reset
// but whose effective preserve list lacks PATH and which sets no secure_path.
const sudoVNoSecurePathNoPath = `Sudo version 1.9.17p2
Sudoers path: /etc/sudoers
Reset the environment to a default set of variables
Environment variables to preserve:
	COLORS
	DISPLAY
`

// sudoVCompiledSecurePath is a root "sudo -V" for a --with-secure-path build:
// the override value appears even though sudoers sets none.
const sudoVCompiledSecurePath = `Sudo version 1.9.17p2
Sudoers path: /etc/sudoers
Value to override user's $PATH with: /usr/sbin:/usr/bin
Reset the environment to a default set of variables
Environment variables to preserve:
	PATH
	COLORS
`

const rhelEnvKeep = "Defaults env_reset\n" +
	"Defaults env_keep =  \"COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS\"\n" +
	"Defaults env_keep += \"MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE\"\n"

const previseScript = "#!/bin/bash\ngzip -c /var/data >/tmp/out\n"

func previseEnv(t *testing.T, sudoers string) *probetest.Env {
	t.Helper()
	return env(t, sudoers).
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, previseScript)
}

func TestParseSudoVUbuntu1816(t *testing.T) {
	b, ok := parseSudoV(sudoVUbuntu1816)
	if !ok || !b.Observed {
		t.Fatalf("root sudo -V output not recognised")
	}
	if !b.EnvReset || !b.SecurePath {
		t.Errorf("env_reset/secure_path not read: %+v", b)
	}
	if !pathInList("", "env_keep", b.Keep) {
		t.Errorf("PATH must be in the 1.8.16 preserve list: %v", b.Keep)
	}
	if len(b.Check) == 0 {
		t.Errorf("sudo 1.8 'check for sanity' list not parsed: %+v", b)
	}
	if len(b.Delete) == 0 {
		t.Errorf("remove list not parsed: %+v", b)
	}
}

func TestParseSudoVCentOS10(t *testing.T) {
	b, ok := parseSudoV(sudoVCentOS10)
	if !ok || !b.EnvReset || !b.SecurePath {
		t.Fatalf("CentOS sudo -V not parsed: %v %+v", ok, b)
	}
	if pathInList("", "env_keep", b.Keep) {
		t.Errorf("PATH must be absent from the CentOS preserve list: %v", b.Keep)
	}
	if len(b.Check) == 0 {
		t.Errorf("'check for safety' list not parsed")
	}
}

func TestParseSudoVNonRootIsNotObserved(t *testing.T) {
	// A non-root caller gets only the version lines.
	if _, ok := parseSudoV("Sudo version 1.9.17p2\nSudoers policy plugin version 1.9.17p2\nSudoers file grammar version 50\nSudoers I/O plugin version 1.9.17p2\n"); ok {
		t.Fatal("version-only output must fall back to the upstream baseline")
	}
	if _, ok := parseSudoV(sudoLOutput); ok {
		t.Fatal("sudo -l output must not be read as a sudo -V baseline")
	}
}

func TestPathInList(t *testing.T) {
	up := upstreamBaseline().Keep
	cases := []struct {
		name  string
		text  string
		start []string
		want  bool
	}{
		{"upstream default keeps PATH", "", up, true},
		{"RHEL replace drops PATH", rhelEnvKeep, up, false},
		{"RHEL replace then += PATH", rhelEnvKeep + "Defaults env_keep += PATH\n", up, true},
		{"replace list that names PATH", `env_keep = "COLORS PATH"`, up, true},
		{"-= PATH", "env_keep -= PATH", up, false},
		{"-= PATH then += PATH", "env_keep -= PATH, env_keep += PATH", up, true},
		{"!env_keep clears", "!env_keep", up, false},
		{"wildcard P* matches", `env_keep += "P*"`, nil, true},
		{"PATH=* matches any value", `env_keep += "PATH=*"`, nil, true},
		{"PATH=/usr/bin is a specific value", `env_keep += "PATH=/usr/bin"`, nil, false},
		{"PATHX is another variable", "env_keep += PATHX", nil, false},
		{"sudo -l style quoting", `env_reset, env_keep="COLORS DISPLAY", env_keep+="MAIL PS1"`, up, false},
		{"other list untouched", "env_delete += PATH", up, true},
	}
	for _, c := range cases {
		if got := pathInList(c.text, "env_keep", c.start); got != c.want {
			t.Errorf("%s: pathInList = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPathKeptInEnvResetAndDelete(t *testing.T) {
	up := upstreamBaseline()
	cases := []struct {
		text string
		want bool
	}{
		{"env_reset", true},
		{rhelEnvKeep, false},
		{rhelEnvKeep + "Defaults !env_reset\n", true}, // no reset: env_keep no longer matters
		{"!env_reset env_delete += PATH", false},
		{"!env_reset env_check += PATH", false},
		{"!env_reset env_delete += PATH, env_delete -= PATH", true},
	}
	for _, c := range cases {
		if got := pathKeptIn(c.text, up); got != c.want {
			t.Errorf("pathKeptIn(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}

func TestSanitizedForDiscardsRootScopedLeaks(t *testing.T) {
	observed := SudoBaseline{Observed: true, EnvReset: true, Keep: []string{"COLORS"}}
	if got := observed.sanitizedFor("env_keep -= PATH"); !pathInList("", "env_keep", got.Keep) {
		t.Errorf("a Defaults:root env_keep change must not be taken as the baseline: %v", got.Keep)
	}
	if got := observed.sanitizedFor(""); pathInList("", "env_keep", got.Keep) {
		t.Errorf("with no root-scoped Defaults the observed list must stand: %v", got.Keep)
	}
}

func TestExemptGroupIn(t *testing.T) {
	if g := exemptGroupIn(`secure_path=/usr/bin, exempt_group="%admins"`, ""); g != "admins" {
		t.Errorf("exempt_group = %q", g)
	}
	if g := exemptGroupIn("exempt_group=admins, !exempt_group", ""); g != "" {
		t.Errorf("!exempt_group must clear it, got %q", g)
	}
}

// TestPreviseRHELEnvKeepWithoutSecurePathNotReported is the CentOS/RHEL case found
// live: with secure_path removed, the stock "Defaults env_keep = ..." still drops
// PATH (it fell back to /usr/bin:/bin:/usr/sbin:/sbin), so the relative call is
// NOT hijackable and must not be reported.
func TestPreviseRHELEnvKeepWithoutSecurePathNotReported(t *testing.T) {
	e := previseEnv(t, rhelEnvKeep+"alice ALL=(root) NOPASSWD: /opt/backup.sh\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("RHEL env_keep = drops PATH; must not be reported: %q", reason)
	}
}

func TestPreviseRHELEnvKeepPlusPathReported(t *testing.T) {
	e := previseEnv(t, rhelEnvKeep+"Defaults env_keep += PATH\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "PATH=/tmp/val:$PATH sudo /opt/backup.sh") {
		t.Fatalf("env_keep += PATH re-enables the hijack: %v %q", ex, reason)
	}
}

func TestPreviseRHELNoEnvResetReported(t *testing.T) {
	e := previseEnv(t, rhelEnvKeep+"Defaults !env_reset\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n")
	if ex, reason := scanSudo(e.Target()); !ex {
		t.Fatalf("!env_reset keeps the caller's PATH: %q", reason)
	}
}

func TestPreviseScopedEnvKeepPathOnlyForThatUser(t *testing.T) {
	e := previseEnv(t, rhelEnvKeep+"Defaults:alice env_keep += PATH\n"+
		"alice ALL=(root) NOPASSWD: /opt/backup.sh\nbob ALL=(root) NOPASSWD: /opt/backup.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice -> root") {
		t.Fatalf("alice keeps PATH via her scoped Defaults: %v %q", ex, reason)
	}
	if strings.Contains(reason, "user bob -> root") {
		t.Errorf("bob's PATH is still dropped by the global env_keep =: %q", reason)
	}
}

// TestPreviseSetenvTagBeatsSecurePath: with SETENV, a PATH given on the sudo
// command line skips env_keep and secure_path, so the hijack works even with
// secure_path set - and the command must put PATH after sudo.
func TestPreviseSetenvTagBeatsSecurePath(t *testing.T) {
	e := previseEnv(t, "Defaults secure_path=\"/usr/sbin:/usr/bin\"\nalice ALL=(root) NOPASSWD:SETENV: /opt/backup.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "sudo PATH=/tmp/val:$PATH /opt/backup.sh") {
		t.Fatalf("SETENV lets the caller set PATH despite secure_path: %v %q", ex, reason)
	}
}

func TestPreviseDefaultsSetenvWithRHELEnvKeepReported(t *testing.T) {
	e := previseEnv(t, rhelEnvKeep+"Defaults setenv\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "sudo PATH=/tmp/val:$PATH") {
		t.Fatalf("Defaults setenv lets the caller set PATH: %v %q", ex, reason)
	}
}

func TestPreviseNoSetenvTagOverridesDefaultsSetenv(t *testing.T) {
	e := previseEnv(t, "Defaults secure_path=\"/usr/bin\"\nDefaults setenv\nalice ALL=(root) NOPASSWD:NOSETENV: /opt/backup.sh\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("NOSETENV overrides Defaults setenv and secure_path holds: %q", reason)
	}
}

func TestPreviseExemptGroupBypassesSecurePath(t *testing.T) {
	// alice's primary group is "alice"; exempt_group members are not subject to
	// secure_path, and upstream's env_keep keeps PATH.
	e := previseEnv(t, "Defaults secure_path=\"/usr/bin\", exempt_group=alice\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n")
	if ex, reason := scanSudo(e.Target()); !ex {
		t.Fatalf("exempt_group members keep their PATH despite secure_path: %q", reason)
	}
}

// TestPreviseCompiledSecurePathSuppresses: sudoers sets no secure_path, but root's
// sudo -V shows a --with-secure-path build, so PATH is still overridden.
func TestPreviseCompiledSecurePathSuppresses(t *testing.T) {
	e := previseEnv(t, "alice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		WithCommands(map[string]string{"sudo": sudoVCompiledSecurePath})
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a compiled-in secure_path must suppress the finding: %q", reason)
	}
}

// TestPreviseObservedKeepWithoutPathSuppresses: the installed sudo's effective
// preserve list lacks PATH (sudo -V), with no env_keep line in sudoers.
func TestPreviseObservedKeepWithoutPathSuppresses(t *testing.T) {
	e := previseEnv(t, "alice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		WithCommands(map[string]string{"sudo": sudoVNoSecurePathNoPath})
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("observed baseline without PATH must suppress the finding: %q", reason)
	}
}

// TestPreviseRootScopedLeakIgnored: a Defaults:root env_keep -= PATH shows up in
// root's sudo -V, but does not apply to alice, so she is still reported.
func TestPreviseRootScopedLeakIgnored(t *testing.T) {
	e := previseEnv(t, "Defaults:root env_keep -= PATH\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		WithCommands(map[string]string{"sudo": sudoVNoSecurePathNoPath})
	if ex, reason := scanSudo(e.Target()); !ex {
		t.Fatalf("a root-scoped Defaults leak must not suppress alice's finding: %q", reason)
	}
}

const sudoLRHEL = `Matching Defaults entries for alice on centos:
    !visiblepw, always_set_home, match_group_by_gid, always_query_group_plugin, env_reset, env_keep="COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS", env_keep+="MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE"

User alice may run the following commands on centos:
    (root) NOPASSWD: /opt/backup.sh
`

const sudoLUpstream = `Matching Defaults entries for alice on host:
    env_reset

User alice may run the following commands on host:
    (root) NOPASSWD: /opt/backup.sh
`

func sudoLEnv(t *testing.T, out string) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "alice": 1001}).
		WithCommands(map[string]string{"sudo": out}).
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, previseScript)
}

// TestPreviseSudoLRHELEnvKeepNotReported: a non-root scan sees the RHEL env_keep
// replacement in "sudo -l" Matching Defaults and does not report.
func TestPreviseSudoLRHELEnvKeepNotReported(t *testing.T) {
	if ex, reason := scanSudo(sudoLEnv(t, sudoLRHEL).Target()); ex {
		t.Fatalf("sudo -l RHEL env_keep = must suppress the finding: %q", reason)
	}
}

// TestPreviseSudoLUpstreamReported: a non-root scan with no secure_path and no
// env_keep replacement falls back to upstream's baseline (PATH kept) and reports.
func TestPreviseSudoLUpstreamReported(t *testing.T) {
	ex, reason := scanSudo(sudoLEnv(t, sudoLUpstream).Target())
	if !ex || !strings.Contains(reason, "relative name") {
		t.Fatalf("sudo -l upstream baseline must report: %v %q", ex, reason)
	}
}

const sudoLSecurePath = `Matching Defaults entries for alice on host:
    env_reset, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

User alice may run the following commands on host:
    (root) NOPASSWD: /opt/backup.sh
`

// TestPreviseSudoLSecurePathNotReported: a non-root scan sees secure_path in the
// "sudo -l" Matching Defaults (as Ubuntu prints it) and does not report.
func TestPreviseSudoLSecurePathNotReported(t *testing.T) {
	if ex, reason := scanSudo(sudoLEnv(t, sudoLSecurePath).Target()); ex {
		t.Fatalf("sudo -l secure_path must suppress the finding: %q", reason)
	}
}
