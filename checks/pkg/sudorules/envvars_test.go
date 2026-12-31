package sudorules

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// envInterp extends the shared env helper with interpreter binaries and a couple
// of wrapper scripts the interpreter-variable tests point sudo rules at.
func envInterp(t *testing.T, sudoers string) *probetest.Env {
	t.Helper()
	return env(t, sudoers).
		Write("/usr/bin/python3", 0o755, "x").
		Write("/usr/bin/perl", 0o755, "x").
		Write("/usr/bin/ruby", 0o755, "x").
		Write("/usr/bin/node", 0o755, "x").
		Write("/usr/bin/bash", 0o755, "x").
		Write("/opt/admin.py", 0o755, "#!/usr/bin/python3\nimport shutil\n").
		Write("/opt/wrapper.sh", 0o755, "#!/bin/bash\ncd /opt && /usr/bin/python3 /opt/backup.py\n").
		Write("/opt/plain.sh", 0o755, "#!/bin/bash\necho hi\n")
}

func TestInterpPythonpathEnvKeepPythonCommand(t *testing.T) {
	e := envInterp(t, "Defaults env_keep += \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /usr/bin/python3 /opt/admin.py\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "PYTHONPATH") || !strings.Contains(reason, "runs python") {
		t.Fatalf("PYTHONPATH env_keep over a python command missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "user alice -> root") {
		t.Errorf("expected alice -> root: %s", reason)
	}
}

func TestInterpPythonpathNonPythonCommandNotReported(t *testing.T) {
	// PYTHONPATH is kept, but find does not run python: not a consumer, no finding.
	e := envInterp(t, "Defaults env_keep += \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /usr/bin/find\n")
	ex, reason := scanPreload(e.Target())
	if ex && strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("PYTHONPATH reported for a non-python command: %q", reason)
	}
}

func TestInterpPythonpathWrapperScript(t *testing.T) {
	// Admirer: a readable .sh wrapper that runs python; the child inherits PYTHONPATH.
	e := envInterp(t, "Defaults env_keep += \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /opt/wrapper.sh\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("wrapper-invokes-python PYTHONPATH missed: %v %q", ex, reason)
	}
}

func TestInterpWrapperCommentMentionNotReported(t *testing.T) {
	// A shell script that only mentions python in a comment is not a consumer.
	e := envInterp(t, "Defaults env_keep += \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /opt/commented.sh\n").
		Write("/opt/commented.sh", 0o755, "#!/bin/bash\n# we used to run python here\necho hi\n")
	ex, reason := scanPreload(e.Target())
	if ex && strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("commented-out python mention falsely reported: %q", reason)
	}
}

func TestInterpSetenvTagPython(t *testing.T) {
	e := envInterp(t, "alice ALL=(root) SETENV:NOPASSWD: /usr/bin/python3 /opt/admin.py\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "PYTHONPATH") || !strings.Contains(reason, "SETENV") {
		t.Fatalf("SETENV-tag PYTHONPATH missed: %v %q", ex, reason)
	}
}

func TestInterpBashEnvBashScript(t *testing.T) {
	e := envInterp(t, "Defaults env_keep += \"BASH_ENV\"\nalice ALL=(root) NOPASSWD: /opt/plain.sh\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "BASH_ENV") {
		t.Fatalf("BASH_ENV over a bash script missed: %v %q", ex, reason)
	}
}

func TestInterpBashEnvBareBashNotReported(t *testing.T) {
	// `sudo bash` with no script is an interactive shell and does not read BASH_ENV
	// (and is already a T-01 shell finding anyway).
	e := envInterp(t, "Defaults env_keep += \"BASH_ENV\"\nalice ALL=(root) NOPASSWD: /usr/bin/bash\n")
	ex, reason := scanPreload(e.Target())
	if ex && strings.Contains(reason, "BASH_ENV") {
		t.Fatalf("BASH_ENV reported for a bare interactive bash: %q", reason)
	}
}

func TestInterpPerl5libPerl(t *testing.T) {
	e := envInterp(t, "Defaults env_keep += \"PERL5LIB\"\nalice ALL=(root) NOPASSWD: /usr/bin/perl /opt/x.pl\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "PERL5LIB") || !strings.Contains(reason, "runs perl") {
		t.Fatalf("PERL5LIB over perl missed: %v %q", ex, reason)
	}
}

func TestInterpRubyoptRuby(t *testing.T) {
	e := envInterp(t, "Defaults env_keep += \"RUBYOPT\"\nalice ALL=(root) NOPASSWD: /usr/bin/ruby /opt/x.rb\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "RUBYOPT") {
		t.Fatalf("RUBYOPT over ruby missed: %v %q", ex, reason)
	}
}

func TestInterpNodeOptionsNode(t *testing.T) {
	e := envInterp(t, "Defaults env_keep += \"NODE_OPTIONS\"\nalice ALL=(root) NOPASSWD: /usr/bin/node /opt/x.js\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "NODE_OPTIONS") {
		t.Fatalf("NODE_OPTIONS over node missed: %v %q", ex, reason)
	}
}

func TestInterpScriptByExtensionShebang(t *testing.T) {
	// A sudo-permitted python script by path: its shebang confirms python.
	e := envInterp(t, "Defaults env_keep += \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /opt/admin.py\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("python-by-extension PYTHONPATH missed: %v %q", ex, reason)
	}
}

func TestInterpScopedEnvKeepOwnUser(t *testing.T) {
	// Scoped env_keep for svc preserves PYTHONPATH for svc's own python rule.
	e := envInterp(t, "Defaults:svc env_keep += \"PYTHONPATH\"\nsvc ALL=(root) NOPASSWD: /usr/bin/python3 /opt/admin.py\n")
	ex, reason := scanPreload(e.Target())
	if !ex || !strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("scoped env_keep PYTHONPATH for svc missed: %v %q", ex, reason)
	}
}

func TestInterpScopedEnvKeepOtherUserNotReported(t *testing.T) {
	// Scoped to svc only: alice's python rule is not a PYTHONPATH finding.
	e := envInterp(t, "Defaults:svc env_keep += \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /usr/bin/python3 /opt/admin.py\n")
	ex, reason := scanPreload(e.Target())
	if ex && strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("scoped-to-svc PYTHONPATH leaked to alice: %q", reason)
	}
}

func TestInterpEnvKeepMinusNotReported(t *testing.T) {
	// env_keep -= PYTHONPATH removes it: not a finding.
	e := envInterp(t, "Defaults env_keep -= \"PYTHONPATH\"\nalice ALL=(root) NOPASSWD: /usr/bin/python3 /opt/admin.py\n")
	ex, reason := scanPreload(e.Target())
	if ex && strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("env_keep -= PYTHONPATH falsely reported: %q", reason)
	}
}

func TestInterpAdminUserNotReported(t *testing.T) {
	// A user in the sudo group who already holds NOPASSWD ALL: no escalation.
	e := envInterp(t, "Defaults env_keep += \"PYTHONPATH\"\n%sudo ALL=(ALL) NOPASSWD: ALL\nalice ALL=(root) NOPASSWD: /usr/bin/python3 /opt/admin.py\n").
		WithGroups(map[string]int{"sudo": 27}).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:alice\n")
	ex, reason := scanPreload(e.Target())
	if ex && strings.Contains(reason, "PYTHONPATH") {
		t.Fatalf("PYTHONPATH reported for an admin-group user: %q", reason)
	}
}
