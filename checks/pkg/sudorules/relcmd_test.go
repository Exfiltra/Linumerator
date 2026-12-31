package sudorules

import (
	"strings"
	"testing"
)

// TestPreviseRelativeCommandNoSecurePathReported: a readable sudo-permitted shell
// script that runs a relative command, with no secure_path, is a PATH hijack.
func TestPreviseRelativeCommandNoSecurePathReported(t *testing.T) {
	e := env(t, "alice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\ndate\ngzip -c /var/data >/tmp/out\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "relative name") {
		t.Fatalf("relative-command PATH hijack missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "PATH=/tmp/val:$PATH sudo") {
		t.Errorf("expected a PATH-hijack command: %s", reason)
	}
}

// TestPreviseSecurePathSuppresses: with secure_path set, the caller's PATH is
// overridden, so the relative call is safe.
func TestPreviseSecurePathSuppresses(t *testing.T) {
	e := env(t, "Defaults secure_path=\"/usr/sbin:/usr/bin:/sbin:/bin\"\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\ngzip -c /var/data >/tmp/out\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("secure_path set must suppress the relative-command finding: %q", reason)
	}
}

// TestPreviseScopedSecurePathSuppresses: secure_path scoped to the invoker.
func TestPreviseScopedSecurePathSuppresses(t *testing.T) {
	e := env(t, "Defaults:alice secure_path=\"/usr/bin\"\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\ngzip -c /var/data >/tmp/out\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("scoped secure_path must suppress the finding: %q", reason)
	}
}

// TestPreviseAbsoluteCommandsOnlyNotReported: a script that calls every command
// by absolute path has nothing to hijack.
func TestPreviseAbsoluteCommandsOnlyNotReported(t *testing.T) {
	e := env(t, "alice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\n/bin/date\n/bin/gzip -c /var/data >/tmp/out\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("absolute-only script must not be reported: %q", reason)
	}
}

// TestPreviseBuiltinsOnlyNotReported: a script that uses only shell builtins is
// not PATH-hijackable.
func TestPreviseBuiltinsOnlyNotReported(t *testing.T) {
	e := env(t, "alice ALL=(root) NOPASSWD: /opt/hello.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/hello.sh", 0o755, "#!/bin/bash\necho hello\ncd /tmp\nexport X=1\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("builtins-only script must not be reported: %q", reason)
	}
}

// TestPreviseNoShebangNotReported: a sudo-run script must carry a shebang; a file
// without one is not treated as a shell script here.
func TestPreviseNoShebangNotReported(t *testing.T) {
	e := env(t, "alice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "gzip -c /var/data\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("shebang-less file must not be treated as a hijackable shell script: %q", reason)
	}
}

// TestSecurePathNegationOrderSensitive: a later "!secure_path" (global or
// scoped) must undo an earlier "secure_path=" assignment.
func TestSecurePathNegationOrderSensitive(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"global set", `Defaults secure_path="/usr/bin"`, true},
		{"set then negated", `Defaults secure_path="/usr/bin" Defaults !secure_path`, false},
		{"negated then set", `Defaults !secure_path Defaults secure_path="/usr/bin"`, true},
		{"comma separated negated", `secure_path="/usr/bin", !secure_path`, false},
		{"empty", `env_reset`, false},
	}
	for _, tc := range cases {
		if got := securePathIn(tc.text); got != tc.want {
			t.Errorf("%s: securePathIn(%q) = %v, want %v", tc.name, tc.text, got, tc.want)
		}
	}

	e := env(t, "Defaults secure_path=\"/usr/sbin:/usr/bin:/sbin:/bin\"\nDefaults:alice !secure_path\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\ngzip -c /var/data >/tmp/out\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "relative name") {
		t.Fatalf("scoped !secure_path after global secure_path should re-enable relative-command finding: %v %q", ex, reason)
	}
}

// TestPreviseNoExecSuppressesRelativeCommand: NOEXEC blocks the script from
// exec'ing a hijacked relative command, so no finding should be emitted.
func TestPreviseNoExecSuppressesRelativeCommand(t *testing.T) {
	e := env(t, "alice ALL=(root) NOEXEC:NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\ntar -cf /tmp/a.tar /etc/hosts\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("NOEXEC must suppress relative-command PATH hijack: %q", reason)
	}

	e2 := env(t, "Defaults noexec\nalice ALL=(root) NOPASSWD: /opt/backup.sh\n").
		Mkdir("/opt", 0o755).
		Write("/opt/backup.sh", 0o755, "#!/bin/bash\ntar -cf /tmp/a.tar /etc/hosts\n")
	if ex, reason := scanSudo(e2.Target()); ex {
		t.Fatalf("global Defaults noexec must suppress relative-command PATH hijack: %q", reason)
	}
}

// TestFirstRelativeCommandShellParsingCoversLiveFPs verifies the shell parser
// fixes for live-confirmed false positives while keeping real hijacks caught.
func TestFirstRelativeCommandShellParsingCoversLiveFPs(t *testing.T) {
	cleanCases := []struct {
		name string
		body string
	}{
		{"for loop var", "#!/bin/bash\nfor item in a b; do /bin/echo \"$item\"; done\n"},
		{"select loop var", "#!/bin/bash\nselect opt in a b; do /bin/echo \"$opt\"; break; done\n"},
		{"heredoc body and delim", "#!/bin/bash\n/bin/cat <<EOF\nhello\nrelcmd\nEOF\n"},
		{"heredoc indented", "#!/bin/bash\n/bin/cat <<-EOF\n\trelcmd\n\tEOF\n"},
		{"heredoc quoted delim", "#!/bin/bash\n/bin/cat <<'EOF'\nrelcmd\nEOF\n"},
		{"here-string", "#!/bin/bash\n/bin/cat <<< relword\n"},
		{"stdout redirection target", "#!/bin/bash\n/bin/echo ok > out.log\n"},
		{"append and stderr redirection", "#!/bin/bash\n/bin/echo ok >> out.log 2>&1\n/bin/echo err 2>err.log &>>all.log\n"},
		{"bare redirection truncate", "#!/bin/bash\n> out.log\n"},
		{"multiline case patterns", "#!/bin/bash\ncase \"$1\" in\n  start|restart)\n    /bin/true\n    ;;\n  stop)\n    /bin/false\n    ;;\n  *)\n    /bin/echo usage\n    ;;\nesac\n"},
		{"single-line case", "#!/bin/bash\ncase \"$1\" in start) /bin/true ;; stop) /bin/false ;; esac\n"},
		{"function def headers", "#!/bin/bash\nhelper() {\n  /bin/true\n}\nfunction other() {\n  /bin/false\n}\nhelper\nother\n"},
		{"arithmetic expansion", "#!/bin/bash\nx=$((count + 1))\n/bin/echo \"$x\"\n"},
	}
	for _, tc := range cleanCases {
		if cmd, ok := firstRelativeCommand(tc.body); ok {
			t.Errorf("%s: unexpected relative command %q in:\n%s", tc.name, cmd, tc.body)
		}
	}

	dirtyCases := []struct {
		name string
		body string
		want string
	}{
		{"for cmd subst dollar paren", "#!/bin/bash\nfor x in $(relcmd arg); do /bin/echo \"$x\"; done\n", "relcmd"},
		{"for cmd subst backtick", "#!/bin/bash\nfor x in `relcmd arg`; do /bin/echo \"$x\"; done\n", "relcmd"},
		{"nested cmd subst", "#!/bin/bash\n/bin/echo \"$(/bin/echo $(nestedcmd))\"\n", "nestedcmd"},
		{"case body relative cmd", "#!/bin/bash\ncase \"$1\" in\n  start)\n    relsvc\n    ;;\nesac\n", "relsvc"},
		{"redirection before relative cmd", "#!/bin/bash\n2>/dev/null relcmd\n", "relcmd"},
		{"heredoc with relative cmd", "#!/bin/bash\ncat <<EOF\nhello\nEOF\n", "cat"},
		{"function body relative cmd", "#!/bin/bash\nhelper() {\n  relfn\n}\n", "relfn"},
		{"single-line case second arm", "#!/bin/bash\ncase \"$1\" in start) /bin/true ;; stop) relstop ;; esac\n", "relstop"},
	}
	for _, tc := range dirtyCases {
		if cmd, ok := firstRelativeCommand(tc.body); !ok || cmd != tc.want {
			t.Errorf("%s: got (%q, %v), want (%q, true)", tc.name, cmd, ok, tc.want)
		}
	}
}
