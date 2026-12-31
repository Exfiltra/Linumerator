package probe

import "testing"

func TestDefaultConfirmInjectedByReport(t *testing.T) {
	tt := Target{} // no Out: Report still fills Confirm
	got := tt.Report([]Finding{
		{Path: "/etc/cron.d/job", Evidence: "is writable by x", Effect: "e"},
		{Path: "/opt/a b/x", Evidence: "y", Effect: "e"},
		{Path: "group docker", Evidence: "z", Effect: "e"},             // not a path
		{Path: "/x", Evidence: "c", Effect: "e", Confirm: "getcap /x"}, // check-supplied wins
	})
	if got[0].Confirm != "namei -l '/etc/cron.d/job'" {
		t.Errorf("default confirm = %q", got[0].Confirm)
	}
	if got[1].Confirm != "namei -l '/opt/a b/x'" {
		t.Errorf("space path not quoted: %q", got[1].Confirm)
	}
	if got[2].Confirm != "" {
		t.Errorf("non-path finding should get no default confirm: %q", got[2].Confirm)
	}
	if got[3].Confirm != "getcap /x" {
		t.Errorf("check-supplied confirm must not be overwritten: %q", got[3].Confirm)
	}
}

func TestDefaultFixInjectedByReport(t *testing.T) {
	tt := Target{}
	got := tt.Report([]Finding{
		// absolute Path + Exploit, no Command: gets the default fix.
		{Path: "/etc/x", Effect: "e", Exploit: "echo evil >> /etc/x"},
		// has an Exploit but Command already set: not overwritten.
		{Path: "/etc/y", Effect: "e", Exploit: "attack", Command: "specific fix"},
		// no Exploit (e.g. a SUID/capability/posture finding): no default fix.
		{Path: "/bin/su", Effect: "e"},
		// Exploit set but Path not absolute: no default fix.
		{Path: "group docker", Effect: "e", Exploit: "su - x"},
	})
	if got[0].Command != "restrict write access to /etc/x (chown root:root, chmod go-w), or remove it" {
		t.Errorf("default fix = %q", got[0].Command)
	}
	if got[1].Command != "specific fix" {
		t.Errorf("check-supplied fix must not be overwritten: %q", got[1].Command)
	}
	if got[2].Command != "" {
		t.Errorf("finding with no Exploit must get no default fix: %q", got[2].Command)
	}
	if got[3].Command != "" {
		t.Errorf("non-absolute path must get no default fix: %q", got[3].Command)
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"/etc/passwd": "'/etc/passwd'",
		"/opt/a b/x":  "'/opt/a b/x'",
		"a'b":         `'a'\''b'`, // embedded single quote is escaped
		"/x's/y":      `'/x'\''s/y'`,
	}
	for in, want := range cases {
		if got := ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
