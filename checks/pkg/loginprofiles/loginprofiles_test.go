package loginprofiles

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// newEnv is a stock Debian/Kali login setup: every artifact root-owned and only
// root may write it.
func newEnv(t *testing.T) *probetest.Env {
	t.Helper()

	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "ops": 1002}).
		WithGroups(map[string]int{"root": 0, "ops": 1002, "shadow": 42}).
		Write("/etc/profile", 0o644, "# /etc/profile\n").
		Write("/etc/environment", 0o644, "PATH=/usr/bin\n").
		Mkdir("/etc/profile.d", 0o755).
		Write("/etc/profile.d/alias.sh", 0o644, "alias ll='ls -l'\n").
		Mkdir("/etc/update-motd.d", 0o755).
		Write("/etc/update-motd.d/50-landscape", 0o755, "#!/bin/sh\ntrue\n")
}

func TestCleanProfilesPass(t *testing.T) {
	exploitable, reason := scan(newEnv(t).Target())
	if exploitable {
		t.Fatalf("clean login profiles reported exploitable: %s", reason)
	}
}

func TestGroupWritableSnippet(t *testing.T) {
	env := newEnv(t).WriteOwned("/etc/profile.d/ops.sh", 0o664, 0, 1002, "# ops\n")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("/etc/profile.d/ops.sh writable by group ops must be exploitable")
	}
	for _, want := range []string{"/etc/profile.d/ops.sh", "group ops", "sourced by /etc/profile"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestWorldWritableProfileDirectory(t *testing.T) {
	env := newEnv(t).Chmod("/etc/profile.d", 0o777)

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("a world-writable profile.d lets anyone add a snippet")
	}
	if !strings.Contains(reason, "/etc/profile.d") || !strings.Contains(reason, "add a new") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestBootScriptNeedsExecuteBit(t *testing.T) {
	// A non-executable /etc/rc.local is never run, so its write bits are moot.
	env := newEnv(t).Write("/etc/rc.local", 0o666, "#!/bin/sh\n")

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("non-executable rc.local reported: %s", reason)
	}
}

func TestExecutableBootScriptIsReported(t *testing.T) {
	env := newEnv(t).WriteOwned("/etc/rc.local", 0o775, 0, 1002, "#!/bin/sh\n")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("0775 /etc/rc.local runs as root and is writable by its group")
	}
	if !strings.Contains(reason, "/etc/rc.local") || !strings.Contains(reason, "end of boot") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestMotdScriptPermissions(t *testing.T) {
	env := newEnv(t).WriteOwned("/etc/update-motd.d/50-landscape", 0o764, 0, 1002, "script")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("pam_motd runs this script as root, so 0764 must be reported")
	}
	if !strings.Contains(reason, "pam_motd") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestRootRootGroupWriteIgnored(t *testing.T) {
	env := newEnv(t).Chmod("/etc/profile", 0o664)

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("root:root group write is hardening advice only: %s", reason)
	}
}

func TestMissingArtifactsAreSkipped(t *testing.T) {
	// Only /etc/profile exists here, and nobody but root may write it.
	env := probetest.New(t).Write("/etc/profile", 0o644, "x")

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("nothing is writable here: %s", reason)
	}
}

func TestDottedMotdFileIsSkipped(t *testing.T) {
	// run-parts (pam_motd) skips names with a dot, so an executable README.txt in
	// update-motd.d is never run. Reporting it would be a false positive.
	env := newEnv(t).WriteOwned("/etc/update-motd.d/README.txt", 0o775, 0, 1002, "#!/bin/sh\n")

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("a dotted, never-run motd file was reported: %s", reason)
	}
}

func TestMotdSnippetWithoutDotIsReported(t *testing.T) {
	env := newEnv(t).WriteOwned("/etc/update-motd.d/99-evil", 0o775, 0, 1002, "#!/bin/sh\n")

	exploitable, reason := scan(env.Target())
	if !exploitable || !strings.Contains(reason, "99-evil") {
		t.Fatalf("a writable run-parts motd snippet must be reported: %v %q", exploitable, reason)
	}
}
