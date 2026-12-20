package authfiles

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// newEnv builds the distribution default: 0644 passwd/group, 0640 shadow
// databases owned by root:root and the shadow group, hashes reachable through
// the shadow group only.
func newEnv(t *testing.T) *probetest.Env {
	t.Helper()

	return probetest.New(t).
		WithGroups(map[string]int{"root": 0, "shadow": 42}).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\nshadow:x:42:\n").
		WriteOwned("/etc/shadow", 0o640, 0, 42, "root:!:19000:0:99999:7:::\n").
		WriteOwned("/etc/gshadow", 0o640, 0, 42, "root:!::\n")
}

func TestCleanHostPasses(t *testing.T) {
	exploitable, reason := scan(newEnv(t).Target())
	if exploitable {
		t.Fatalf("clean host reported exploitable: %s", reason)
	}
	if reason != "Not exploitable" {
		t.Fatalf("reason = %q, want %q", reason, "Not exploitable")
	}
}

func TestWorldWritablePasswd(t *testing.T) {
	env := newEnv(t).Write("/etc/passwd", 0o646, "root:x:0:0::/root:/bin/bash\n")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("/etc/passwd 0646 must be exploitable")
	}
	for _, want := range []string{"/etc/passwd", "any user on the system", "UID 0"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestGroupWritableShadow(t *testing.T) {
	// The shadow group must have a real member for the group-write to be exploitable;
	// an empty group confers nothing (audit #12), so put svc in it.
	env := newEnv(t).
		WriteOwned("/etc/shadow", 0o660, 0, 42, "root::19000:0:99999:7:::\n").
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nsvc:x:1500:1500::/home/svc:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\nshadow:x:42:svc\n")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("group-writable /etc/shadow (group has a member) must be exploitable")
	}
	if !strings.Contains(reason, "group shadow") || !strings.Contains(reason, "known password hash") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestWorldReadableShadow(t *testing.T) {
	env := newEnv(t).Write("/etc/shadow", 0o644, "root:$6$salt$hash:19000:0:99999:7:::\n")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("world-readable /etc/shadow must report the exposed hashes")
	}
	// Must name who can abuse it and what they gain, not just the exposure.
	for _, want := range []string{"offline cracking", "who:", "any user on the system", "root"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestRootGroupWriteIsIgnored(t *testing.T) {
	// root:root 0664 can only be written by root accounts, so it is hardening
	// advice rather than a confirmed escalation path.
	env := newEnv(t).Write("/etc/group", 0o664, "root:x:0:\n")

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("root:root group write must not be reported: %s", reason)
	}
}

func TestMissingFilesAreIgnored(t *testing.T) {
	exploitable, reason := scan(probetest.New(t).Target())
	if exploitable || reason != "Not exploitable" {
		t.Fatalf("empty root = %v, %q", exploitable, reason)
	}
}

func TestDocumentedDatabaseList(t *testing.T) {
	// Guards against an edit that adds a file the document does not describe.
	if len(databases) != 4 {
		t.Fatalf("databases has %d entries; update T-09-writable-account-databases.md", len(databases))
	}
	for _, db := range databases {
		if !strings.HasPrefix(db.path, "/etc/") || db.effect == "" {
			t.Errorf("bad database entry %+v", db)
		}
	}
}
