package authfiles

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func sbEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "sammy": 1001, "sunny": 1002}).
		WithGroups(map[string]int{"root": 0, "sammy": 1001, "sunny": 1002})
}

const rootShadowLine = "root:$6$abcd1234$QJ8wZ9xKq0Pw3rT5yU7iO9pAsDfGhJkLzXcVbNm1234567890aBcDeFgHiJkLmNoP:19000:0:99999:7:::\n"
const sammyShadowLine = "sammy:$6$efgh5678$ZxCvBnM1234567890aBcDeFgHiJkLmNoPqRsTuVwXyZ0987654321qWeRtYuIoP:19000:0:99999:7:::\n"

// HTB Sunday: /backup/shadow.backup readable leaks sammy's crackable hash.
func TestShadowBackupInBackupDirReadable(t *testing.T) {
	env := sbEnv(t).Write("/backup/shadow.backup", 0o644, sammyShadowLine)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "shadow-format hash backup") || !strings.Contains(reason, "sammy") {
		t.Fatalf("/backup/shadow.backup must be reported: %v %q", ex, reason)
	}
}

func TestShadowBackupVarBackupsWithRootIsRootGain(t *testing.T) {
	env := sbEnv(t).Write("/var/backups/shadow.bak", 0o644, rootShadowLine+sammyShadowLine)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "root (after cracking root's hash offline)") {
		t.Fatalf("a backup containing root's hash must gain root: %v %q", ex, reason)
	}
}

func TestShadowBackup0600Quiet(t *testing.T) {
	env := sbEnv(t).Write("/var/backups/shadow.bak", 0o600, rootShadowLine)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 shadow backup must be quiet: %s", reason)
	}
}

// A hash for an account that does not exist on this host is not usable as-is.
func TestShadowBackupUnknownAccountIgnored(t *testing.T) {
	env := sbEnv(t).Write("/backup/old.shadow", 0o644,
		"ghost:$6$zz$NoSuchAccountHashHere1234567890aBcDeFgHiJkLmNoPqRsTuVwX:19000:0:99999:7:::\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("hashes for non-existent accounts must be ignored: %s", reason)
	}
}

// A .htpasswd-style "user:$hash" fragment (no shadow aging fields) must not match.
func TestHtpasswdFragmentNotShadow(t *testing.T) {
	env := sbEnv(t).Write("/backup/.htpasswd", 0o644, "root:$apr1$abc$defghijklmnopqrstuv0\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a user:$hash fragment without shadow fields must not match as a shadow backup: %s", reason)
	}
}

// A bcrypt .htpasswd line ("user:$2y$...") has a crypt-shaped field[1] that passes
// reCryptHash, so only the 8-field (shadow aging) requirement keeps it from being
// misclassified as a shadow backup. This pins that gate.
func TestBcryptHtpasswdNotShadow(t *testing.T) {
	env := sbEnv(t).Write("/backup/.htpasswd", 0o644,
		"root:$2y$05$abcdefghijklmnopqrstuvQd9p6h2lKQ8bq0eU6wVtl0abcdefg\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a 2-field bcrypt htpasswd line must not match as a shadow backup: %s", reason)
	}
}

// Plain text / non-crypt content is not a shadow backup.
func TestNonShadowFileQuiet(t *testing.T) {
	env := sbEnv(t).Write("/var/backups/notes.txt", 0o644, "root:this is just a note:about shadows:x:y:z:1:2:3\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a non-crypt file must not match: %s", reason)
	}
}
