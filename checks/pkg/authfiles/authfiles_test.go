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
	// Include stock backup files (0644 passwd-/group-, 0600 shadow-/gshadow-) to
	// verify zero false positives on a standard Debian/Ubuntu layout.
	env := newEnv(t).
		Write("/etc/passwd-", 0o644, "root:x:0:0::/root:/bin/bash\n").
		Write("/etc/group-", 0o644, "root:x:0:\nshadow:x:42:\n").
		Write("/etc/shadow-", 0o600, "root:!:19000:0:99999:7:::\n").
		Write("/etc/gshadow-", 0o600, "root:!::\n")

	exploitable, reason := scan(env.Target())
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
	// /etc/gshadow is 0640 root:shadow with svc in shadow; T-09 must not double-report
	// group-read on the shadow group (which T-14 owns).
	if strings.Contains(reason, "/etc/gshadow") {
		t.Errorf("/etc/gshadow 0640 root:shadow should not be flagged by T-09: %s", reason)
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
	env := newEnv(t).Write("/etc/group", 0o664, "root:x:0:\nshadow:x:42:\n")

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
	if len(databases) != 4 || len(hashBackups) != 6 {
		t.Fatalf("databases has %d entries, hashBackups %d; update T-09-writable-account-databases.md", len(databases), len(hashBackups))
	}
	for _, db := range databases {
		if !strings.HasPrefix(db.path, "/etc/") || db.effect == "" || db.writeCmd == "" {
			t.Errorf("bad database entry %+v", db)
		}
	}
}

// --- backup & legacy account database files ---

func TestWorldReadableShadowBackupsReported(t *testing.T) {
	for _, path := range []string{
		"/etc/shadow-",
		"/etc/shadow~",
		"/etc/shadow.bak",
		"/etc/gshadow-",
		"/etc/gshadow~",
		"/etc/master.passwd",
	} {
		env := newEnv(t).Write(path, 0o644, "root:$6$salt$hash:19000:0:99999:7:::\n")
		ex, reason := scan(env.Target())
		if !ex || !strings.Contains(reason, path) || !strings.Contains(reason, "offline cracking") {
			t.Errorf("world-readable %s missed: ex=%v reason=%s", path, ex, reason)
		}
	}
}

func TestWritableBackupsNotReportedAsWritable(t *testing.T) {
	// Linux never reads the backup copies during login, su or sudo, so write
	// access to one is not an escalation. passwd- and group- hold no hashes, so a
	// 0666 copy is silent; a 0666 shadow- is still reported, but only for READ
	// (it leaks hashes), never as a CRITICAL write path.
	for _, path := range []string{"/etc/passwd-", "/etc/group-"} {
		env := newEnv(t).Write(path, 0o666, "root:x:0:0::/root:/bin/bash\n")
		if ex, reason := scan(env.Target()); ex {
			t.Errorf("writable %s must not be reported: %s", path, reason)
		}
	}
	env := newEnv(t).Write("/etc/shadow-", 0o666, "root:$6$salt$hash:19000:0:99999:7:::\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "offline cracking") || strings.Contains(reason, "is writable") {
		t.Errorf("0666 /etc/shadow- must be reported as readable only: ex=%v reason=%s", ex, reason)
	}
}

// --- group-readable hash stores ---

func TestGroupReadableShadowNonShadowGroupReported(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\nshadow:x:42:\ndevs:x:1500:alice\n").
		WriteOwned("/etc/shadow", 0o640, 0, 1500, "root:$6$salt$hash:19000:0:99999:7:::\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("0640 root:devs /etc/shadow (devs has alice) must be reported")
	}
	for _, want := range []string{"/etc/shadow", "members of group devs", "0640 root:devs", "severity: HIGH"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
}

func TestGroupReadableShadowEmptyOrAdminGroupNotReported(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\nshadow:x:42:\nsudo:x:27:alice\ndevs:x:1500:\n").
		WriteOwned("/etc/shadow", 0o640, 0, 27, "root:!:19000:0:99999:7:::\n").
		WriteOwned("/etc/shadow-", 0o640, 0, 1500, "root:!:19000:0:99999:7:::\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("admin group or empty group read on shadow must not be reported: %s", reason)
	}
}

// --- /etc/passwd and /etc/group content checks ---

func TestNonRootUID0AccountReported(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nr00t:x:0:0::/root:/bin/bash\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("extra UID 0 account r00t must be reported")
	}
	for _, want := range []string{"/etc/passwd", "r00t", "UID 0", "severity: HIGH"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
}

func TestLockedNologinUID0AccountRatedMedium(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\ntoor:*:0:0::/root:/usr/sbin/nologin\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "toor") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("locked/nologin extra UID 0 account should be MEDIUM: ex=%v reason=%s", ex, reason)
	}
}

func TestEmptyPasswordFieldInPasswdReported(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644,
			"root:x:0:0::/root:/bin/bash\n"+
				"alice::1001:1001::/home/alice:/bin/bash\n"+
				"daemon::1:1::/usr/sbin:/usr/sbin/nologin\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("empty password field in /etc/passwd must be reported")
	}
	for _, want := range []string{"account 'alice' has an empty password field", "severity: HIGH", "account 'daemon' has an empty password field", "severity: LOW"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
}

func TestEmptyRootPasswordFieldInPasswdRatedCritical(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root::0:0::/root:/bin/bash\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("empty root password in /etc/passwd must be CRITICAL: ex=%v reason=%s", ex, reason)
	}
}

func TestPasswordHashInPasswdReportedAndPlaceholdersIgnored(t *testing.T) {
	// Safe placeholders (x, *, !, !!, *NP*, !locked) must NOT fire; real crypt hash must fire.
	env := newEnv(t).
		Write("/etc/passwd", 0o644,
			"root:x:0:0::/root:/bin/bash\n"+
				"locked1:*:1001:1001::/home/l1:/bin/bash\n"+
				"locked2:!:1002:1002::/home/l2:/bin/bash\n"+
				"locked3:!!:1003:1003::/home/l3:/bin/bash\n"+
				"nisuser:*NP*:1004:1004::/home/nis:/bin/bash\n"+
				"lockedhash:!$6$salt$hash:1005:1005::/home/lh:/bin/bash\n"+
				"legacy:$6$rounds=5000$saltsalt$hashvalue:1006:1006::/home/legacy:/bin/bash\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("password hash stored directly in /etc/passwd must be reported")
	}
	for _, want := range []string{"'legacy'", "pwconv", "severity: MEDIUM"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
	for _, clean := range []string{"locked1", "locked2", "locked3", "nisuser", "lockedhash"} {
		if strings.Contains(reason, clean) {
			t.Errorf("placeholder account %q falsely flagged:\n%s", clean, reason)
		}
	}
}

func TestRootHashInPasswdRatedHigh(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:$6$saltsalt$hashvalue:0:0::/root:/bin/bash\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "root (after cracking hash offline)") {
		t.Fatalf("root hash in /etc/passwd must be HIGH: ex=%v reason=%s", ex, reason)
	}
}

func TestGroupPasswordHashInEtcGroupReported(t *testing.T) {
	// Empty, x, !, !!, * in /etc/group field 2 are normal/locked and must be ignored.
	env := newEnv(t).
		Write("/etc/group", 0o644,
			"root:x:0:\n"+
				"shadow:!:42:\n"+
				"empty::100:\n"+
				"star:*:101:\n"+
				"devs:$6$saltsalt$grouphash:1500:\n"+
				"sudo:$6$saltsalt$sudohash:27:\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("password hash in /etc/group must be reported")
	}
	for _, want := range []string{"group 'devs'", "severity: MEDIUM", "group 'sudo'", "severity: HIGH", "grpconv", "newgrp"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
	for _, clean := range []string{"'root'", "'shadow'", "'empty'", "'star'"} {
		if strings.Contains(reason, clean) {
			t.Errorf("safe group %s falsely flagged:\n%s", clean, reason)
		}
	}
	if strings.Contains(reason, "namei -l '/etc/group'") || !strings.Contains(reason, "$2!~/^[!*]/") {
		t.Errorf("group inline-hash confirm must use awk excluding leading !/*, got:\n%s", reason)
	}
}

func TestPasswdInlineHashConfirmUsesAwkNotNamei(t *testing.T) {
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nlegacy:$6$saltsalt$hashvalue:1006:1006::/home/legacy:/bin/bash\n")
	ex, reason := scan(env.Target())
	if !ex || strings.Contains(reason, "namei -l '/etc/passwd'") || !strings.Contains(reason, "$2!~/^[!*]/") {
		t.Fatalf("inline hash in /etc/passwd must use awk confirm, not namei -l: ex=%v reason=%s", ex, reason)
	}
}

func TestLDAPOnlyGroupReadableShadowReported(t *testing.T) {
	// VM-verified 2026-12-31 (AlmaLinux 9.6 + SSSD/LDAP): /etc/shadow 0640
	// root:<gid 25002>, a gid only LDAP defines. Both an LDAP user and a local
	// user with that supplementary group read root's hash. The gid is absent
	// from /etc/group, so membership cannot be proven empty: keep it.
	env := newEnv(t).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\n").
		WriteOwned("/etc/shadow", 0o640, 0, 25002, "root:$6$abc$def:19000:0:99999:7:::\n").
		WriteOwned("/etc/shadow.bak", 0o640, 0, 25002, "root:$6$abc$def:19000:0:99999:7:::\n").
		Mkdir("/backup", 0o755).
		WriteOwned("/backup/shadow.ldaptest", 0o640, 0, 25002, "root:$6$abc$def:19000:0:99999:7:::\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("shadow readable by an LDAP-only group must be reported")
	}
	for _, want := range []string{"/etc/shadow is readable by members of group gid 25002", "/etc/shadow.bak", "/backup/shadow.ldaptest", "getent group 25002"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestEmptyLocalGroupReadableShadowIgnored(t *testing.T) {
	// A group that IS in /etc/group with no non-root member confers nothing.
	env := newEnv(t).
		Write("/etc/group", 0o644, "root:x:0:\nshadow:x:42:\nempty:x:1600:\n").
		WriteOwned("/etc/shadow", 0o640, 0, 1600, "root:!:19000:0:99999:7:::\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("empty local group reported: %s", reason)
	}
}
