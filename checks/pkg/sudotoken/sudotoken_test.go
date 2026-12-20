package sudotoken

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// base builds an env with a ptrace_scope value and an os-release ID. Callers add
// the `id` stub (and optionally a `sudo` stub for the live-token signal).
func base(t *testing.T, scope, osID string) *probetest.Env {
	t.Helper()
	e := probetest.New(t).
		Write("/etc/os-release", 0o644, "ID="+osID+"\nVERSION_ID=1\n")
	if scope != "" {
		e.Write("/proc/sys/kernel/yama/ptrace_scope", 0o444, scope+"\n")
	}
	return e
}

func idLine(uid int, name string, groups ...string) string {
	g := make([]string, 0, len(groups)+1)
	g = append(g, "999("+name+")")
	for _, gr := range groups {
		g = append(g, "10("+gr+")")
	}
	return "uid=" + itoa(uid) + "(" + name + ") gid=999(" + name + ") groups=" + strings.Join(g, ",") + "\n"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// --- ptrace_scope gate ---

func TestScopeRestrictedNotExploitable(t *testing.T) {
	e := base(t, "1", "ubuntu").WithCommands(map[string]string{"id": idLine(1001, "alice", "sudo")})
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("ptrace_scope=1 must close the vector: %s", reason)
	}
}

func TestScopeTwoNotExploitable(t *testing.T) {
	e := base(t, "2", "centos").WithCommands(map[string]string{"id": idLine(1001, "alice", "wheel")})
	if ex, _ := scan(e.Target()); ex {
		t.Fatal("ptrace_scope=2 must close the vector")
	}
}

// --- foothold (non-root) ---

func TestFootholdAdminGroupScopeZeroHigh(t *testing.T) {
	e := base(t, "0", "centos").WithCommands(map[string]string{"id": idLine(1001, "alice", "wheel")})
	ex, reason := scan(e.Target())
	if !ex {
		t.Fatalf("scope=0 + wheel member should be reported: %s", reason)
	}
	if !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("token-conditional finding should be HIGH, got: %s", reason)
	}
	if !strings.Contains(reason, "wheel") || !strings.Contains(reason, "sudo_inject") {
		t.Errorf("evidence/command incomplete: %s", reason)
	}
}

func TestFootholdLiveTokenCritical(t *testing.T) {
	// `sudo -n -v` succeeds (stubbed) -> a token is cached for this session -> root
	// is immediate, severity CRITICAL, command is `sudo -i`.
	e := base(t, "0", "ubuntu").WithCommands(map[string]string{
		"id":   idLine(1001, "alice", "sudo"),
		"sudo": "",
	})
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("a live cached token must be CRITICAL: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "sudo -i") {
		t.Errorf("live-token command should be 'sudo -i': %s", reason)
	}
}

func TestFootholdNonSudoerNotReported(t *testing.T) {
	// No admin-group membership, no cached token: an unprivileged process cannot
	// substantiate a sudoer foothold, so nothing is reported.
	e := base(t, "0", "centos").WithCommands(map[string]string{"id": idLine(1001, "alice")})
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a non-sudoer foothold must not be reported: %s", reason)
	}
}

func TestScopeAbsentTreatedAsUnrestricted(t *testing.T) {
	// No Yama file at all: ptrace is unrestricted, same exposure as scope=0.
	e := base(t, "", "centos").WithCommands(map[string]string{"id": idLine(1001, "alice", "wheel")})
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "absent") {
		t.Fatalf("absent ptrace_scope should be treated as unrestricted: %v %s", ex, reason)
	}
}

func TestUbuntuLoweredScopeNoted(t *testing.T) {
	e := base(t, "0", "ubuntu").WithCommands(map[string]string{"id": idLine(1001, "alice", "sudo")})
	_, reason := scan(e.Target())
	if !strings.Contains(reason, "ships ptrace_scope=1 by default") {
		t.Errorf("a lowered scope on Ubuntu should be called out: %s", reason)
	}
}

// --- root audit ---

func rootEnv(t *testing.T, scope string) *probetest.Env {
	t.Helper()
	return base(t, scope, "centos").
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		WithCommands(map[string]string{"id": idLine(0, "root")}).
		// explicit wheel membership for alice; bob is not a sudoer
		Write("/etc/group", 0o644, "root:x:0:\nwheel:x:10:alice\nalice:x:1001:\nbob:x:1002:\n")
}

func TestRootAuditEnumeratesSudoers(t *testing.T) {
	e := rootEnv(t, "0").Write("/etc/sudoers", 0o440, "root ALL=(ALL) ALL\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("root audit with a wheel member should be HIGH: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "alice") {
		t.Errorf("the sudoer should be named: %s", reason)
	}
	if strings.Contains(reason, "bob") {
		t.Errorf("a non-sudoer must not be listed: %s", reason)
	}
}

func TestRootAuditNoSudoersNotReported(t *testing.T) {
	// wheel has no members and no token files: nothing to hijack.
	e := base(t, "0", "centos").
		WithUsers(map[string]int{"root": 0, "bob": 1002}).
		WithCommands(map[string]string{"id": idLine(0, "root")}).
		Write("/etc/group", 0o644, "root:x:0:\nwheel:x:10:\nbob:x:1002:\n").
		Write("/etc/sudoers", 0o440, "root ALL=(ALL) ALL\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("no non-root sudoer -> not reported: %s", reason)
	}
}

func TestRootAuditGlobalTimestampCritical(t *testing.T) {
	e := rootEnv(t, "0").Write("/etc/sudoers", 0o440, "Defaults timestamp_type=global\nroot ALL=(ALL) ALL\n")
	_, reason := scan(e.Target())
	if !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "global") {
		t.Errorf("timestamp_type=global should raise to CRITICAL: %s", reason)
	}
}

func TestRootAuditNegativeTimeoutCritical(t *testing.T) {
	e := rootEnv(t, "0").Write("/etc/sudoers", 0o440, "Defaults timestamp_timeout=-1\nroot ALL=(ALL) ALL\n")
	_, reason := scan(e.Target())
	if !strings.Contains(reason, "severity: CRITICAL") {
		t.Errorf("a negative timestamp_timeout (never expires) should be CRITICAL: %s", reason)
	}
}

func TestRootAuditCommentedTimestampIgnored(t *testing.T) {
	// A commented-out global setting must not raise severity.
	e := rootEnv(t, "0").Write("/etc/sudoers", 0o440, "# Defaults timestamp_type=global\nroot ALL=(ALL) ALL\n")
	_, reason := scan(e.Target())
	if strings.Contains(reason, "severity: CRITICAL") {
		t.Errorf("a commented timestamp_type must not raise severity: %s", reason)
	}
}

func TestRootAuditTokenFilesCorroborate(t *testing.T) {
	// The token file is named by uid (1001 == alice, as on CentOS/RHEL): it must
	// resolve to the name, not leak the raw number into the sudoer list.
	e := rootEnv(t, "0").
		Write("/etc/sudoers", 0o440, "root ALL=(ALL) ALL\n").
		Write("/run/sudo/ts/1001", 0o600, "x")
	_, reason := scan(e.Target())
	if !strings.Contains(reason, "cached-credential files for: alice") {
		t.Errorf("a uid-named token file should resolve to the account name: %s", reason)
	}
	if strings.Contains(reason, "1001") {
		t.Errorf("the raw uid must not leak into the finding: %s", reason)
	}
}
