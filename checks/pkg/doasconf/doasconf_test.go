package doasconf

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func doasEnv(t *testing.T, conf string) *probetest.Env {
	return probetest.New(t).Write("/etc/doas.conf", 0o644, conf)
}

func TestNoDoasIsClear(t *testing.T) {
	if ex, reason := scan(probetest.New(t).Target()); ex {
		t.Fatalf("no doas.conf must be clear: %s", reason)
	}
}

func TestNopassAsRootIsCritical(t *testing.T) {
	env := doasEnv(t, "permit nopass bob as root\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "bob") || !strings.Contains(reason, "-> root") {
		t.Fatalf("nopass-as-root rule missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "spawn a shell") {
		t.Errorf("outcome should be a root shell, CRITICAL: %q", reason)
	}
	if !strings.Contains(reason, "doas /bin/sh") {
		t.Errorf("exact abuse command expected: %q", reason)
	}
}

func TestNopassAsOtherUserIsHigh(t *testing.T) {
	env := doasEnv(t, "permit nopass bob as alice\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> alice") {
		t.Fatalf("nopass-as-user rule missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("shell as another (non-root) user is HIGH: %q", reason)
	}
	if !strings.Contains(reason, "doas -u alice /bin/sh") {
		t.Errorf("run-as command expected: %q", reason)
	}
}

func TestPasswordRequiredPermitIsMedium(t *testing.T) {
	env := doasEnv(t, "permit bob as root\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("a password-required permit is still a reportable path")
	}
	if !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "password is required") {
		t.Errorf("password-required permit should be MEDIUM and say so: %q", reason)
	}
	// It uses the abuse line, not a capability "spawn a shell" (which would imply CRITICAL).
	if strings.Contains(reason, "gains:") {
		t.Errorf("password-required permit must not render a capability gains line: %q", reason)
	}
}

func TestKeepenvNoted(t *testing.T) {
	env := doasEnv(t, "permit nopass keepenv bob as root\n")
	_, reason := scan(env.Target())
	if !strings.Contains(reason, "keepenv") || !strings.Contains(reason, "LD_PRELOAD") {
		t.Errorf("keepenv should flag the LD_PRELOAD angle: %q", reason)
	}
}

func TestHarmlessCommandRestrictedPermitNotReported(t *testing.T) {
	// #9: running /usr/bin/id as root is harmless - a command-restricted permit to a
	// non-escalating command must NOT be reported.
	env := doasEnv(t, "permit nopass bob as root cmd /usr/bin/id\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a restricted permit for a harmless command must not fire: %s", reason)
	}
}

func TestDangerousCommandRestrictedPermitReported(t *testing.T) {
	// #9: a command-restricted permit to a GTFOBins break-out (find, any args) IS an
	// escalation and must be reported.
	env := doasEnv(t, "permit nopass bob as root cmd /usr/bin/find\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("a restricted permit to a GTFOBins command must fire: %v %q", ex, reason)
	}
}

func TestPinnedArgsCommandRestrictedPermitNotReported(t *testing.T) {
	// #9: find pinned to fixed arguments cannot choose a break-out arg, so it is not
	// an escalation.
	env := doasEnv(t, "permit nopass bob as root cmd /usr/bin/find args -name foo\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("find pinned to fixed args must not fire: %s", reason)
	}
}

func TestLaterDenyCancelsDoasPermit(t *testing.T) {
	// #9: doas is last-match-wins - a later deny of the same command cancels the permit.
	env := doasEnv(t, "permit nopass bob as root cmd /usr/bin/find\ndeny bob cmd /usr/bin/find\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("a later deny must cancel the permit: %s", reason)
	}
}

func TestAdminUserExcluded(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:admin1\n").
		Write("/etc/doas.conf", 0o644, "permit nopass admin1 as root\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a sudo member is already privileged; the doas rule is not an escalation: %s", reason)
	}
}

func TestAdminGroupIdentityExcluded(t *testing.T) {
	env := doasEnv(t, "permit nopass :wheel as root\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a permit for the wheel group is not an escalation: %s", reason)
	}
}

func TestNonAdminGroupIdentityReported(t *testing.T) {
	env := doasEnv(t, "permit nopass :staff as root\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "members of group staff") {
		t.Fatalf("permit for a non-admin group should be reported: %v %q", ex, reason)
	}
}

func TestWorldWritableDoasConfNotReported(t *testing.T) {
	// doas refuses a group- or world-writable or non-root-owned doas.conf and
	// ignores it entirely (no gid-0 exemption; VM-verified on Kali). So a writable
	// doas.conf is not a root path, and a dangerous rule inside one doas would not
	// load must not be reported either. Both would be false positives.
	env := probetest.New(t).Write("/etc/doas.conf", 0o666, "permit nopass :staff as root\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("world-writable doas.conf should be suppressed (doas ignores it): %v %q", ex, reason)
	}
}

func TestNonRootOwnedDoasConfNotReported(t *testing.T) {
	// A doas.conf not owned by root is rejected by doas ("not owned by root").
	env := probetest.New(t).WriteOwned("/etc/doas.conf", 0o644, 1000, 1000, "permit nopass :staff as root\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("non-root-owned doas.conf should be suppressed: %v %q", ex, reason)
	}
}

func TestDenyRuleIgnored(t *testing.T) {
	env := doasEnv(t, "deny bob as root\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a deny rule is not a grant: %s", reason)
	}
}

func TestCommentsAndSetenvParsed(t *testing.T) {
	// A setenv { ... } block must not throw off identity parsing.
	conf := "# doas config\npermit nopass setenv { LD_LIBRARY_PATH } bob as root\n"
	ex, reason := scan(doasEnv(t, conf).Target())
	if !ex || !strings.Contains(reason, "bob") || !strings.Contains(reason, "-> root") {
		t.Fatalf("setenv block broke parsing: %v %q", ex, reason)
	}
}
