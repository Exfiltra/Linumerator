package sudorules

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// f1 (2026-12-31): VM-confirmed false negatives in T-01.

// f1Env: alice (1001) owns /opt/x/deploy.sh; its group deployers (1600) has only
// bob, so WritersReach names "members of group deployers" (which excludes alice)
// rather than the owner - the VM-confirmed regression shape.
func f1Env(t *testing.T, sudoers string, mode uint32, uid, gid int) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002, "carol": 1003}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001, "bob": 1002, "carol": 1003, "deployers": 1600}).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:\nalice:x:1001:\nbob:x:1002:\ncarol:x:1003:\ndeployers:x:1600:bob\n").
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt/x", 0o755).
		WriteOwned("/opt/x/deploy.sh", os.FileMode(mode), uid, gid, "#!/bin/sh\necho deploy\n").
		Write("/etc/sudoers", 0o440, sudoers)
}

// #1: an invoker-owned, group-writable sudo target. The owner can rewrite it,
// whatever single audience WritersReach chose to name.
func TestInvokerOwnedGroupWritableTargetReported(t *testing.T) {
	e := f1Env(t, "alice ALL=(root) NOPASSWD: /opt/x/deploy.sh\n", 0o775, 1001, 1600)
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice may run '/opt/x/deploy.sh'") {
		t.Fatalf("invoker-owned 0775 target missed: %v %q", ex, reason)
	}
}

// #1: same, for an owner whose primary group writes the file and the world can
// also write (WritersReach names "group X and any other user").
func TestInvokerOwnedGroupAndWorldWritableTargetReported(t *testing.T) {
	e := f1Env(t, "alice ALL=(root) NOPASSWD: /opt/x/deploy.sh\n", 0o777, 1001, 1600)
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "user alice") {
		t.Fatalf("invoker-owned 0777 target missed: %v %q", ex, reason)
	}
}

// #1 negative control: carol is neither the owner nor in the writing group, so
// the group-writable target is no escalation for her.
func TestUnrelatedInvokerGroupWritableTargetNotReported(t *testing.T) {
	e := f1Env(t, "carol ALL=(root) NOPASSWD: /opt/x/deploy.sh\n", 0o775, 1001, 1600)
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("carol cannot write the target, must not be reported: %q", reason)
	}
}

// #1: a missing target under an invoker-owned, group-writable directory.
func TestMissingTargetInvokerOwnedGroupWritableDirReported(t *testing.T) {
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "alice": 1001, "bob": 1002, "deployers": 1600}).
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\ndeployers:x:1600:bob\n").
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt/x", 0o775).
		Chown("/opt/x", 1001, 1600).
		Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: /opt/x/new/run.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "does not exist") {
		t.Fatalf("missing target under invoker-owned 0775 dir missed: %v %q", ex, reason)
	}
}

// #1: a #uid invoker token resolves to the owner.
func TestUIDInvokerTokenOwnedTargetReported(t *testing.T) {
	e := f1Env(t, "#1001 ALL=(root) NOPASSWD: /opt/x/deploy.sh\n", 0o775, 1001, 1600)
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "user alice") {
		t.Fatalf("#uid invoker owning the target missed: %v %q", ex, reason)
	}
}

// #9: "#<uid>" at the start of a user spec is a user, not a comment.
func TestUIDUserSpecLineParsed(t *testing.T) {
	e := env(t, "#1002 ALL=(root) NOPASSWD: /usr/bin/find\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user bob may run '/usr/bin/find' as root") {
		t.Fatalf("#uid user spec missed: %v %q", ex, reason)
	}
}

// #9: an unknown uid is kept as "#uid" rather than dropped.
func TestUnknownUIDUserSpecKept(t *testing.T) {
	e := env(t, "#4242 ALL=(root) NOPASSWD: /usr/bin/find\n")
	if ex, reason := scanSudo(e.Target()); !ex || !strings.Contains(reason, "user #4242") {
		t.Fatalf("unknown #uid user spec dropped: %v %q", ex, reason)
	}
}

// #9 negative control: ordinary comments, including ones that mention a number
// or a rule, stay comments.
func TestCommentsStillIgnored(t *testing.T) {
	e := env(t, "# 1002 ALL=(root) NOPASSWD: /usr/bin/find\n#alice ALL=(root) NOPASSWD: /usr/bin/find\n##1002 ALL=(root) NOPASSWD: /usr/bin/find\nroot ALL=(ALL:ALL) ALL\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("a commented-out rule was parsed: %q", reason)
	}
}

// #9: "@include" of a file outside /etc/sudoers.d (relative to the including
// file's directory) and "#includedir" of a custom directory are followed.
func TestIncludeDirectivesFollowed(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n@include extra/rules\n#includedir /srv/sudo.d\n").
		Mkdir("/etc/extra", 0o755).
		Write("/etc/extra/rules", 0o440, "alice ALL=(root) NOPASSWD: /usr/bin/find\n").
		Mkdir("/srv/sudo.d", 0o755).
		Write("/srv/sudo.d/ops", 0o440, "bob ALL=(root) NOPASSWD: /usr/bin/vim\n").
		Write("/srv/sudo.d/ignored.bak", 0o440, "svc ALL=(root) NOPASSWD: /usr/bin/vim\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice may run '/usr/bin/find'") || !strings.Contains(reason, "user bob may run '/usr/bin/vim'") {
		t.Fatalf("include directives not followed: %v %q", ex, reason)
	}
	if strings.Contains(reason, "user svc") {
		t.Errorf("a dotted file in an includedir is ignored by sudo, must not be parsed: %q", reason)
	}
}

// #9: a drop-in's own @include is followed, and an include loop terminates.
func TestIncludeFromDropInAndLoop(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n").
		Write("/etc/sudoers.d/fn-f1", 0o440, "@include /opt/sud/inc\n").
		Mkdir("/opt/sud", 0o755).
		Write("/opt/sud/inc", 0o440, "alice ALL=(root) NOPASSWD: /usr/bin/find\n@include /etc/sudoers.d/fn-f1\n#include /opt/sud/inc\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "user alice may run '/usr/bin/find'") {
		t.Fatalf("drop-in @include not followed: %v %q", ex, reason)
	}
}

// #9 negative control: an included file sudo would refuse (world-writable) is
// not parsed.
func TestIncludedWorldWritableFileIgnored(t *testing.T) {
	e := env(t, "root ALL=(ALL:ALL) ALL\n@include /opt/sud/inc\n").
		Mkdir("/opt/sud", 0o755).
		Write("/opt/sud/inc", 0o666, "alice ALL=(root) NOPASSWD: /usr/bin/find\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "user alice") {
		t.Fatalf("a world-writable included file is refused by sudo: %q", reason)
	}
}
