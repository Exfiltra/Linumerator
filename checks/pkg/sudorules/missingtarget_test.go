package sudorules

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// TestMissingTargetWritableAncestorReported is the Nibbles case: the sudo target
// does not exist, but its nearest existing ancestor directory is writable by the
// actor, who can create the file (and any missing parents) and have sudo run it.
func TestMissingTargetWritableAncestorReported(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "nibbler": 1001}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "nibbler": 1001}).
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/home/nibbler", 0o755).
		Chown("/home/nibbler", 1001, 1001).
		Write("/etc/sudoers", 0o440, "nibbler ALL=(root) NOPASSWD: /home/nibbler/personal/stuff/monitor.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "nibbler") || !strings.Contains(reason, "does not exist") {
		t.Fatalf("missing-target writable-ancestor missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "mkdir -p /home/nibbler/personal/stuff") {
		t.Errorf("expected a create-the-target command: %s", reason)
	}
}

// TestMissingTargetNonWritableAncestorNotReported: the target is missing but its
// nearest existing ancestor is root-owned and not writable, so the actor cannot
// create it - no finding.
func TestMissingTargetNonWritableAncestorNotReported(t *testing.T) {
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001}).
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/usr/local/bin", 0o755). // root-owned 0755, not writable by alice
		Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: /usr/local/bin/doesnotexist.sh\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("missing target under a non-writable ancestor should not report: %q", reason)
	}
}

// TestExistingTargetStillTakesWritableBranch guards that adding the missing-file
// branch did not change the existing writable-binary behaviour.
func TestExistingTargetWritableStillReported(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001}).
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt", 0o777).
		WriteOwned("/opt/app.sh", 0o777, 1001, 1001, "x").
		Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: /opt/app.sh\n")
	ex, reason := scanSudo(e.Target())
	if !ex || !strings.Contains(reason, "printf '#!/bin/sh") {
		t.Fatalf("writable existing target regressed: %v %q", ex, reason)
	}
}

// TestInvokerWriterOverlapPeerHomeNotReported covers the live-confirmed FP:
// val28_low has sudo rules pointing into val28_peer's 0700 home directory (both
// an existing peer-owned script and a missing script). Neither is writable or
// creatable by val28_low, so neither may fire.
func TestInvokerWriterOverlapPeerHomeNotReported(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "val28_low": 1001, "val28_peer": 1002}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "val28_low": 1001, "val28_peer": 1002}).
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/home/val28_peer", 0o700).
		Chown("/home/val28_peer", 1002, 1002).
		WriteOwned("/home/val28_peer/owned.sh", 0o755, 1002, 1002, "#!/bin/sh\n").
		Write("/etc/sudoers", 0o440,
			"val28_low ALL=(root) NOPASSWD: /home/val28_peer/owned.sh\n"+
				"val28_low ALL=(root) NOPASSWD: /home/val28_peer/personal/missing.sh\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("val28_low cannot access 0700 /home/val28_peer, must not report: %q", reason)
	}
}

// TestInvokerWriterOverlapUnrelatedOwnerInReadableDir: even when the directory
// is 0755, an unrelated user cannot overwrite a script owned 0755 by peer.
func TestInvokerWriterOverlapUnrelatedOwnerInReadableDir(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "peer": 1002}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001, "peer": 1002}).
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt", 0o755).
		WriteOwned("/opt/peer.sh", 0o755, 1002, 1002, "#!/bin/sh\n").
		Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: /opt/peer.sh\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("alice cannot overwrite peer-owned 0755 script: %q", reason)
	}
}

// TestInvokerWriterOverlapGroupAndAll: a matching group member (and ALL) are
// still reported; a non-member is not.
func TestInvokerWriterOverlapGroupAndAll(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001, "bob": 1002}).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:\ndeploys:x:1500:alice\nalice:x:1001:\nbob:x:1002:\n").
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt", 0o755).
		WriteOwned("/opt/deploy.sh", 0o775, 0, 1500, "#!/bin/sh\n").
		Write("/etc/sudoers", 0o440, "bob ALL=(root) NOPASSWD: /opt/deploy.sh\n")
	if ex, reason := scanSudo(e.Target()); ex {
		t.Fatalf("bob (not in deploys) must not be reported for root:deploys 0775: %q", reason)
	}

	e2 := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001, "bob": 1002}).
		Write("/etc/group", 0o644, "root:x:0:\nsudo:x:27:\ndeploys:x:1500:alice\nalice:x:1001:\nbob:x:1002:\n").
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt", 0o755).
		WriteOwned("/opt/deploy.sh", 0o775, 0, 1500, "#!/bin/sh\n").
		Write("/etc/sudoers", 0o440, "%deploys ALL=(root) NOPASSWD: /opt/deploy.sh\n")
	if ex, reason := scanSudo(e2.Target()); !ex || !strings.Contains(reason, "group deploys") {
		t.Fatalf("%%deploys must still be reported for root:deploys 0775: %v %q", ex, reason)
	}

	e3 := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "peer": 1002}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001, "peer": 1002}).
		Mkdir("/etc/sudoers.d", 0o755).
		Mkdir("/opt", 0o755).
		WriteOwned("/opt/peer.sh", 0o755, 1002, 1002, "#!/bin/sh\n").
		Write("/etc/sudoers", 0o440, "ALL ALL=(root) NOPASSWD: /opt/peer.sh\n")
	if ex, reason := scanSudo(e3.Target()); !ex {
		t.Fatalf("ALL rule should keep existing non-victim writer behaviour: %v %q", ex, reason)
	}
}
