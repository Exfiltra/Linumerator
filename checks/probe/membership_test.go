package probe_test

import (
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

// env builds a target where svc's primary GID (108, = its uid in probetest) makes
// it the sole member of grp108 via the primary GID alone - the /etc/group 4th field
// stays empty, exactly like syslog/ssh_keys on a real host.
func membershipEnv(t *testing.T) probe.Target {
	return probetest.New(t).
		WithUsers(map[string]int{"svc": 108, "alice": 1000}).
		WithGroups(map[string]int{"sudo": 27, "ssh_keys": 950, "grp108": 108}).
		Target()
}

func TestGroupConfersAccess(t *testing.T) {
	tgt := membershipEnv(t)
	cases := []struct {
		group       string
		wantConfers bool
		wantKnown   bool
	}{
		{"sudo", false, true},     // admin group: members already root
		{"ssh_keys", false, true}, // exists locally, no members -> empty
		{"grp108", true, true},    // member svc via primary GID (empty 4th field)
		{"ldaponly", true, false}, // not in local files -> unknown, keep
	}
	for _, c := range cases {
		confers, known := tgt.GroupConfersAccess(c.group, "root")
		if confers != c.wantConfers || known != c.wantKnown {
			t.Errorf("GroupConfersAccess(%q) = confers=%v known=%v, want %v/%v",
				c.group, confers, known, c.wantConfers, c.wantKnown)
		}
	}
}

func TestTargetWritersIsMembershipAware(t *testing.T) {
	tgt := membershipEnv(t)
	cases := []struct {
		name   string
		perm   probe.Permission
		want   string
		wantOK bool
	}{
		{"empty group write suppressed",
			probe.Permission{Mode: 0o664, Owner: "root", Group: "ssh_keys", GID: 950}, "", false},
		{"admin group write suppressed",
			probe.Permission{Mode: 0o664, Owner: "root", Group: "sudo", GID: 27}, "", false},
		{"group with a primary-GID member is kept",
			probe.Permission{Mode: 0o664, Owner: "root", Group: "grp108", GID: 108},
			"members of group grp108", true},
		{"unknown (directory-service) group is kept",
			probe.Permission{Mode: 0o664, Owner: "root", Group: "ldaponly", GID: 5000},
			"members of group ldaponly", true},
		{"world write kept even when the group is empty",
			probe.Permission{Mode: 0o666, Owner: "root", Group: "ssh_keys", GID: 950},
			"any user on the system", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, _, ok := tgt.Writers(c.perm, "root")
			if ok != c.wantOK || got != c.want {
				t.Fatalf("Writers = %q,%v want %q,%v", got, ok, c.want, c.wantOK)
			}
		})
	}
}

func TestTargetWritableHonoursReadOnlyMount(t *testing.T) {
	// #13: a file that is world-writable by mode but sits on a read-only mount cannot
	// actually be written, so t.Writable/t.Writers must not report it.
	env := probetest.New(t).WithMounts(
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"/dev/loop0 /mnt/ro squashfs ro,relatime 0 0",
	)
	env.Write("/mnt/ro/script.sh", 0o666, "x")
	env.Write("/rwfile", 0o666, "x")
	tgt := env.Target()

	ro, _ := tgt.Stat("/mnt/ro/script.sh")
	if _, ok := tgt.Writable(ro, "replace it"); ok {
		t.Fatalf("a writable-mode file on a read-only mount must not be reported writable")
	}
	if _, _, ok := tgt.Writers(ro, "root"); ok {
		t.Fatalf("t.Writers must also honour the read-only mount")
	}

	rw, _ := tgt.Stat("/rwfile")
	if _, ok := tgt.Writable(rw, "replace it"); !ok {
		t.Fatalf("a world-writable file on a read-write mount must still be reported")
	}
}

func TestTargetWritableForIsMembershipAware(t *testing.T) {
	// Regression for the bug where only the 3 cron directory checks were membership-
	// aware: every file-writability check goes through t.WritableFor, which must route
	// through t.Writers so a file group-writable by an admin group or by a group with no
	// members is NOT reported - while a group with a real member still is.
	env := probetest.New(t).
		WithUsers(map[string]int{"svc": 108, "alice": 1000}).
		WithGroups(map[string]int{"sudo": 27, "ssh_keys": 950, "grp108": 108}).
		WriteOwned("/etc/admin.conf", 0o664, 0, 27, "x").  // group-writable by admin group sudo
		WriteOwned("/etc/empty.conf", 0o664, 0, 950, "x"). // group-writable by empty group ssh_keys
		WriteOwned("/etc/real.conf", 0o664, 0, 108, "x").  // group-writable by grp108 (member svc)
		WriteOwned("/etc/world.conf", 0o666, 0, 0, "x")    // world-writable (control)
	tgt := env.Target()

	mustNot := func(path string) {
		p, _ := tgt.Stat(path)
		if _, ok := tgt.WritableFor(p, "root", "x"); ok {
			t.Errorf("%s must NOT be reported writable (admin/empty group confers nothing)", path)
		}
	}
	must := func(path, wantScope string) {
		p, _ := tgt.Stat(path)
		f, ok := tgt.WritableFor(p, "root", "x")
		if !ok {
			t.Errorf("%s must be reported writable", path)
			return
		}
		if !strings.Contains(f.Evidence, wantScope) {
			t.Errorf("%s: evidence %q missing %q", path, f.Evidence, wantScope)
		}
	}
	mustNot("/etc/admin.conf")
	mustNot("/etc/empty.conf")
	must("/etc/real.conf", "grp108")
	must("/etc/world.conf", "any user")
}
