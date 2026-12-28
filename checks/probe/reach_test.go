package probe_test

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

// Each case mirrors a row of the kernel ground-truth test run as an unprivileged
// user on Ubuntu 16.04 (4.15) and CentOS Stream 10 (6.12). See reach.go.

func reachEnv(t *testing.T) *probetest.Env {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to set ownership")
	}
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002, "admin": 1003}).
		WithGroups(map[string]int{"root": 0, "alice": 1001, "bob": 1002, "admin": 1003, "devs": 2000, "sudo": 27})
	env.Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\nadmin:x:1003:\ndevs:x:2000:alice\nsudo:x:27:admin\n")
	return env
}

func writers(t *testing.T, env *probetest.Env, p string) (string, bool) {
	t.Helper()
	tg := env.Target()
	perm, err := tg.Stat(p)
	if err != nil {
		t.Fatalf("stat %s: %v", p, err)
	}
	f, ok := tg.Writable(perm, "test")
	return f.Actor + " | " + f.Evidence, ok
}

func TestReachWorldWritableFileBehindPrivateDir(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o700).Write("/d/f", 0o666, "x")
	if got, ok := writers(t, env, "/d/f"); ok {
		t.Fatalf("0666 file in 0700 root dir must not be writable by others: %s", got)
	}
}

func TestReachSearchOnlyDirIsEnough(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o711).Write("/d/f", 0o666, "x")
	got, ok := writers(t, env, "/d/f")
	if !ok || !strings.HasPrefix(got, "any user on the system |") {
		t.Fatalf("0711 dir is searchable by all, want any user: %v %s", ok, got)
	}
}

func TestReachReadWithoutSearchBlocks(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o744).Write("/d/f", 0o666, "x")
	if got, ok := writers(t, env, "/d/f"); ok {
		t.Fatalf("0744 dir (read, no search) must block: %s", got)
	}
}

func TestReachGroupSearchNarrowsToMembers(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o750).Chown("/d", 0, 2000).Write("/d/f", 0o666, "x")
	got, ok := writers(t, env, "/d/f")
	if !ok || !strings.HasPrefix(got, "user alice |") || !strings.Contains(got, "only reachable through /d (") {
		t.Fatalf("0750 root:devs dir must narrow to devs member alice with a limit note: %v %s", ok, got)
	}
}

func TestReachGrandparentBlocks(t *testing.T) {
	env := reachEnv(t).Mkdir("/up", 0o700).Mkdir("/up/mid", 0o755).Write("/up/mid/f", 0o666, "x")
	if got, ok := writers(t, env, "/up/mid/f"); ok {
		t.Fatalf("0700 grandparent must block: %s", got)
	}
}

func TestReachDirOwnerAlwaysGetsThrough(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o000).Chown("/d", 1002, 1002).Write("/d/f", 0o666, "x")
	got, ok := writers(t, env, "/d/f")
	if !ok || !strings.HasPrefix(got, "user bob |") {
		t.Fatalf("owner of a 0000 dir can chmod it, want user bob: %v %s", ok, got)
	}
}

func TestReachFileOwnerBehindPrivateDirCannotChmod(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o700).WriteOwned("/d/f", 0o600, 1002, 1002, "x")
	if got, ok := writers(t, env, "/d/f"); ok {
		t.Fatalf("owner cannot reach a file in a 0700 root dir: %s", got)
	}
}

func TestReachFileOwnerWithReachableDir(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o755).WriteOwned("/d/f", 0o600, 1002, 1002, "x")
	got, ok := writers(t, env, "/d/f")
	if !ok || !strings.HasPrefix(got, "its owner bob |") {
		t.Fatalf("want its owner bob: %v %s", ok, got)
	}
}

func TestReachSymlinkFollowsRealPath(t *testing.T) {
	env := reachEnv(t).
		Mkdir("/priv", 0o700).Write("/priv/f", 0o666, "x").
		Mkdir("/pub", 0o755).Symlink("../priv/f", "/pub/link")
	if got, ok := writers(t, env, "/pub/link"); ok {
		t.Fatalf("symlink into a 0700 dir must be unreachable: %s", got)
	}
}

func TestReachRelativeSymlinkedDir(t *testing.T) {
	env := reachEnv(t).
		Mkdir("/real", 0o700).Mkdir("/real/sub", 0o755).Write("/real/sub/f", 0o666, "x").
		Symlink("real/sub", "/alias")
	if got, ok := writers(t, env, "/alias/f"); ok {
		t.Fatalf("relative symlinked dir whose target sits in 0700 /real must be unreachable: %s", got)
	}
}

func TestReachAdminOnlyReachersDropped(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o750).Chown("/d", 0, 27).Write("/d/f", 0o666, "x")
	if got, ok := writers(t, env, "/d/f"); ok {
		t.Fatalf("only sudo members reach it; they already hold root: %s", got)
	}
}

func TestReachUnknownGroupKeepsFinding(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o750).Chown("/d", 0, 4242).Write("/d/f", 0o666, "x")
	got, ok := writers(t, env, "/d/f")
	if !ok || !strings.HasPrefix(got, "any user on the system |") {
		t.Fatalf("group 4242 is not in the local files (may be LDAP): keep the finding: %v %s", ok, got)
	}
}

func TestReachDirNeedsSearchToCreate(t *testing.T) {
	env := reachEnv(t).Mkdir("/w722", 0o722).Mkdir("/w733", 0o733)
	tg := env.Target()
	if f, ok := tg.CanCreateIn("/w722", "root", "test"); ok {
		t.Fatalf("0722 dir (write, no search) must not allow create: %s", f.Evidence)
	}
	if _, ok := tg.CanCreateIn("/w733", "root", "test"); !ok {
		t.Fatalf("0733 dir must allow create")
	}
}

func TestReachWritableDirUnderPrivateParent(t *testing.T) {
	env := reachEnv(t).Mkdir("/p", 0o700).Mkdir("/p/w", 0o777)
	if f, ok := env.Target().CanCreateIn("/p/w", "root", "test"); ok {
		t.Fatalf("0777 dir under 0700 parent must not allow create: %s", f.Evidence)
	}
}

func TestReachReplaceableNeedsReachableDir(t *testing.T) {
	env := reachEnv(t).Mkdir("/p", 0o700).Mkdir("/p/w", 0o777).Write("/p/w/bin", 0o755, "x")
	if f, ok := env.Target().ReplaceableFor("/p/w/bin", "root", "test"); ok {
		t.Fatalf("file in 0777 dir under 0700 parent is not replaceable: %s", f.Evidence)
	}
}

func TestReachReadAudience(t *testing.T) {
	env := reachEnv(t).Mkdir("/d", 0o750).Chown("/d", 0, 2000).Write("/d/f", 0o644, "x")
	tg := env.Target()
	r, ok := tg.Reach("/d/f", probe.Audience{World: true}, "root")
	if !ok || r.Scope != "user alice" {
		t.Fatalf("world-readable file in 0750 root:devs dir: want user alice, got %v %+v", ok, r)
	}
	env.Chmod("/d", 0o700)
	if r, ok := tg.Reach("/d/f", probe.Audience{World: true}, "root"); ok {
		t.Fatalf("0700 dir must block reads: %+v", r)
	}
}

// TestReachNamedACLUser exercises the Audience.Users path (a POSIX ACL grant):
// a named non-admin user is reported, admins/root are dropped, and the ACL note
// is attached. Reachability still applies - a private parent directory the user
// cannot search suppresses the grant.
func TestReachNamedACLUser(t *testing.T) {
	env := reachEnv(t)
	env.Mkdir("/etc", 0o755).Write("/etc/sudoers", 0o640, "x")
	tg := env.Target()

	r, ok := tg.Reach("/etc/sudoers", probe.Audience{Users: []string{"bob", "admin", "root"}, ACL: true}, "root")
	if !ok {
		t.Fatal("named ACL user bob must be reported")
	}
	if !strings.Contains(r.Scope, "bob") || strings.Contains(r.Scope, "admin") || strings.Contains(r.Scope, "root") {
		t.Fatalf("scope must name bob only (admin/root dropped): %q", r.Scope)
	}
	if !strings.Contains(r.Limit, "POSIX ACL") {
		t.Fatalf("evidence must note the ACL grant: %q", r.Limit)
	}
}

func TestReachNamedACLUserBlockedByPrivateParent(t *testing.T) {
	env := reachEnv(t)
	// /priv is 0700 root:root - bob cannot search it, so the ACL on the file is moot.
	env.Mkdir("/priv", 0o700).Write("/priv/f", 0o640, "x")
	tg := env.Target()

	if _, ok := tg.Reach("/priv/f", probe.Audience{Users: []string{"bob"}, ACL: true}, "root"); ok {
		t.Fatal("bob cannot reach a file inside a 0700 root directory; ACL grant must be suppressed")
	}
}
