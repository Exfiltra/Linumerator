package dynamicloader

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// newEnv returns a host whose preload file and preloaded library carry the given
// modes, both owned by root.
func newEnv(t *testing.T, preloadMode, libMode os.FileMode) *probetest.Env {
	t.Helper()

	return probetest.New(t).
		WithGroups(map[string]int{"root": 0, "shadow": 42}).
		WriteOwned("/usr/lib/rootcheck.so", libMode, 0, 42, "x").
		WriteOwned("/etc/ld.so.preload", preloadMode, 0, 0, "/usr/lib/rootcheck.so\n")
}

func TestNoPreloadFileIsClean(t *testing.T) {
	exploitable, reason := scan(probetest.New(t).Target())
	if exploitable {
		t.Fatalf("no preload file, yet exploitable: %s", reason)
	}
	if reason != "Not exploitable" {
		t.Fatalf("reason = %q", reason)
	}
}

func TestReadOnlyPreloadIsClean(t *testing.T) {
	env := newEnv(t, 0o644, 0o644)

	exploitable, reason := scan(env.Target())
	if exploitable {
		t.Fatalf("root-owned preload with no write bits must pass: %s", reason)
	}
}

func TestWritablePreloadFile(t *testing.T) {
	env := newEnv(t, 0o666, 0o644)
	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("writable /etc/ld.so.preload must be exploitable")
	}
	if !strings.Contains(reason, "/etc/ld.so.preload") ||
		!strings.Contains(reason, "dynamically linked process") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestWritablePreloadedLibrary(t *testing.T) {
	// The shadow group needs a real member for the group-write to confer access
	// (audit #12); an empty group would be correctly suppressed.
	env := newEnv(t, 0o644, 0o664).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nsvc:x:1500:1500::/home/svc:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\nshadow:x:42:svc\n")
	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("a preloaded library writable by a non-root group with a member must be exploitable")
	}
	if !strings.Contains(reason, "/usr/lib/rootcheck.so") ||
		!strings.Contains(reason, "preloaded by "+preloadFile) ||
		!strings.Contains(reason, "group shadow") {
		t.Errorf("unexpected reason: %s", reason)
	}

	if strings.Contains(reason, "/usr/lib is writable") {
		t.Errorf("both the library and its directory reported: %s", reason)
	}
}

func TestMissingLibraryInWritableDirectory(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "dev": 1003}).
		Write("/etc/ld.so.preload", 0o644, "/opt/hooks/agent.so\n").
		Mkdir("/opt/hooks", 0o777)

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("a missing preload entry in a writable directory must be exploitable")
	}
	if !strings.Contains(reason, "/opt/hooks") || !strings.Contains(reason, "any user") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestColonSeparatedEntriesAreInspected(t *testing.T) {
	// glibc's loader splits ld.so.preload on colons too, so an entry after one
	// must still be checked. Splitting on whitespace alone missed it.
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "dev": 1003}).
		Write("/etc/ld.so.preload", 0o644, "/usr/lib/first.so:/opt/hooks/second.so\n").
		Mkdir("/opt/hooks", 0o777)

	exploitable, reason := scan(env.Target())
	if !exploitable || !strings.Contains(reason, "/opt/hooks") {
		t.Fatalf("colon-separated preload entry missed: %v %q", exploitable, reason)
	}
}

func TestCommentsAndRelativeEntriesAreSkipped(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/ld.so.preload", 0o644, "# /usr/lib/commented.so\nrelative/lib.so\n")

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("non-absolute entries cannot be preload targets: %s", reason)
	}
}

func TestWritableLdSoConfDFileIsCritical(t *testing.T) {
	env := probetest.New(t).Write("/etc/ld.so.conf.d/mylibs.conf", 0o666, "/opt/lib\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "ld.so.conf.d/mylibs.conf") || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("writable loader config should be CRITICAL: %v %q", ex, reason)
	}
}

func TestWritableLdSearchDirFlagged(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/ld.so.conf.d/mylibs.conf", 0o644, "/opt/lib\n").
		Mkdir("/opt/lib", 0o777)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/lib") {
		t.Fatalf("world-writable loader search dir should be flagged: %v %q", ex, reason)
	}
}

func TestLdConfigRootOwnedIsClean(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/ld.so.conf.d/libc.conf", 0o644, "/usr/lib\n").
		Mkdir("/usr/lib", 0o755)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root-owned config + root-owned dir must pass: %s", reason)
	}
}
