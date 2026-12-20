package pathdirs

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func TestNoPathDirsIsClear(t *testing.T) {
	// An empty sandbox has none of the search-path directories: nothing to report.
	if ex, reason := scan(probetest.New(t).Target()); ex {
		t.Fatalf("absent search-path dirs must be clear: %s", reason)
	}
}

func TestStandardPermsAreClear(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/usr/local/bin", 0o755).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/bin", 0o755)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root-owned 0755 search-path dirs are not writable: %s", reason)
	}
}

func TestWorldWritablePathDirIsCritical(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/usr/local/bin", 0o777)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/local/bin") {
		t.Fatalf("world-writable PATH dir missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Errorf("a writable PATH dir is root code execution: %q", reason)
	}
	if !strings.Contains(reason, "run any command") {
		t.Errorf("the outcome (run any command as root) should be stated: %q", reason)
	}
}

func TestStickyWorldWritablePathDirStillReported(t *testing.T) {
	// The sticky bit stops deleting others' files but not creating new ones, so a
	// new command name can still be planted.
	env := probetest.New(t).Mkdir("/usr/local/bin", 0o1777)
	if ex, reason := scan(env.Target()); !ex {
		t.Fatalf("sticky world-writable PATH dir is still plantable: %s", reason)
	}
}

func TestGroupWritableByNonRootGroupReported(t *testing.T) {
	// Needs root to chown to a non-root group; skips otherwise.
	env := probetest.New(t).
		WithGroups(map[string]int{"root": 0, "devs": 1500}).
		Mkdir("/usr/local/bin", 0o775).
		Chown("/usr/local/bin", 0, 1500).
		// devs must have a real member, else the group-write confers nothing (audit #12).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nsvc:x:1500:1500::/home/svc:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\ndevs:x:1500:svc\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "devs") {
		t.Fatalf("group-writable PATH dir missed: %v %q", ex, reason)
	}
}

func TestOwnedByNonRootReported(t *testing.T) {
	// Needs root to chown; skips otherwise. An owner can chmod+write regardless of mode.
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "svc": 1600}).
		Mkdir("/usr/local/bin", 0o755).
		Chown("/usr/local/bin", 1600, 0)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "svc") {
		t.Fatalf("non-root-owned PATH dir missed: %v %q", ex, reason)
	}
}

func TestFileInsteadOfDirIgnored(t *testing.T) {
	// If a search-path name is somehow a regular file, it is not a plant target.
	env := probetest.New(t).Write("/usr/local/bin", 0o777, "x")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a regular file at a PATH name is not a directory finding: %s", reason)
	}
}
