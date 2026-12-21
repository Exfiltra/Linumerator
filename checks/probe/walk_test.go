package probe_test

import (
	"io/fs"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

const (
	suidMode = fs.FileMode(0o4755) | fs.ModeSetuid
	sgidMode = fs.FileMode(0o2755) | fs.ModeSetgid
)

func walkedPaths(t *testing.T, env *probetest.Env) map[string]bool {
	t.Helper()
	got := map[string]bool{}
	for _, p := range probe.SetIDFiles(env.Target()) {
		got[p.Path] = true
	}
	return got
}

func TestSetIDWalkSkipsHostShareAndNetworkMounts(t *testing.T) {
	// WSL mounts Windows drives as 9p/drvfs; walking them took minutes per walk.
	env := probetest.New(t).
		WriteOwned("/usr/bin/real", suidMode, 0, 0, "x").
		WriteOwned("/mnt/c/tool", suidMode, 0, 0, "x").
		WriteOwned("/mnt/d/tool", suidMode, 0, 0, "x").
		WriteOwned("/mnt/share/tool", suidMode, 0, 0, "x").
		WriteOwned("/mnt/nfs/tool", suidMode, 0, 0, "x").
		WithMounts(
			"/dev/sda1 / ext4 rw,relatime 0 0",
			"C:\\134 /mnt/c 9p rw,noatime 0 0",
			"D: /mnt/d drvfs rw,noatime 0 0",
			"share /mnt/share virtiofs rw 0 0",
			"server:/export /mnt/nfs nfs4 rw 0 0",
		)
	got := walkedPaths(t, env)
	if !got["/usr/bin/real"] {
		t.Fatalf("setuid file on the root filesystem must be found: %v", got)
	}
	for _, skipped := range []string{"/mnt/c/tool", "/mnt/d/tool", "/mnt/share/tool", "/mnt/nfs/tool"} {
		if got[skipped] {
			t.Errorf("%s is on a pruned mount and must not be walked", skipped)
		}
	}
}

func TestSetIDWalkKeepsLocalDisksAndSkipsVirtualTrees(t *testing.T) {
	env := probetest.New(t).
		WriteOwned("/data/tool", sgidMode, 0, 0, "x").
		WriteOwned("/proc/fake", suidMode, 0, 0, "x").
		WriteOwned("/usr/bin/plain", 0o755, 0, 0, "x").
		WithMounts(
			"/dev/sda1 / ext4 rw 0 0",
			"/dev/sdb1 /data xfs rw 0 0",
		)
	got := walkedPaths(t, env)
	if !got["/data/tool"] {
		t.Errorf("setgid file on a local xfs mount must be found: %v", got)
	}
	if got["/proc/fake"] || got["/usr/bin/plain"] {
		t.Errorf("/proc is pruned and non-setid files are ignored: %v", got)
	}
}
