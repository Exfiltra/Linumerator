package suidscope

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

const (
	setuidAndExec = fs.FileMode(0o4755) | fs.ModeSetuid
	setgidAndExec = fs.FileMode(0o2755) | fs.ModeSetgid
)

// newEnv is a stock host: clean scratch directories and root-owned system
// binaries, one of them legitimately setuid.
func newEnv(t *testing.T) *probetest.Env {
	t.Helper()

	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "build": 1003}).
		WithGroups(map[string]int{"root": 0, "build": 1003}).
		Mkdir("/tmp", 0o1777).
		Mkdir("/var/tmp", 0o1777).
		Mkdir("/dev/shm", 0o1777).
		Mkdir("/usr/bin", 0o755).
		Write("/usr/bin/su", setuidAndExec, "binary").
		Write("/usr/local/bin/build-tool", 0o755, "binary").
		WithCommands(map[string]string{"readelf": ""})

	env.Write("/tmp/notes.txt", 0o644, "text")
	return env
}

func TestCleanHostPasses(t *testing.T) {
	exploitable, reason := scan(newEnv(t).Target())
	if exploitable {
		t.Fatalf("clean host reported exploitable: %s", reason)
	}
}

func TestSetuidInWorldWritableDir(t *testing.T) {
	env := newEnv(t)
	env.Write("/var/tmp/helper", setuidAndExec, "binary")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("a setuid binary in world-writable /var/tmp must be exploitable")
	}
	// The finding must name who can abuse it and what they gain, not just the path.
	for _, want := range []string{"/var/tmp/helper", "setuid", "world-writable /var/tmp",
		"who:", "any user on the system", "root"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestSetgidIsReportedToo(t *testing.T) {
	env := newEnv(t)
	env.Write("/tmp/backup", setgidAndExec, "binary")

	exploitable, reason := scan(env.Target())
	if !exploitable || !strings.Contains(reason, "setgid") {
		t.Fatalf("setgid in /tmp = %v, %q", exploitable, reason)
	}
}

func TestSymlinkIsIgnored(t *testing.T) {
	env := newEnv(t)
	if err := os.Symlink("/usr/bin/su", env.Path("/tmp/su-link")); err != nil {
		t.Skipf("symlink not supported here: %v", err)
	}

	exploitable, reason := scan(env.Target())
	if exploitable {
		t.Fatalf("the kernel ignores a symlink's setuid bit: %s", reason)
	}
}

func TestNosuidMountIsIgnored(t *testing.T) {
	env := newEnv(t)
	env.Write("/var/tmp/helper", setuidAndExec, "binary")
	env.WithMounts(
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"tmpfs /var/tmp tmpfs rw,nosuid,nodev 0 0",
	)

	exploitable, reason := scan(env.Target())
	if exploitable {
		t.Fatalf("a setuid bit on a nosuid mount elevates nobody: %s", reason)
	}
}

func TestStickyScratchDirWithRootOwnedSetuid(t *testing.T) {
	// A sticky world-writable directory still lets an attacker add a new file, so
	// the pre-existing root-owned setuid binary is the finding, not the
	// directory.
	env := newEnv(t)
	env.Write("/tmp/.cache-tool", setuidAndExec, "binary")

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatalf("sticky bit does not stop new files, and the binary is still there: %s", reason)
	}
}

func TestWritableSystemBinDirNotReportedByT05(t *testing.T) {
	// #7: a writable system bin directory is T-16's (pathdirs) finding - reporting it
	// here too duplicates it, and the "swap the setuid binary to gain root" mechanism
	// that framing implied is mechanically wrong (the replacement is attacker-owned).
	// T-05 must no longer report the directory itself.
	env := newEnv(t)
	env.Chown("/usr/bin", 0, 1003)
	env.Chmod("/usr/bin", 0o775)

	if exploitable, reason := scan(env.Target()); exploitable &&
		strings.Contains(reason, "/usr/bin") && strings.Contains(reason, "can be replaced") {
		t.Fatalf("T-05 must not report a writable bin dir (that is T-16's job): %s", reason)
	}
}

func TestUnprivilegedSetuidInScratchNotReported(t *testing.T) {
	// #7: a setuid file in /tmp owned by an ordinary user runs only as that user, so
	// it escalates no one else - it must not be reported.
	env := newEnv(t)
	env.WriteOwned("/tmp/userbin", setuidAndExec, 1003, 1003, "binary")
	if exploitable, reason := scan(env.Target()); exploitable && strings.Contains(reason, "/tmp/userbin") {
		t.Fatalf("an unprivileged-owned setuid file in /tmp is not an escalation: %s", reason)
	}
}

func TestPlantedRootSetuidInScratchIsCriticalBackdoor(t *testing.T) {
	// #7: a root-owned setuid binary in /tmp is almost always planted; it is reported
	// as a backdoor (Critical) with an inspection command - NOT as a shell "-p" swap.
	env := newEnv(t)
	env.Write("/tmp/.hidden", setuidAndExec, "binary") // root-owned by default
	exploitable, reason := scan(env.Target())
	if !exploitable || !strings.Contains(reason, "/tmp/.hidden") {
		t.Fatalf("a root-owned setuid binary in /tmp must be reported: %v %s", exploitable, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "planted") {
		t.Errorf("planted root setuid should be a CRITICAL backdoor finding: %s", reason)
	}
	if strings.Contains(reason, " -p ") || strings.Contains(reason, "replace the file") {
		t.Errorf("must not use the setuid-swap/shell framing: %s", reason)
	}
}

func TestWritableLoaderPath(t *testing.T) {
	env := newEnv(t)
	env.Mkdir("/usr/lib", 0o777)
	env.WithCommands(map[string]string{
		"readelf": "\nDynamic section at offset 0x2d0 contains 3 entries:\n" +
			" 0x000000000000001d (RUNPATH)  Library runpath: [$ORIGIN/../lib]\n",
	})

	exploitable, reason := scan(env.Target())
	if !exploitable {
		t.Fatal("a writable RUNPATH directory of a setuid binary must be reported")
	}
	if !strings.Contains(reason, "/usr/bin/../lib") || !strings.Contains(reason, "any user") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestReadOnlyLoaderPathIsClean(t *testing.T) {
	env := newEnv(t)
	env.Mkdir("/usr/lib", 0o755)
	env.WithCommands(map[string]string{
		"readelf": " 0x000000000000001d (RUNPATH)  Library runpath: [$ORIGIN/../lib]\n",
	})

	exploitable, reason := scan(env.Target())
	if exploitable && !strings.Contains(reason, "/usr/bin") {
		t.Fatalf("root-owned RUNPATH reported without a writable path: %s", reason)
	}
}

func TestMissingReadelfKeepsQuiet(t *testing.T) {
	env := newEnv(t)
	env.WithCommands(map[string]string{})

	if exploitable, reason := scan(env.Target()); exploitable {
		t.Fatalf("no readelf, nothing to confirm: %s", reason)
	}
}
