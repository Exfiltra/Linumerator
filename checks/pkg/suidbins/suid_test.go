package suidbins

import (
	"io/fs"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

const setuid = fs.FileMode(0o4755) | fs.ModeSetuid
const setgid = fs.FileMode(0o2755) | fs.ModeSetgid

func newEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "alice": 1001}).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/usr/local/bin", 0o755)
}

func TestNonExploitableSetuidIsNotReported(t *testing.T) {
	// su, mount are setuid by design (expected, root-owned); custom-helper is an
	// unknown binary whose bytes match no GTFOBins program. Distinct contents, as on
	// a real host - identical bytes would (correctly) be flagged as a renamed copy.
	env := newEnv(t).
		Write("/usr/bin/su", setuid, "\x7fELF-the-real-su-binary\n").
		Write("/usr/bin/mount", setuid, "\x7fELF-the-real-mount-binary\n").
		Write("/usr/bin/custom-helper", setuid, "\x7fELF-a-unique-vendor-helper-binary\n") // unknown, not GTFOBins
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("non-GTFOBins setuid binaries reported (false positives): %s", reason)
	}
}

func TestRenamedSetuidShellIsReportedByContent(t *testing.T) {
	// cp /bin/bash /opt/privesc-lab/bash-suid; chmod +s - a renamed setuid copy of
	// bash. Its name is not a GTFOBins entry, but its bytes match /bin/bash, so it
	// must still be reported, attributed to bash, owned-by gains root.
	const bashBytes = "\x7fELF-fake-bash-interpreter-bytes-v1\n"
	env := newEnv(t).
		Write("/bin/bash", 0o755, bashBytes). // the real interpreter (reference, not setuid)
		Write("/opt/privesc-lab/bash-suid", setuid, bashBytes)

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/privesc-lab/bash-suid") {
		t.Fatalf("renamed setuid bash copy missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "copy of bash") {
		t.Errorf("finding should attribute the renamed copy to bash: %q", reason)
	}
	if !strings.Contains(reason, "-> root") {
		t.Errorf("root-owned renamed shell should gain root: %q", reason)
	}
}

func TestRenamedCopyAttributedToRealBinaryNotSymlinkAlias(t *testing.T) {
	// rbash and sh are shipped as symlinks to bash (rbash -> bash always; sh -> bash
	// on RHEL). Because Stat follows symlinks, all three index with bash's content, so
	// a renamed setuid copy of bash could be attributed to any of them in random map
	// order - and sh's setuid template omits -p, printing a command that does not work
	// (a renamed bash whose argv[0] is not sh drops euid without -p). The copy must be
	// attributed to the real binary, bash, and the command must carry -p.
	const bashBytes = "\x7fELF-fake-bash-interpreter-bytes-v1\n"
	for i := 0; i < 10; i++ { // repeat: the old bug surfaced only on some map orders
		env := newEnv(t).
			Write("/bin/bash", 0o755, bashBytes). // the real interpreter
			Symlink("bash", "/bin/rbash").        // alias -> bash
			Symlink("bash", "/bin/sh").           // alias -> bash (RHEL layout)
			Write("/opt/lab/evilbin", setuid, bashBytes)

		ex, reason := scan(env.Target())
		if !ex || !strings.Contains(reason, "/opt/lab/evilbin") {
			t.Fatalf("renamed setuid bash copy missed: %v %q", ex, reason)
		}
		if !strings.Contains(reason, "copy of bash") {
			t.Fatalf("copy must be attributed to the real binary bash, not an alias: %q", reason)
		}
		if strings.Contains(reason, "copy of rbash") || strings.Contains(reason, "copy of sh") {
			t.Fatalf("copy attributed to a symlink alias: %q", reason)
		}
		if !strings.Contains(reason, "/opt/lab/evilbin -p") {
			t.Fatalf("setuid shell command must carry -p to preserve euid: %q", reason)
		}
	}
}

func TestAliasOnlyGtfobinsNameStillMatched(t *testing.T) {
	// A GTFOBins name present only as a symlink to a non-GTFOBins real binary
	// (vim -> vim.basic) must still catch a renamed copy of that content: the fix
	// prefers the real binary but falls back to an alias when no non-symlink
	// candidate carries the content, so coverage is never lost.
	const vimBytes = "\x7fELF-fake-vim-editor-bytes-v1\n"
	env := newEnv(t).
		Write("/usr/bin/vim.basic", 0o755, vimBytes). // real binary, not a GTFOBins name
		Symlink("vim.basic", "/usr/bin/vim").         // GTFOBins name, only a symlink
		Write("/opt/lab/editor", setuid, vimBytes)    // renamed setuid copy

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/lab/editor") || !strings.Contains(reason, "copy of vim") {
		t.Fatalf("renamed copy of an alias-only binary missed: %v %q", ex, reason)
	}
}

func TestRenamedSetuidShellUserOwnedGainsThatUser(t *testing.T) {
	const bashBytes = "\x7fELF-fake-bash-interpreter-bytes-v1\n"
	env := newEnv(t).
		Write("/bin/bash", 0o755, bashBytes).
		WriteOwned("/srv/app/helper", setuid, 1001, 1001, bashBytes) // alice-owned copy in /srv

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/srv/app/helper") || !strings.Contains(reason, "copy of bash") {
		t.Fatalf("renamed setuid shell in /srv missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "-> alice") {
		t.Errorf("alice-owned renamed shell gains alice, not root: %q", reason)
	}
}

func TestRenamedNonShellGtfobinsCopyByContent(t *testing.T) {
	// Content matching covers every GTFOBins program, not just shells: a renamed
	// setuid copy of find is identified and attributed to find.
	const findBytes = "\x7fELF-fake-find-binary-bytes-v1\n"
	env := newEnv(t).
		Write("/usr/bin/find", 0o755, findBytes). // the real find (reference, not setuid)
		Write("/srv/x/finder", setuid, findBytes) // renamed setuid copy

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/srv/x/finder") || !strings.Contains(reason, "copy of find") {
		t.Fatalf("renamed setuid copy of find missed: %v %q", ex, reason)
	}
}

func TestUnrelatedSetuidBinaryNotContentMatched(t *testing.T) {
	// A genuine, distinct setuid binary (not a GTFOBins name, bytes unlike any
	// interpreter) must stay quiet - content matching must not over-report.
	env := newEnv(t).
		Write("/bin/bash", 0o755, "\x7fELF-fake-bash-interpreter-bytes-v1\n").
		Write("/opt/vendor/licensed-helper", setuid, "\x7fELF-some-unrelated-vendor-binary\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("unrelated setuid binary content-matched as a shell (false positive): %s", reason)
	}
}

func TestSetuidInHomeIsSearched(t *testing.T) {
	env := newEnv(t).WriteOwned("/home/alice/bin/find", setuid, 0, 0, "x")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/home/alice/bin/find") {
		t.Fatalf("setuid GTFOBins binary under /home missed: %v %q", ex, reason)
	}
}

func TestSetuidFoundInArbitraryLocation(t *testing.T) {
	// The whole-filesystem walk catches a setuid GTFOBins binary in a path that is
	// in no fixed search list.
	env := newEnv(t).WriteOwned("/data/app/deep/nested/find", setuid, 0, 0, "x")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/data/app/deep/nested/find") {
		t.Fatalf("setuid binary in an arbitrary location missed by the / walk: %v %q", ex, reason)
	}
}

func TestSetuidOnNetworkMountNotWalked(t *testing.T) {
	// The walk must not cross into network filesystems (a dead server would hang the
	// scan), so a setuid binary on an NFS mount is not reported. NFS-specific privesc
	// is T-13's job.
	env := newEnv(t).
		WriteOwned("/mnt/nfs/find", setuid, 0, 0, "x").
		WithMounts(
			"/dev/sda1 / ext4 rw,relatime 0 0",
			"server:/export /mnt/nfs nfs4 rw,relatime 0 0",
		)
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "/mnt/nfs/find") {
		t.Fatalf("setuid on a pruned network mount should not be walked: %s", reason)
	}
}

func TestSetuidOnLocalDiskMountStillWalked(t *testing.T) {
	// A normal on-disk mount (ext4) is not pruned: a setuid binary on it is found.
	env := newEnv(t).
		WriteOwned("/data/find", setuid, 0, 0, "x").
		WithMounts(
			"/dev/sda1 / ext4 rw,relatime 0 0",
			"/dev/sdc1 /data ext4 rw,relatime 0 0",
		)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/data/find") {
		t.Fatalf("setuid on a local ext4 mount should be walked: %v %q", ex, reason)
	}
}

func TestExploitableSetuidInUsrBin(t *testing.T) {
	env := newEnv(t).Write("/usr/bin/find", setuid, "x")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/find") {
		t.Fatalf("setuid find missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "find") || !strings.Contains(reason, "-exec") {
		t.Errorf("expected a GTFOBins command: %s", reason)
	}
}

func TestExploitableSetuidInUsrLocalBin(t *testing.T) {
	// The old code searched only /bin and missed this.
	env := newEnv(t).Write("/usr/local/bin/python3", setuid, "x")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/usr/local/bin/python3") {
		t.Fatalf("setuid binary in /usr/local/bin missed: %v %q", ex, reason)
	}
}

func TestNosuidMountNeutralisesTheBit(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt", 0o755).
		Write("/opt/find", setuid, "x").
		WithMounts(
			"/dev/sda1 / ext4 rw 0 0",
			"/dev/sdb1 /opt ext4 rw,nosuid 0 0",
		)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("setuid on a nosuid mount should not be exploitable: %s", reason)
	}
}

func TestUserToUserSetuid(t *testing.T) {
	// A setuid binary owned by alice gives her identity, not root.
	env := newEnv(t).WriteOwned("/usr/local/bin/awk", setuid, 1001, 1001, "x")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> alice") {
		t.Fatalf("user-to-user setuid escalation missed: %v %q", ex, reason)
	}
}

func TestStockSetgidUtilitiesAllowlisted(t *testing.T) {
	// crontab and ssh-agent ship setgid on Debian/Kali to a low-value system
	// group and are in GTFOBins, but a root-owned stock copy is not a meaningful
	// escalation. Expanding GTFOBins coverage must not reintroduce these FPs.
	env := newEnv(t).
		WriteOwned("/usr/bin/crontab", setgid, 0, 0, "x").
		WriteOwned("/usr/bin/ssh-agent", setgid, 0, 0, "x").
		WriteOwned("/usr/bin/wall", setgid, 0, 0, "x")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("stock setgid utilities reported (false positives): %s", reason)
	}
}

func TestAllowlistedBinaryOwnedByNonRootStillReported(t *testing.T) {
	// The allowlist only forgives a root-owned stock copy. An allowlisted name
	// with a real suid break-out (ssh-agent) owned by a user is a planted binary
	// and must still be reported.
	env := newEnv(t).WriteOwned("/usr/local/bin/ssh-agent", setuid, 1001, 1001, "x")
	if ex, reason := scan(env.Target()); !ex {
		t.Fatalf("non-root copy of an allowlisted binary should be reported: %q", reason)
	}
}

func TestUnreachableParentDirSuppressesGtfobinsAndRenamedCopy(t *testing.T) {
	// A 0700 root:root parent directory blocks traversal for non-root users, so
	// neither a GTFOBins binary nor a renamed copy of bash inside it is reportable.
	const bashBytes = "\x7fELF-fake-bash-interpreter-bytes-v1\n"
	env := newEnv(t).
		Write("/bin/bash", 0o755, bashBytes).
		Mkdir("/opt/private", 0o700).
		Write("/opt/private/find", setuid, "x").
		Write("/opt/private/bash-suid", setuid, bashBytes)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("setuid binaries under a 0700 parent dir must be suppressed: %s", reason)
	}
}
