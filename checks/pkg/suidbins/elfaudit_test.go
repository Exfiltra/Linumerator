package suidbins

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// fixture returns the bytes of a real ELF test binary compiled on the Ubuntu 16.04
// VM (glibc 2.23). Each models one target machine's custom SUID helper:
//
//	pandora_backup: setuid(0); setgid(0); system("tar -cvf ...")   (Pandora)
//	statuscheck:    setuid(0); system("curl -I localhost")         (Symfonos 1)
//	viewuser:       setuid(0); setgid(0); system("/tmp/listusers") (Irked)
//	svcheck:        execvp("service", ...)   no setuid             (PEN-200 archetype)
//	safeabs:        setuid(0); system("/usr/bin/id")               (negative: absolute, non-writable)
//	safepath:       setuid(0); setenv("PATH",...); system("tar")   (negative: resets PATH)
//	nodrop:         system("tar")  no setuid                       (negative: /bin/sh drops privs)
func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "elf", name+".bin"))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(data)
}

// baseEnv is a sandbox with the real distro commands a bare-command hijack resolves
// against, plus the accounts the findings name.
func baseEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "alice": 1001}).
		Write("/bin/tar", 0o755, "real-tar").
		Write("/usr/bin/curl", 0o755, "real-curl").
		Write("/usr/sbin/service", 0o755, "real-service").
		Write("/usr/bin/id", 0o755, "real-id")
}

// notOwned makes the sandbox's dpkg report every queried path as unpackaged, so a
// binary in a standard bin dir counts as custom.
func notOwned() map[string]string {
	return map[string]string{"dpkg": "dpkg-query: no path found matching pattern"}
}

func TestPandoraRelativeCommandIsMediumUnconfirmed(t *testing.T) {
	// /usr/bin/pandora_backup, not package-owned: system("tar ...") + setuid(0).
	// The shell runs tar as root only if ruid was raised to 0, which the scanner
	// cannot confirm statically -> MEDIUM, "unconfirmed".
	env := baseEnv(t).
		WithCommands(notOwned()).
		Write("/usr/bin/pandora_backup", setuid, fixture(t, "pandora_backup"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/pandora_backup") {
		t.Fatalf("pandora_backup custom-SUID finding missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "tar") || !strings.Contains(reason, "unconfirmed") {
		t.Errorf("expected a tar PATH-hijack candidate marked unconfirmed: %q", reason)
	}
	if !strings.Contains(reason, "severity: MEDIUM") {
		t.Errorf("shell-exec + uid-raise should be MEDIUM: %q", reason)
	}
}

func TestStatuscheckOutsideStdDirIsMedium(t *testing.T) {
	// /opt/statuscheck is custom by location (no package query needed).
	env := baseEnv(t).Write("/opt/statuscheck", setuid, fixture(t, "statuscheck"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/statuscheck") || !strings.Contains(reason, "curl") {
		t.Fatalf("statuscheck curl hijack candidate missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "unconfirmed") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Errorf("expected MEDIUM unconfirmed: %q", reason)
	}
}

func TestViewuserWritableScratchPathIsHigh(t *testing.T) {
	// /usr/bin/viewuser execs the hardcoded /tmp/listusers; /tmp is world-writable
	// so the exec target is attacker-supplied. system() + setuid-raise -> HIGH.
	env := baseEnv(t).
		WithCommands(notOwned()).
		Mkdir("/tmp", 0o777).
		Write("/usr/bin/viewuser", setuid, fixture(t, "viewuser"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/bin/viewuser") {
		t.Fatalf("viewuser writable-path finding missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "/tmp/listusers") || !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("expected a HIGH /tmp/listusers finding: %q", reason)
	}
	if !strings.Contains(reason, "-> root") {
		t.Errorf("should gain root: %q", reason)
	}
}

func TestSvcheckExecvpIsHighConfirmed(t *testing.T) {
	// execvp("service") preserves euid 0 into the hijacked program: confirmed HIGH,
	// no "unconfirmed" wording, regardless of any uid-raise (there is none here).
	env := baseEnv(t).Write("/opt/svcheck", setuid, fixture(t, "svcheck"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svcheck") || !strings.Contains(reason, "service") {
		t.Fatalf("svcheck execvp hijack missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("execvp hijack should be HIGH: %q", reason)
	}
	if strings.Contains(reason, "unconfirmed") {
		t.Errorf("execvp path is confirmed, must not say unconfirmed: %q", reason)
	}
}

func TestSafeAbsoluteNonWritableIsQuiet(t *testing.T) {
	// system("/usr/bin/id"): no relative command, and the absolute path is not
	// attacker-writable -> no finding.
	env := baseEnv(t).Write("/opt/safeabs", setuid, fixture(t, "safeabs"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("custom SUID calling only a non-writable absolute path must be quiet: %s", reason)
	}
}

func TestPathResetBinaryIsQuiet(t *testing.T) {
	// setenv("PATH",...) before system("tar"): the binary fixes PATH itself, so the
	// relative-command signal is treated as mitigated.
	env := baseEnv(t).Write("/opt/safepath", setuid, fixture(t, "safepath"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a binary that resets PATH must not be reported: %s", reason)
	}
}

func TestShellExecWithoutUIDRaiseIsQuiet(t *testing.T) {
	// system("tar") with no setuid-family call: /bin/sh drops euid to the caller's
	// uid, so tar runs unprivileged. Inert -> not reported (the key FP avoider).
	env := baseEnv(t).Write("/opt/nodrop", setuid, fixture(t, "nodrop"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("inert system() helper (no uid raise) must be quiet: %s", reason)
	}
}

func TestDistroOwnedBinaryIsNotCustom(t *testing.T) {
	// Same bytes in a standard bin dir, but dpkg owns the path: it is a distribution
	// binary, not custom -> never reported, even though it imports system()+tar.
	env := baseEnv(t).
		WithCommands(map[string]string{"dpkg": "somepkg: /usr/bin/helper"}).
		Write("/usr/bin/helper", setuid, fixture(t, "pandora_backup"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a package-owned standard-dir binary must not be reported: %s", reason)
	}
}

func TestNoPackageManagerSkipsStandardDirBinary(t *testing.T) {
	// With no dpkg/rpm, a standard-dir binary cannot be proven custom, so it is
	// skipped (conservative: zero false positives over completeness).
	env := baseEnv(t). // no WithCommands -> no package tool available
				Write("/usr/bin/pandora_backup", setuid, fixture(t, "pandora_backup"))
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "/usr/bin/pandora_backup") {
		t.Fatalf("standard-dir binary with no package oracle must be skipped: %s", reason)
	}
}

func TestUserOwnedCustomSUIDNotReported(t *testing.T) {
	// The behavioural audit is scoped to root-owned (uid 0) setuid files. An
	// alice-owned custom helper is out of scope here (documented limit).
	env := baseEnv(t).WriteOwned("/opt/userhelper", setuid, 1001, 1001, fixture(t, "statuscheck"))
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "/opt/userhelper") {
		t.Fatalf("user-owned custom SUID is out of scope for the ELF audit: %s", reason)
	}
}

func TestNosuidMountNeutralisesCustomAudit(t *testing.T) {
	// A custom helper on a nosuid mount cannot elevate: the shared gate skips it
	// before the ELF audit runs.
	env := baseEnv(t).
		Write("/opt/statuscheck", setuid, fixture(t, "statuscheck")).
		WithMounts(
			"/dev/sda1 / ext4 rw,relatime 0 0",
			"/dev/sdb1 /opt ext4 rw,nosuid 0 0",
		)
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "/opt/statuscheck") {
		t.Fatalf("custom SUID on a nosuid mount must be quiet: %s", reason)
	}
}

func TestUnreachableParentDirSuppressesCustomELF(t *testing.T) {
	// A 0700 root:root parent directory blocks non-root users from reaching or
	// executing a custom SUID helper inside it.
	env := baseEnv(t).
		Mkdir("/opt/private", 0o700).
		Write("/opt/private/svcheck", setuid, fixture(t, "svcheck"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("custom SUID under a 0700 parent dir must be suppressed: %s", reason)
	}
}

func TestContainerLayerOverlay2Skipped(t *testing.T) {
	// Docker overlay2 diff layers belong to T-12 (CVE-2021-41091), not T-04,
	// regardless of whether the layer directory is 0700 or 0755.
	for _, dirMode := range []fs.FileMode{0o700, 0o755} {
		env := baseEnv(t).
			Mkdir("/var/lib/docker/overlay2/abc123/diff/opt", dirMode).
			Write("/var/lib/docker/overlay2/abc123/diff/opt/svcheck", setuid, fixture(t, "svcheck"))
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("overlay2 diff binary (dir mode %o) must be skipped by T-04: %s", dirMode, reason)
		}
	}
}

func TestPodmanLayerSUIDRootReported(t *testing.T) {
	// T-12 covers only Docker data-roots, so a SUID-root GTFOBins binary in a
	// Podman/containers-storage layer a non-root user can traverse was covered by
	// neither check. It must now be reported by T-04.
	env := baseEnv(t).
		Write("/var/lib/containers/storage/overlay/fnlayer/diff/usr/bin/find", setuid, "x")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/var/lib/containers/storage/overlay/fnlayer/diff/usr/bin/find") {
		t.Fatalf("SUID-root binary in a Podman layer missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "-> root") {
		t.Errorf("Podman-layer SUID-root binary should gain root: %q", reason)
	}
}

func TestPodmanLayerUnreachableIsQuiet(t *testing.T) {
	// Negative control: a 0700 parent in the Podman layer blocks traversal, so
	// Reach suppresses it - no false positive from no longer skipping Podman.
	env := baseEnv(t).
		Mkdir("/var/lib/containers/storage/overlay/fnlayer/diff/opt", 0o700).
		Write("/var/lib/containers/storage/overlay/fnlayer/diff/opt/find", setuid, "x")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("Podman-layer binary under a 0700 dir must be suppressed: %s", reason)
	}
}

func TestDockerLayerNonWorldExecSUIDReported(t *testing.T) {
	// T-12 reports only a world-exec SUID-root file from a Docker layer. A
	// user-owned setuid copy (UID != 0) is not covered by T-12, so T-04 must not
	// skip it: alice-owned copy of find in a Docker layer gains alice.
	env := baseEnv(t).
		WriteOwned("/var/lib/docker/overlay2/abc123/diff/srv/find", setuid, 1001, 1001, "x")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/var/lib/docker/overlay2/abc123/diff/srv/find") {
		t.Fatalf("user-owned SUID copy in a Docker layer missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "-> alice") {
		t.Errorf("alice-owned Docker-layer copy should gain alice: %q", reason)
	}
}

func TestMode4700RootCustomSUIDIsQuiet(t *testing.T) {
	// Only root can execute a 4700 root:root binary.
	const setuid4700 = fs.FileMode(0o4700) | fs.ModeSetuid
	env := baseEnv(t).Write("/opt/svcheck", setuid4700, fixture(t, "svcheck"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("4700 root:root custom SUID must be quiet: %s", reason)
	}
}

func TestMode4750AdminGroupCustomSUIDIsReported(t *testing.T) {
	// A 4750 root:sudo setuid binary hands root to a sudo member WITHOUT a
	// password, while sudo itself would demand one - so a member whose password is
	// locked or unknown still gets root this way. It must be reported (actor alice,
	// the lone non-root sudo member), with the evidence noting the no-password path.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nsudo:x:27:alice\n").
		WriteOwned("/opt/svcheck", setuid4750, 0, 27, fixture(t, "svcheck"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svcheck") {
		t.Fatalf("4750 root:sudo custom SUID finding missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "user alice -> root") {
		t.Errorf("expected actor 'user alice -> root', got: %q", reason)
	}
	if !strings.Contains(reason, "WITHOUT a password") {
		t.Errorf("evidence should note the no-password path for admin-group members: %q", reason)
	}
}

func TestMode4750AdminGroupOnlyRootMemberIsQuiet(t *testing.T) {
	// Negative control: a 4750 root:wheel binary whose wheel group has no member
	// other than root confers nothing - no non-root member can run it.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		Write("/etc/group", 0o644, "root:x:0:\nwheel:x:10:\n").
		WriteOwned("/opt/svcheck", setuid4750, 0, 10, fixture(t, "svcheck"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("4750 root:wheel with only root in wheel must be quiet: %s", reason)
	}
}

func TestMode4750AdminGroupUnreachableParentIsQuiet(t *testing.T) {
	// Negative control: the admin-group path still honours directory traversal. A
	// 0700 root:root parent dir blocks the sudo member, so nothing is reported.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nsudo:x:27:alice\n").
		Mkdir("/opt/private", 0o700).
		WriteOwned("/opt/private/svcheck", setuid4750, 0, 27, fixture(t, "svcheck"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("4750 root:sudo under a 0700 parent must be quiet: %s", reason)
	}
}

func TestMode4750RootGroupWithNonRootMemberReported(t *testing.T) {
	// A 4750 root:root setuid binary executable by group root (gid 0). A user with
	// supplementary gid 0 that is not uid 0 runs it and gains root. Reach drops
	// group-root members as admin; the local admin-group path must still report it.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		Write("/etc/group", 0o644, "root:x:0:alice\nalice:x:1001:\n").
		WriteOwned("/opt/svcheck", setuid4750, 0, 0, fixture(t, "svcheck"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svcheck") {
		t.Fatalf("4750 root:root with a non-root group-root member missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "user alice -> root") {
		t.Errorf("expected actor 'user alice -> root', got: %q", reason)
	}
}

func TestMode4750RootGroupOnlyRootMemberIsQuiet(t *testing.T) {
	// Negative control: a 4750 root:root binary whose group root has only root
	// (the stock case) must stay quiet - no non-root member can run it.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\n").
		WriteOwned("/opt/svcheck", setuid4750, 0, 0, fixture(t, "svcheck"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("stock 4750 root:root (group root = {root}) must be quiet: %s", reason)
	}
}

func TestMode4750UserPrivateGroupWithExtraMemberReported(t *testing.T) {
	// A 4750 fnb:fnb setuid binary (owner and group both the user-private group
	// fnb) with a second member fnc of group fnb. fnc runs it and gains fnb. The
	// old `perm.Group != victim` guard compared a group name with a user name and
	// wrongly dropped this; it must be reported with fnb as the gained identity.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		WithUsers(map[string]int{"root": 0, "fnb": 1101, "fnc": 1102}).
		Write("/etc/group", 0o644, "root:x:0:\nfnb:x:1101:fnc\nfnc:x:1102:\n").
		WriteOwned("/opt/find", setuid4750, 1101, 1101, "x") // GTFOBins name, fnb-owned
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/find") {
		t.Fatalf("4750 fnb:fnb with extra member fnc missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "-> fnb") {
		t.Errorf("expected gained identity fnb, got: %q", reason)
	}
}

func TestMode4750UserPrivateGroupNoExtraMemberIsQuiet(t *testing.T) {
	// Negative control: a 4750 fnb:fnb binary whose group fnb has only fnb confers
	// nothing to anyone but the owner, who already holds the identity.
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		WithUsers(map[string]int{"root": 0, "fnb": 1101}).
		Write("/etc/group", 0o644, "root:x:0:\nfnb:x:1101:\n").
		WriteOwned("/opt/find", setuid4750, 1101, 1101, "x") // GTFOBins name, fnb-owned, lone member
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("4750 fnb:fnb with only fnb in group fnb must be quiet: %s", reason)
	}
}

func TestMode4750NonAdminGroupReportsGroupActor(t *testing.T) {
	// A 4750 root:devs binary with non-admin member bob must name
	// "members of group devs -> root", not "any user on the system".
	const setuid4750 = fs.FileMode(0o4750) | fs.ModeSetuid
	env := baseEnv(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\nsudo:x:27:alice\ndevs:x:1003:bob\n").
		WriteOwned("/opt/svcheck", setuid4750, 0, 1003, fixture(t, "svcheck"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svcheck") {
		t.Fatalf("4750 root:devs custom SUID finding missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "members of group devs -> root") {
		t.Errorf("expected actor 'members of group devs -> root', got: %q", reason)
	}
	if strings.Contains(reason, "any user on the system") {
		t.Errorf("4750 root:devs must not report 'any user on the system': %q", reason)
	}
}
