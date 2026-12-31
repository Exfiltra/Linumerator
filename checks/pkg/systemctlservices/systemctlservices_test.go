package systemctlservices

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func newEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "svc": 1003, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "svc": 1003, "bob": 1002}).
		Mkdir("/etc/systemd/system", 0o755).
		Mkdir("/opt", 0o755)
}

func unit(env *probetest.Env, name, body string) *probetest.Env {
	return env.Write("/etc/systemd/system/"+name, 0o644, body)
}

func TestCleanServicesPass(t *testing.T) {
	env := newEnv(t).Write("/opt/app", 0o755, "x")
	unit(env, "app.service", "[Service]\nExecStart=/opt/app --port 80\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root-owned 0755 ExecStart reported: %s", reason)
	}
}

func TestExecStartWithArguments(t *testing.T) {
	env := newEnv(t).Write("/opt/server", 0o777, "x")
	unit(env, "srv.service", "[Service]\nExecStart=/opt/server --port 80 --verbose\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/server") {
		t.Fatalf("ExecStart with arguments missed: %v %q", ex, reason)
	}
}

func TestExecStartDashPrefix(t *testing.T) {
	env := newEnv(t).Write("/opt/maybe", 0o777, "x")
	unit(env, "m.service", "[Service]\nExecStart=-/opt/maybe\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/maybe") {
		t.Fatalf("'-' prefix ExecStart missed: %v %q", ex, reason)
	}
}

func TestExecStartPreIsChecked(t *testing.T) {
	env := newEnv(t).Write("/opt/pre.sh", 0o777, "#!/bin/sh\n").Write("/opt/main", 0o755, "x")
	unit(env, "p.service", "[Service]\nExecStartPre=/opt/pre.sh\nExecStart=/opt/main\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/pre.sh") {
		t.Fatalf("ExecStartPre missed: %v %q", ex, reason)
	}
}

func TestInterpreterScriptIsChecked(t *testing.T) {
	env := newEnv(t).Write("/opt/run.sh", 0o777, "#!/bin/sh\n")
	unit(env, "i.service", "[Service]\nExecStart=/bin/sh /opt/run.sh --flag\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/run.sh") {
		t.Fatalf("interpreted script missed: %v %q", ex, reason)
	}
}

func TestGroupWritableExecIsReported(t *testing.T) {
	env := newEnv(t).WriteOwned("/opt/app", 0o775, 0, 1002, "x") // root:bob group-writable
	unit(env, "g.service", "[Service]\nExecStart=/opt/app\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "group bob") {
		t.Fatalf("group-writable ExecStart missed: %v %q", ex, reason)
	}
}

func TestCommentedUserLineDoesNotHideRootService(t *testing.T) {
	env := newEnv(t).Write("/opt/app", 0o777, "x")
	unit(env, "c.service", "[Service]\n#User=nobody\nExecStart=/opt/app\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "as root") {
		t.Fatalf("commented User= made a root service look unprivileged: %v %q", ex, reason)
	}
}

func TestUserToUserViaService(t *testing.T) {
	// A service running as svc executes a world-writable script: any user -> svc.
	env := newEnv(t).Write("/opt/svc.sh", 0o777, "#!/bin/sh\n")
	unit(env, "s.service", "[Service]\nUser=svc\nExecStart=/opt/svc.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> svc") {
		t.Fatalf("user-to-user service escalation missed: %v %q", ex, reason)
	}
}

func TestWorldWritableUnitFile(t *testing.T) {
	env := newEnv(t).Write("/opt/app", 0o755, "x")
	unit(env, "w.service", "[Service]\nExecStart=/opt/app\n").Chmod("/etc/systemd/system/w.service", 0o666)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "w.service") {
		t.Fatalf("world-writable unit file missed: %v %q", ex, reason)
	}
}

func TestDanglingSymlinkDoesNotStopTheWalk(t *testing.T) {
	// a.service is a dangling link; b.service after it must still be scanned.
	env := newEnv(t).Write("/opt/app", 0o777, "x")
	unit(env, "b.service", "[Service]\nExecStart=/opt/app\n")
	env.Symlink("/nonexistent/x", "/etc/systemd/system/a.service")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/app") {
		t.Fatalf("a dangling unit symlink hid later services: %v %q", ex, reason)
	}
}

func TestDropInOverridesUser(t *testing.T) {
	env := newEnv(t).Write("/opt/app", 0o777, "x")
	unit(env, "d.service", "[Service]\nExecStart=/opt/app\n")
	env.Mkdir("/etc/systemd/system/d.service.d", 0o755).
		Write("/etc/systemd/system/d.service.d/override.conf", 0o644, "[Service]\nUser=svc\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> svc") {
		t.Fatalf("drop-in User= override not applied: %v %q", ex, reason)
	}
}

func TestMaskedServiceIsNotAFinding(t *testing.T) {
	// A masked service is a symlink to /dev/null (mode 666, world-writable). It
	// runs nothing, so it must not be reported.
	env := newEnv(t)
	env.Mkdir("/dev", 0o755).Write("/dev/null", 0o666, "")
	env.Symlink("/dev/null", "/etc/systemd/system/masked.service")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a masked service (symlink to /dev/null) was reported: %s", reason)
	}
}

func TestWritableTimerUnitIsCritical(t *testing.T) {
	env := newEnv(t).Write("/etc/systemd/system/backup.timer", 0o666, "[Timer]\nOnCalendar=daily\nUnit=backup.service\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "backup.timer") || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("world-writable timer should be CRITICAL: %v %q", ex, reason)
	}
}

func TestReadOnlyTimerIsClean(t *testing.T) {
	env := newEnv(t).Write("/etc/systemd/system/backup.timer", 0o644, "[Timer]\nOnCalendar=daily\nUnit=backup.service\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root-owned 0644 timer must pass: %s", reason)
	}
}

// --- Issue 4 (2026-12-20 second pass): last User= wins; /etc overrides; writable drop-ins ---

func TestLastUserLineWins(t *testing.T) {
	// systemd applies the last User=; a drop-in changing it from svc to bob wins.
	env := newEnv(t).Write("/opt/run.sh", 0o777, "#!/bin/sh\n")
	unit(env, "x.service", "[Service]\nUser=svc\nExecStart=/opt/run.sh\n")
	env.Write("/etc/systemd/system/x.service.d/override.conf", 0o644, "[Service]\nUser=bob\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> bob") {
		t.Fatalf("last User= (bob) must win: %v %q", ex, reason)
	}
}

func TestUserRegexDoesNotCrossLines(t *testing.T) {
	// A bare "User=" must reset to root, not swallow the next line's ExecStart value.
	env := newEnv(t).Write("/opt/run.sh", 0o777, "#!/bin/sh\n")
	unit(env, "x.service", "[Service]\nUser=\nExecStart=/opt/run.sh\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("writable ExecStart must still be reported: %q", reason)
	}
	if !strings.Contains(reason, "-> root") || strings.Contains(reason, "ExecStart=") {
		t.Errorf("victim must be root, not a crossed-line value: %q", reason)
	}
}

func TestEtcDropInForVendorUnit(t *testing.T) {
	// A vendor unit in /usr/lib with an /etc drop-in that sets a writable ExecStart.
	env := newEnv(t).
		Mkdir("/usr/lib/systemd/system", 0o755).
		Write("/usr/lib/systemd/system/x.service", 0o644, "[Service]\nExecStart=/usr/bin/legit\n").
		Write("/usr/bin/legit", 0o755, "x").
		Write("/opt/run.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/systemd/system/x.service.d/o.conf", 0o644, "[Service]\nExecStart=\nExecStart=/opt/run.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/run.sh") {
		t.Fatalf("/etc drop-in of a /usr/lib vendor unit must be checked: %v %q", ex, reason)
	}
}

func TestWritableDropInReported(t *testing.T) {
	// A world-writable drop-in is as powerful as a writable unit file.
	env := newEnv(t).Write("/usr/bin/legit", 0o755, "x")
	unit(env, "x.service", "[Service]\nExecStart=/usr/bin/legit\n")
	env.Write("/etc/systemd/system/x.service.d/o.conf", 0o666, "[Service]\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "drop-in") {
		t.Fatalf("world-writable drop-in must be reported: %v %q", ex, reason)
	}
}

// --- Coverage item 1 (2026-12-20): writable directories for exec targets, units, drop-ins ---

func TestExecTargetInWritableDirReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/app", 0o777).
		Write("/opt/app/run.sh", 0o755, "#!/bin/sh\n") // file itself not writable
	unit(env, "x.service", "[Service]\nExecStart=/opt/app/run.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "directory /opt/app") {
		t.Fatalf("exec target in a world-writable dir must be reported: %v %q", ex, reason)
	}
}

func TestExecTargetInDirOwnedByAppUserReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/app", 0o755).
		Chown("/opt/app", 1003, 1003). // owned by svc
		Write("/opt/app/run.sh", 0o755, "#!/bin/sh\n")
	unit(env, "x.service", "[Service]\nExecStart=/opt/app/run.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "its owner svc") {
		t.Fatalf("exec target in a dir owned by a non-root account must be reported: %v %q", ex, reason)
	}
}

func TestExecTargetInVictimOwnedDirNotReported(t *testing.T) {
	// User=svc and the dir is owned by svc: svc replacing its own dir's file gains nothing.
	env := newEnv(t).
		Mkdir("/opt/app", 0o755).
		Chown("/opt/app", 1003, 1003).
		Write("/opt/app/run.sh", 0o755, "#!/bin/sh\n")
	unit(env, "x.service", "[Service]\nUser=svc\nExecStart=/opt/app/run.sh\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("victim-owned dir is not an escalation for the victim: %s", reason)
	}
}

func TestExecTargetInStickyRootDirNotReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/srv/sticky", os.ModeSticky|0o777).
		Write("/srv/sticky/run.sh", 0o755, "#!/bin/sh\n")
	unit(env, "x.service", "[Service]\nExecStart=/srv/sticky/run.sh\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("sticky root-owned dir protects its files: %s", reason)
	}
}

func TestWritableFileSuppressesDirFinding(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/app", 0o777).
		Write("/opt/app/run.sh", 0o666, "#!/bin/sh\n") // file itself writable
	unit(env, "x.service", "[Service]\nExecStart=/opt/app/run.sh\n")
	_, reason := scan(env.Target())
	if !strings.Contains(reason, "/opt/app/run.sh") {
		t.Fatalf("writable script must be reported: %s", reason)
	}
	if strings.Contains(reason, "directory /opt/app") {
		t.Errorf("parent-dir finding must not duplicate the file finding: %s", reason)
	}
}

func TestWritableDropInDirReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc/systemd/system/x.service.d", 0o777).
		Write("/usr/bin/legit", 0o755, "x")
	unit(env, "x.service", "[Service]\nExecStart=/usr/bin/legit\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "drop-in directory for x.service") {
		t.Fatalf("world-writable drop-in dir must be reported: %v %q", ex, reason)
	}
}

// buildMinimalELFWithRunpath constructs a valid 64-bit little-endian ELF image
// containing .shstrtab, .dynstr and .dynamic sections with the given DT_RUNPATH
// (or DT_RPATH when useRpath is true) so debug/elf parses it identically to a
// gcc-compiled binary.
func buildMinimalELFWithRunpath(rpath string, useRpath bool) string {
	tag := elf.DT_RUNPATH
	if useRpath {
		tag = elf.DT_RPATH
	}
	// DT_NEEDED libc.so.6 makes this an ordinary dynamic binary: ld.so only
	// searches RPATH/RUNPATH when it has a library to load.
	return buildMinimalELFWithDyn([]dynEntry{{elf.DT_NEEDED, "libc.so.6"}, {tag, rpath}})
}

type dynEntry struct {
	tag elf.DynTag
	str string
}

// buildMinimalELFWithDyn is buildMinimalELFWithRunpath for several string-valued
// dynamic entries (e.g. both DT_RPATH and DT_RUNPATH in one binary).
func buildMinimalELFWithDyn(entries []dynEntry) string {
	shstrtab := []byte("\x00.shstrtab\x00.dynstr\x00.dynamic\x00")
	// offsets in shstrtab: 1=".shstrtab", 11=".dynstr", 19=".dynamic"
	dynstr := []byte{0}
	dyn := make([]byte, 16*(len(entries)+1)) // entries + DT_NULL
	for i, e := range entries {
		binary.LittleEndian.PutUint64(dyn[16*i:], uint64(e.tag))
		binary.LittleEndian.PutUint64(dyn[16*i+8:], uint64(len(dynstr)))
		dynstr = append(dynstr, append([]byte(e.str), 0)...)
	}

	const ehdrSize = 64
	shstrOff := ehdrSize
	dynstrOff := align8(shstrOff + len(shstrtab))
	dynOff := align8(dynstrOff + len(dynstr))
	shoff := align8(dynOff + len(dyn))
	const shentSize = 64
	const shnum = 4 // null, .shstrtab, .dynstr, .dynamic

	buf := make([]byte, shoff+shnum*shentSize)
	// ELF header
	copy(buf[0:4], "\x7fELF")
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[40:48], uint64(shoff))
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], shentSize)
	binary.LittleEndian.PutUint16(buf[60:62], shnum)
	binary.LittleEndian.PutUint16(buf[62:64], 1) // e_shstrndx = 1

	copy(buf[shstrOff:], shstrtab)
	copy(buf[dynstrOff:], dynstr)
	copy(buf[dynOff:], dyn)

	putShdr := func(idx int, name, typ uint32, off, size int, link, entsize uint32) {
		s := buf[shoff+idx*shentSize:]
		binary.LittleEndian.PutUint32(s[0:4], name)
		binary.LittleEndian.PutUint32(s[4:8], typ)
		binary.LittleEndian.PutUint64(s[24:32], uint64(off))
		binary.LittleEndian.PutUint64(s[32:40], uint64(size))
		binary.LittleEndian.PutUint32(s[40:44], link)
		binary.LittleEndian.PutUint64(s[56:64], uint64(entsize))
	}
	putShdr(1, 1, uint32(elf.SHT_STRTAB), shstrOff, len(shstrtab), 0, 0)
	putShdr(2, 11, uint32(elf.SHT_STRTAB), dynstrOff, len(dynstr), 0, 0)
	putShdr(3, 19, uint32(elf.SHT_DYNAMIC), dynOff, len(dyn), 2, 16)

	return string(buf)
}

func align8(n int) int { return (n + 7) &^ 7 }

func TestExecStartELFWithWritableOriginRunpathIsCritical(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithRunpath("$ORIGIN/lib", false))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd --daemon\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/opt/vendor/lib") || !strings.Contains(reason, "RPATH/RUNPATH") {
		t.Fatalf("writable $ORIGIN/lib RUNPATH on root systemd binary must be CRITICAL: %v %s", ex, reason)
	}
}

func TestExecStartELFWithMissingRpathUnderWritableTmpReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/tmp", os.ModeSticky|0o777).
		Mkdir("/opt/vendor", 0o755).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithRunpath("/tmp/ci-build-99/lib", true))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/tmp/ci-build-99/lib") {
		t.Fatalf("missing RPATH dir under world-writable /tmp must be CRITICAL: %v %s", ex, reason)
	}
}

func TestExecStartELFWithSafeRootOwnedRunpathIsClean(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o755).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithRunpath("$ORIGIN/lib", false))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0755 root:root RUNPATH dir must be clean: %s", reason)
	}
}

func TestRpathIgnoredWhenRunpathPresent(t *testing.T) {
	// ld.so uses DT_RUNPATH alone when both tags are present, so a writable
	// directory named only in DT_RPATH is never searched.
	env := newEnv(t).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/rpathlib", 0o777).
		Mkdir("/opt/vendor/lib", 0o755).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithDyn([]dynEntry{
			{elf.DT_NEEDED, "libc.so.6"},
			{elf.DT_RPATH, "/opt/vendor/rpathlib"},
			{elf.DT_RUNPATH, "/opt/vendor/lib"},
		}))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("DT_RPATH directory must be ignored when DT_RUNPATH is present: %s", reason)
	}
}

func TestRunpathWithUnexpandedTokenSkipped(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/$LIB", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithRunpath("/opt/vendor/$LIB", false))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a $LIB entry is expanded by ld.so, not literally, so it must not be reported: %s", reason)
	}
}

func TestOriginExpandsFromSymlinkTarget(t *testing.T) {
	// ExecStart=/usr/bin/agentd -> /opt/vendor/bin/agentd with RUNPATH $ORIGIN/../lib.
	// ld.so searches /opt/vendor/lib (the target's origin), not /usr/lib.
	env := newEnv(t).
		Mkdir("/opt/vendor/bin", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Mkdir("/usr/lib", 0o755).
		Write("/opt/vendor/bin/agentd", 0o755, buildMinimalELFWithRunpath("$ORIGIN/../lib", false))
	env.Symlink(env.Path("/opt/vendor/bin/agentd"), "/usr/bin/agentd")
	unit(env, "vendor.service", "[Service]\nExecStart=/usr/bin/agentd\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/vendor/lib") {
		t.Fatalf("$ORIGIN must expand from the symlink target's directory: %v %s", ex, reason)
	}
}

// --- S-05a: an ELF with no DT_NEEDED entries loads no library through its RUNPATH.

func TestZeroNeededRunpathNotReported(t *testing.T) {
	// gcc -nostdlib -pie -Wl,--enable-new-dtags,-rpath,...: RUNPATH, no NEEDED.
	// LD_DEBUG=libs shows ld.so searches nothing (even for an LD_PRELOAD's deps).
	env := newEnv(t).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithDyn([]dynEntry{{elf.DT_RUNPATH, "/opt/vendor/lib"}}))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("RUNPATH of a binary with no DT_NEEDED is never searched: %s", reason)
	}
}

func TestZeroNeededRpathWithoutPreloadNotReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithDyn([]dynEntry{{elf.DT_RPATH, "/opt/vendor/lib"}}))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("RPATH of a binary with no DT_NEEDED and no preload is never searched: %s", reason)
	}
}

func TestZeroNeededRpathWithPreloadReported(t *testing.T) {
	// The executable's DT_RPATH is searched for a preloaded library's own
	// dependencies (LD_DEBUG: "find library=libc.so.6 ... RPATH from file").
	env := newEnv(t).
		Mkdir("/etc", 0o755).
		Write("/etc/ld.so.preload", 0o644, "/usr/lib/libhook.so\n").
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithDyn([]dynEntry{{elf.DT_RPATH, "/opt/vendor/lib"}}))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/vendor/lib") || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("DT_RPATH serves preloaded libraries' dependencies, so it must be reported: %v %s", ex, reason)
	}
}

func TestZeroNeededRpathWithCommentOnlyPreloadNotReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc", 0o755).
		Write("/etc/ld.so.preload", 0o644, "#/usr/lib/libhook.so\n\n").
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithDyn([]dynEntry{{elf.DT_RPATH, "/opt/vendor/lib"}}))
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("an empty ld.so.preload loads nothing: %s", reason)
	}
}

// --- S-05b: DynamicUser= and Exec prefixes, gated on the host systemd version.

// withSystemd makes the sandbox report systemd version v the way the host does:
// v >= 231 through libsystemd-shared-<v>.so, older through systemctl --version.
func withSystemd(env *probetest.Env, v string) *probetest.Env {
	if v >= "231" {
		return env.Mkdir("/usr/lib/systemd", 0o755).Write("/usr/lib/systemd/libsystemd-shared-"+v+".so", 0o644, "x")
	}
	return env.WithCommands(map[string]string{"systemctl": "systemd " + v + "\n+PAM +AUDIT\n"})
}

func TestDynamicUserIsUnprivilegedOnModernSystemd(t *testing.T) {
	env := withSystemd(newEnv(t), "256").Write("/opt/app.sh", 0o777, "x")
	unit(env, "dyn.service", "[Service]\nDynamicUser=yes\nExecStart=/opt/app.sh\n")
	ex, reason := scan(env.Target())
	if !ex || strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "-> dyn") || !strings.Contains(reason, "DynamicUser") {
		t.Fatalf("DynamicUser=yes on systemd >= 232 runs as a dynamic non-root user (HIGH): %v %s", ex, reason)
	}
}

func TestDynamicUserIsRootOnOldSystemd(t *testing.T) {
	// systemd 229 logs "Unknown lvalue 'DynamicUser'" and runs the unit as uid 0.
	env := withSystemd(newEnv(t), "229").Write("/opt/app.sh", 0o777, "x")
	unit(env, "dyn.service", "[Service]\nDynamicUser=yes\nExecStart=/opt/app.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Fatalf("DynamicUser= is ignored before systemd 232, so the unit runs as root: %v %s", ex, reason)
	}
}

func TestDynamicUserIsRootWhenVersionUnknown(t *testing.T) {
	env := newEnv(t).Write("/opt/app.sh", 0o777, "x")
	unit(env, "dyn.service", "[Service]\nDynamicUser=yes\nExecStart=/opt/app.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("unknown systemd version must keep root for DynamicUser=: %v %s", ex, reason)
	}
}

func TestDynamicUserTemplateNameAndDropInReset(t *testing.T) {
	env := withSystemd(newEnv(t), "256").Write("/opt/app.sh", 0o777, "x")
	unit(env, "worker@.service", "[Service]\nDynamicUser=yes\nExecStart=/opt/app.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> worker") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("dynamic user name is the unit prefix before '@': %v %s", ex, reason)
	}
	env.Mkdir("/etc/systemd/system/worker@.service.d", 0o755).
		Write("/etc/systemd/system/worker@.service.d/off.conf", 0o644, "[Service]\nDynamicUser=no\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("a later DynamicUser=no restores root: %v %s", ex, reason)
	}
}

func TestDynamicUserWithUserKeepsUser(t *testing.T) {
	env := withSystemd(newEnv(t), "256").Write("/opt/app.sh", 0o777, "x")
	unit(env, "dyn.service", "[Service]\nDynamicUser=yes\nUser=svc\nExecStart=/opt/app.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> svc") {
		t.Fatalf("DynamicUser=yes with User=svc runs as svc: %v %s", ex, reason)
	}
}

func TestPlusPrefixRunsAsRoot(t *testing.T) {
	env := withSystemd(newEnv(t), "256").Write("/opt/pre.sh", 0o777, "x")
	unit(env, "app.service", "[Service]\nUser=svc\nExecStartPre=+/opt/pre.sh\nExecStart=/bin/true\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Fatalf("'+' runs the command with full privileges, ignoring User=: %v %s", ex, reason)
	}
}

func TestPlusPrefixOverridesDynamicUser(t *testing.T) {
	env := withSystemd(newEnv(t), "256").Write("/opt/pre.sh", 0o777, "x")
	unit(env, "dyn.service", "[Service]\nDynamicUser=yes\nExecStartPre=+/opt/pre.sh\nExecStart=/bin/true\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("'+' runs as root even with DynamicUser=yes: %v %s", ex, reason)
	}
}

func TestPlusPrefixIgnoredOnOldSystemd(t *testing.T) {
	// systemd 229: "Executable path is not absolute, ignoring: +/opt/pre.sh".
	env := withSystemd(newEnv(t), "229").Write("/opt/pre.sh", 0o777, "x")
	unit(env, "app.service", "[Service]\nUser=svc\nExecStartPre=+/opt/pre.sh\nExecStart=/bin/true\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("systemd < 231 never runs a '+' line: %s", reason)
	}
}

func TestBangPrefixesAndColon(t *testing.T) {
	env := withSystemd(newEnv(t), "256").
		Write("/opt/bang.sh", 0o777, "x").
		Write("/opt/bangbang.sh", 0o777, "x")
	unit(env, "app.service", "[Service]\nUser=svc\nExecStartPre=!/opt/bang.sh\nExecStartPre=!!/opt/bangbang.sh\nExecStart=/bin/true\n")
	_, reason := scan(env.Target())
	if !strings.Contains(reason, "/opt/bang.sh") || !strings.Contains(reason, "-> root") {
		t.Fatalf("'!' skips User= credentials, so the command runs as root: %s", reason)
	}
	if !strings.Contains(reason, "/opt/bangbang.sh") || !strings.Contains(reason, "-> svc") {
		t.Fatalf("'!!' is a no-op with ambient capabilities, so it runs as User=: %s", reason)
	}

	old := withSystemd(newEnv(t), "229").
		Write("/opt/bang.sh", 0o777, "x").
		Write("/opt/colon.sh", 0o777, "x")
	unit(old, "app.service", "[Service]\nExecStartPre=!/opt/bang.sh\nExecStartPre=:/opt/colon.sh\nExecStart=/bin/true\n")
	if ex, reason := scan(old.Target()); ex {
		t.Fatalf("systemd 229 ignores '!' and ':' lines: %s", reason)
	}
}

func TestPermissionsStartOnlyRunsPreAsRoot(t *testing.T) {
	env := newEnv(t).Write("/opt/pre.sh", 0o777, "x").Write("/opt/main.sh", 0o777, "x")
	unit(env, "app.service", "[Service]\nUser=svc\nPermissionsStartOnly=true\nExecStartPre=/opt/pre.sh\nExecStart=/opt/main.sh\n")
	_, reason := scan(env.Target())
	pre := reason[strings.Index(reason, "/opt/pre.sh"):]
	if !strings.Contains(reason, "/opt/pre.sh") || !strings.Contains(pre, "-> root") {
		t.Fatalf("PermissionsStartOnly=true runs ExecStartPre as root: %s", reason)
	}
	main := reason[strings.Index(reason, "/opt/main.sh"):]
	if i := strings.Index(main, "/opt/pre.sh"); i >= 0 {
		main = main[:i]
	}
	if !strings.Contains(main, "-> svc") {
		t.Fatalf("PermissionsStartOnly does not affect ExecStart: %s", reason)
	}
}

func TestAtPrefixSkipsArgv0(t *testing.T) {
	// ExecStart=@/bin/sh /bin/sh /opt/job.sh: "/bin/sh" (second word) is argv[0].
	env := newEnv(t).Mkdir("/bin", 0o755).Write("/bin/sh", 0o755, "x").Write("/opt/job.sh", 0o777, "x")
	unit(env, "job.service", "[Service]\nExecStart=@/bin/sh /bin/sh /opt/job.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/job.sh") {
		t.Fatalf("the interpreted script after the '@' argv[0] word must be checked: %v %s", ex, reason)
	}
}

func TestScannerRelativeTargetsIgnored(t *testing.T) {
	// /dev/fd/3 or /dev/stdin would be resolved in the scanner's own process
	// (verified live: its report log, owned by the scanning user).
	env := newEnv(t).
		Mkdir("/dev/fd", 0o755).Write("/dev/fd/3", 0o666, "x").Write("/dev/stdin", 0o666, "x").
		Mkdir("/proc/self", 0o755).Write("/proc/self/fd", 0o666, "x")
	unit(env, "a.service", "[Service]\nExecStart=/bin/bash /dev/fd/3\n")
	unit(env, "b.service", "[Service]\nExecStart=/bin/sh /dev/stdin\n")
	unit(env, "c.service", "[Service]\nExecStart=/proc/self/fd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("scanner-relative paths must not be stat'd: %s", reason)
	}
}

// --- H-10: one writable path reached through several units.

func TestSharedWritablePathKeepsRootVictimAndNamesAllUnits(t *testing.T) {
	env := newEnv(t).Write("/opt/tool", 0o777, "x")
	unit(env, "a-svc.service", "[Service]\nUser=svc\nExecStart=/opt/tool\n")
	unit(env, "b-root.service", "[Service]\nExecStart=/opt/tool\n")
	unit(env, "c-root.service", "[Service]\nExecStart=/opt/tool --other\n")
	ex, reason := scan(env.Target())
	if !ex || strings.Count(reason, "/opt/tool is writable") != 1 {
		t.Fatalf("one finding per writable path: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Fatalf("the root victim must survive deduplication: %s", reason)
	}
	if !strings.Contains(reason, "a-svc.service as svc") || !strings.Contains(reason, "c-root.service as root") {
		t.Fatalf("the other units reaching the path must be named: %s", reason)
	}
}

func TestSharedRunpathDirNamesBothUnits(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/vendor/bin", 0o755).
		Mkdir("/opt/vendor/real", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/bin/agentd", 0o755, buildMinimalELFWithRunpath("$ORIGIN/../lib", false)).
		Write("/opt/vendor/real/agentd", 0o755, buildMinimalELFWithRunpath("$ORIGIN/../lib", false))
	env.Symlink(env.Path("/opt/vendor/real/agentd"), "/usr/local/bin/agentd")
	unit(env, "one.service", "[Service]\nExecStart=/opt/vendor/bin/agentd\n")
	unit(env, "two.service", "[Service]\nExecStart=/usr/local/bin/agentd\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "one.service") || !strings.Contains(reason, "two.service") {
		t.Fatalf("a RUNPATH dir shared by two units must name both: %v %s", ex, reason)
	}
}

// --- Round 2: preload comments, bare-name preloads, unit LD_PRELOAD, Exec resets.

func zeroNeededVendor(t *testing.T, tag elf.DynTag) *probetest.Env {
	return newEnv(t).
		Mkdir("/etc", 0o755).
		Mkdir("/opt/vendor", 0o755).
		Mkdir("/opt/vendor/lib", 0o777).
		Write("/opt/vendor/agentd", 0o755, buildMinimalELFWithDyn([]dynEntry{{tag, "/opt/vendor/lib"}}))
}

func TestPreloadCommentToEndOfLineIgnored(t *testing.T) {
	// glibc rtld blanks from '#' to the end of the line (live: no lookup at all).
	env := zeroNeededVendor(t, elf.DT_RPATH).
		Write("/etc/ld.so.preload", 0o644, "# /usr/lib/libhook.so  (disabled)\n")
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a commented-out ld.so.preload line preloads nothing: %s", reason)
	}
}

func TestBareNamePreloadFileUsesRunpath(t *testing.T) {
	// live: "find library=libvalpre.so ... (RUNPATH from file nnrun)".
	env := zeroNeededVendor(t, elf.DT_RUNPATH).Write("/etc/ld.so.preload", 0o644, "libhook.so\n")
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/vendor/lib") {
		t.Fatalf("a bare-name preload is searched through RUNPATH: %v %s", ex, reason)
	}
}

func TestPathPreloadFileDoesNotUseRunpath(t *testing.T) {
	// live: with "/path/libvalpre.so" its libc.so.6 dependency never searched RUNPATH.
	env := zeroNeededVendor(t, elf.DT_RUNPATH).Write("/etc/ld.so.preload", 0o644, "/usr/lib/libhook.so\n")
	unit(env, "vendor.service", "[Service]\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("RUNPATH does not serve a path preload's dependencies: %s", reason)
	}
}

func TestUnitEnvironmentBareLDPreloadUsesRunpath(t *testing.T) {
	env := zeroNeededVendor(t, elf.DT_RUNPATH)
	unit(env, "vendor.service", "[Service]\nEnvironment=\"LD_PRELOAD=libhook.so\" FOO=1\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/vendor/lib") {
		t.Fatalf("Environment=LD_PRELOAD=<bare name> is searched through RUNPATH: %v %s", ex, reason)
	}
}

func TestUnitEnvironmentFileLDPreloadUsesRpath(t *testing.T) {
	env := zeroNeededVendor(t, elf.DT_RPATH).
		Mkdir("/etc/default", 0o755).
		Write("/etc/default/vendor", 0o644, "# vendor env\nLD_PRELOAD=\"/usr/lib/libhook.so\"\n")
	unit(env, "vendor.service", "[Service]\nEnvironmentFile=-/etc/default/vendor\nExecStart=/opt/vendor/agentd\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/vendor/lib") {
		t.Fatalf("an EnvironmentFile= LD_PRELOAD makes the RPATH serve its dependencies: %v %s", ex, reason)
	}
}

func TestUnitEnvironmentResetClearsLDPreload(t *testing.T) {
	env := zeroNeededVendor(t, elf.DT_RUNPATH)
	unit(env, "vendor.service", "[Service]\nEnvironment=LD_PRELOAD=libhook.so\nExecStart=/opt/vendor/agentd\n")
	env.Mkdir("/etc/systemd/system/vendor.service.d", 0o755).
		Write("/etc/systemd/system/vendor.service.d/o.conf", 0o644, "[Service]\nEnvironment=\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("an empty Environment= drops the earlier LD_PRELOAD: %s", reason)
	}
}

func TestExecStartResetInDropIn(t *testing.T) {
	env := newEnv(t).Write("/opt/old.sh", 0o777, "x").Write("/opt/new", 0o755, "x")
	unit(env, "r.service", "[Service]\nExecStart=/opt/old.sh\n")
	env.Mkdir("/etc/systemd/system/r.service.d", 0o755).
		Write("/etc/systemd/system/r.service.d/o.conf", 0o644, "[Service]\nExecStart=\nExecStart=/opt/new\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("an ExecStart cleared by a drop-in is never run: %s", reason)
	}
	env.Chmod("/opt/new", 0o777)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/new") {
		t.Fatalf("the replacement ExecStart must still be checked: %v %s", ex, reason)
	}
}

func TestExecResetClearsOnlyItsKey(t *testing.T) {
	env := newEnv(t).Write("/opt/stop.sh", 0o777, "x").Write("/opt/pre.sh", 0o777, "x")
	unit(env, "r.service", "[Service]\nExecStartPre=/opt/pre.sh\nExecStopPost=/opt/stop.sh\nExecStart=/bin/true\n")
	env.Mkdir("/etc/systemd/system/r.service.d", 0o755).
		Write("/etc/systemd/system/r.service.d/o.conf", 0o644, "[Service]\nExecStopPost=\n")
	_, reason := scan(env.Target())
	if strings.Contains(reason, "/opt/stop.sh") || !strings.Contains(reason, "/opt/pre.sh") {
		t.Fatalf("ExecStopPost= clears ExecStopPost only: %s", reason)
	}
}

func TestExecResetFollowsDropInOrder(t *testing.T) {
	// Drop-ins apply in file-name order across directories: 10-reset.conf clears,
	// then 20-add.conf adds a writable command, which therefore runs.
	env := newEnv(t).Write("/opt/old.sh", 0o777, "x").Write("/opt/added.sh", 0o777, "x").
		Mkdir("/usr/lib/systemd/system/r.service.d", 0o755).
		Mkdir("/etc/systemd/system/r.service.d", 0o755)
	unit(env, "r.service", "[Service]\nExecStart=/opt/old.sh\n")
	env.Write("/usr/lib/systemd/system/r.service.d/20-add.conf", 0o644, "[Service]\nExecStartPre=/opt/added.sh\n").
		Write("/etc/systemd/system/r.service.d/10-reset.conf", 0o644, "[Service]\nExecStart=\nExecStartPre=\nExecStart=/bin/true\n")
	_, reason := scan(env.Target())
	if strings.Contains(reason, "/opt/old.sh") || !strings.Contains(reason, "/opt/added.sh") {
		t.Fatalf("10-reset.conf must apply before 20-add.conf: %s", reason)
	}
	// A same-named /etc drop-in masks the /usr/lib one: its reset is never applied.
	env.Write("/usr/lib/systemd/system/r.service.d/10-reset.conf", 0o644, "[Service]\nExecStart=\nExecStart=/bin/true\n").
		Write("/etc/systemd/system/r.service.d/10-reset.conf", 0o644, "[Service]\n")
	if _, reason := scan(env.Target()); !strings.Contains(reason, "/opt/old.sh") {
		t.Fatalf("a masked drop-in's ExecStart= reset must not apply: %s", reason)
	}
}

func TestDynamicUserInvalidPrefixGetsGenericLabel(t *testing.T) {
	// live: val_revR2.c.service ran as _due80e3eeca1ffe1b1, not "val_revR2.c".
	env := withSystemd(newEnv(t), "256").Write("/opt/app.sh", 0o777, "x")
	unit(env, "val.c.service", "[Service]\nDynamicUser=yes\nExecStart=/opt/app.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> _du<hash>") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("an invalid unit prefix gets systemd's hashed _du name: %v %s", ex, reason)
	}
}

// --- Cluster 4: Python interpreter library-path hijack via ExecStart ---

func TestServicePythonWritableStdlibModule(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/j.py", 0o644, "import ftplib\n")
	unit(env, "py.service", "[Service]\nExecStart=/usr/bin/python2.7 /opt/j.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("service python stdlib hijack missed: %v %q", ex, reason)
	}
}

func TestServicePythonUserEscalation(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable\n").
		Write("/opt/j.py", 0o644, "import ftplib\n")
	unit(env, "py.service", "[Service]\nUser=svc\nExecStart=/usr/bin/python2.7 /opt/j.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> svc") {
		t.Fatalf("service python hijack to svc missed: %v %q", ex, reason)
	}
}

func TestServicePythonFrozenModuleQuietOn312(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o666, "# frozen on 3.12, writable but inert\n")
	unit(env, "py.service", "[Service]\nExecStart=/usr/bin/python3.12 /opt/j.py\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "/usr/lib/python3.12/os.py") {
		t.Fatalf("frozen os.py on 3.12 must not be reported: %q", reason)
	}
}

func TestServicePythonDirectShebangPy27(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o755, "#!/usr/bin/python2.7\nimport ftplib\n")
	unit(env, "py.service", "[Service]\nExecStart=/opt/app/job.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("service direct python2.7 shebang missed writable ftplib.py: %v %q", ex, reason)
	}
}

func TestServicePythonEnvShebangPy3AndFrozenQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o666, "# frozen on 3.12, writable but inert\n").
		Write("/usr/lib/python3.12/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o755, "#!/usr/bin/env python3\nimport ftplib\n")
	env.Symlink(env.Path("/usr/bin/python3.12"), "/usr/bin/python3")
	unit(env, "py.service", "[Service]\nExecStart=/opt/app/job.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python3.12/ftplib.py") {
		t.Fatalf("service env python3 shebang missed writable ftplib.py: %v %q", ex, reason)
	}
	if strings.Contains(reason, "/usr/lib/python3.12/os.py") {
		t.Fatalf("frozen os.py on 3.12 via shebang must not be reported: %q", reason)
	}
}

func TestServiceNonPythonShebangQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o666, "# writable\n").
		Write("/opt/app/run.sh", 0o755, "#!/bin/sh\necho hi\n")
	unit(env, "sh.service", "[Service]\nExecStart=/opt/app/run.sh\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("non-python shebang script must not trigger python findings: %s", reason)
	}
}
