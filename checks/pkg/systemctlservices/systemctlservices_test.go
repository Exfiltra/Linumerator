package systemctlservices

import (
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
