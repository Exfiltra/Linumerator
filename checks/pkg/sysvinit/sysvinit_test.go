package sysvinit

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

func newEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001}).
		WithGroups(map[string]int{"root": 0, "bob": 1001, "staff": 50})
}

func TestCleanInitdQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/apparmor", 0o755, "#!/bin/sh\ntrue\n").
		Write("/etc/inetd.conf", 0o644, "# disabled\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("stock root:root init scripts must be quiet: %s", reason)
	}
}

func TestWorldWritableInitScript(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/myservice", 0o777, "#!/bin/sh\ntrue\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("a world-writable init script must be reported: %s", reason)
	}
	for _, want := range []string{"/etc/init.d/myservice", "any user on the system", "when the service is started", "not at boot", "CRITICAL"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestNonExecutableInitScriptIgnored(t *testing.T) {
	// A writable but non-executable init script is never run (systemd ExecStart and
	// `service x start` both need +x), so its write bits are moot.
	env := newEnv(t).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/notes", 0o666, "just notes, not a script\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a non-executable init file must be ignored: %s", reason)
	}
}

func TestRcLocalLeftToT11(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/rc.local", 0o777, "#!/bin/sh\ntrue\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("rc.local is reported by T-11, not here: %s", reason)
	}
}

func TestWritableXinetdDropIn(t *testing.T) {
	env := stockXinetd(t, 0o755).
		WriteOwned("/etc/xinetd.d/telnet", 0o666, 0, 0,
			"service telnet\n{\n user = root\n server = /usr/sbin/in.telnetd\n}\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("a world-writable xinetd service file must be reported: %s", reason)
	}
	if !strings.Contains(reason, "/etc/xinetd.d/telnet") || !strings.Contains(reason, "as root") {
		t.Errorf("expected a root xinetd finding: %s", reason)
	}
	// No xinetd process in the sandbox: the configuration is inert.
	if !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "inert while no xinetd") {
		t.Errorf("with no xinetd running the finding must be LOW and inert: %s", reason)
	}
}

func TestWritableXinetdDirectory(t *testing.T) {
	env := stockXinetd(t, 0o777)
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("a world-writable xinetd.d directory must be reported: %s", reason)
	}
	if !strings.Contains(reason, "/etc/xinetd.d") || !strings.Contains(reason, "new xinetd service") {
		t.Errorf("unexpected reason: %s", reason)
	}
}

func TestWritableInetdConf(t *testing.T) {
	env := newEnv(t).Write("/etc/inetd.conf", 0o666,
		"telnet stream tcp nowait root /usr/sbin/in.telnetd in.telnetd\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/etc/inetd.conf") {
		t.Fatalf("a world-writable inetd.conf must be reported: %v %q", ex, reason)
	}
}

func proc(e *probetest.Env, pid, comm string) *probetest.Env {
	return e.Write("/proc/"+pid+"/comm", 0o444, comm+"\n")
}

func TestInitScriptEnabledAtBoot(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/myservice", 0o777, "#!/bin/sh\ntrue\n").
		Symlink("../init.d/myservice", "/etc/rc2.d/S20myservice")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "at boot (S-link") || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("an S-linked writable init script runs at boot: %v %s", ex, reason)
	}
}

// systemd-sysv-generator skips a script that has a native unit of the same name.
func TestInitScriptShadowedByNativeUnitIsLow(t *testing.T) {
	env := newEnv(t).
		Mkdir("/run/systemd/system", 0o755).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/ssh", 0o777, "#!/bin/sh\ntrue\n").
		Write("/lib/systemd/system/ssh.service", 0o644, "[Service]\nExecStart=/usr/sbin/sshd -D\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "native unit /lib/systemd/system/ssh.service") {
		t.Fatalf("a writable init script shadowed by a native unit must be LOW: %v %s", ex, reason)
	}
}

// Without systemd (no /run/systemd/system) a same-named unit file is irrelevant.
func TestInitScriptNativeUnitIgnoredWithoutSystemd(t *testing.T) {
	env := newEnv(t).
		Mkdir("/etc/init.d", 0o755).
		Write("/etc/init.d/ssh", 0o777, "#!/bin/sh\ntrue\n").
		Write("/lib/systemd/system/ssh.service", 0o644, "[Service]\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("on a non-systemd host the init script is the service: %v %s", ex, reason)
	}
}

func TestWritableXinetdDropInWithRunningXinetdIsCritical(t *testing.T) {
	env := stockXinetd(t, 0o755).
		WriteOwned("/etc/xinetd.d/telnet", 0o666, 0, 0, "service telnet\n{\n user = root\n server = /usr/sbin/in.telnetd\n}\n")
	proc(env, "500", "xinetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "after the next xinetd reload") {
		t.Fatalf("with xinetd running a writable root service is CRITICAL after reload: %v %s", ex, reason)
	}
}

// xinetd's includedir skips names containing a dot or ending in a tilde.
func TestXinetdIgnoredFileNamesSkipped(t *testing.T) {
	env := stockXinetd(t, 0o755).
		WriteOwned("/etc/xinetd.d/telnet.rpmsave", 0o666, 0, 0, "service telnet\n{\n user = root\n}\n").
		WriteOwned("/etc/xinetd.d/telnet~", 0o666, 0, 0, "service telnet\n{\n user = root\n}\n")
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("files xinetd never reads must not be reported: %s", reason)
	}
}

func TestXinetdUserSubstringNotRoot(t *testing.T) {
	env := stockXinetd(t, 0o755).
		WriteOwned("/etc/xinetd.d/svc", 0o666, 0, 0, "service svc\n{\n user = rootless\n server = /bin/true\n}\n")
	proc(env, "500", "xinetd")
	ex, reason := scan(env.Target())
	if !ex || strings.Contains(reason, "root xinetd service") {
		t.Fatalf("user = rootless is not root: %v %s", ex, reason)
	}
}

func TestWritableInetdConfWithRunningInetdIsCritical(t *testing.T) {
	env := newEnv(t).Write("/etc/inetd.conf", 0o666, "telnet stream tcp nowait root /usr/sbin/in.telnetd in.telnetd\n")
	proc(env, "501", "inetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || strings.Contains(reason, "inert") {
		t.Fatalf("with inetd running a writable inetd.conf is CRITICAL: %v %s", ex, reason)
	}
}

func TestReadOnlyXinetdConfigWithWritableServerBinaryReported(t *testing.T) {
	env := stockXinetd(t, 0o755).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/opt/svc/handler.sh") || !strings.Contains(reason, "on incoming connection") {
		t.Fatalf("0644 xinetd config running a 0777 server binary must be CRITICAL: %v %s", ex, reason)
	}
}

func TestDisabledXinetdServiceWithWritableServerQuiet(t *testing.T) {
	env := stockXinetd(t, 0o755).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.d/custom", 0o644, "service custom\n{\n disable = yes\n user = root\n server = /opt/svc/handler.sh\n}\n")
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("disabled xinetd service must not report its server binary: %s", reason)
	}
}

func TestReadOnlyInetdConfWithTcpdWrappedWritableServerReported(t *testing.T) {
	env := newEnv(t).
		Write("/usr/sbin/tcpd", 0o755, "ELF").
		Write("/opt/svc/in.customd", 0o777, "ELF").
		Write("/etc/inetd.conf", 0o644, "9999 stream tcp nowait root /usr/sbin/tcpd /opt/svc/in.customd\n")
	proc(env, "501", "inetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/opt/svc/in.customd") {
		t.Fatalf("0644 inetd.conf tcpd-wrapping a 0777 server binary must be CRITICAL: %v %s", ex, reason)
	}
}

func xinetdUnit(name, user, server string) string {
	return "service " + name + "\n{\n disable = no\n socket_type = stream\n wait = no\n user = " + user + "\n server = " + server + "\n}\n"
}

// stockXinetd is a sandbox with the stock xinetd.conf (includedir /etc/xinetd.d).
func stockXinetd(t *testing.T, dirMode os.FileMode) *probetest.Env {
	t.Helper()
	return newEnv(t).
		Write("/etc/xinetd.conf", 0o644, "defaults\n{\n}\nincludedir /etc/xinetd.d\n").
		Mkdir("/etc/xinetd.d", dirMode)
}

func TestNumericXinetdUserOwningItsServerIsQuiet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	// user = 1001 is bob; bob writing bob's own server binary gains nothing.
	env := stockXinetd(t, 0o755).
		WriteOwned("/opt/svc/handler.sh", 0o755, 1001, 1001, "#!/bin/sh\n").
		Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "1001", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("numeric user must resolve to its account name (bob owns its own server): %s", reason)
	}
}

func TestXinetdDefaultsDisabledAndEnabledLists(t *testing.T) {
	for _, defaults := range []string{
		"defaults\n{\n disabled = custom\n}\n",
		"defaults\n{\n enabled = other\n}\n",
	} {
		env := newEnv(t).
			Mkdir("/etc/xinetd.d", 0o755).
			Write("/etc/xinetd.conf", 0o644, defaults+"includedir /etc/xinetd.d\n").
			Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
			Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
		proc(env, "500", "xinetd")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q: a service turned off in xinetd.conf defaults must not be reported: %s", defaults, reason)
		}
	}
	// Listed in "enabled": still reported.
	env := newEnv(t).
		Mkdir("/etc/xinetd.d", 0o755).
		Write("/etc/xinetd.conf", 0o644, "defaults\n{\n enabled = custom\n}\nincludedir /etc/xinetd.d\n").
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/svc/handler.sh") {
		t.Fatalf("a service in the enabled list must be reported: %v %s", ex, reason)
	}
}

func TestInetdAbsoluteArgv0NotTakenAsScript(t *testing.T) {
	// argv[0] "/opt/svc/python3" is a writable decoy that is not the program run;
	// the real interpreter and script are root-owned and must keep the scan quiet.
	env := newEnv(t).
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/opt/svc/python3", 0o777, "decoy").
		Write("/opt/svc/app.py", 0o755, "print(1)\n").
		Write("/etc/inetd.conf", 0o644, "9999 stream tcp nowait root /usr/bin/python3 /opt/svc/python3 /opt/svc/app.py\n")
	proc(env, "501", "inetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("absolute argv[0] must not be treated as the script: %s", reason)
	}
}

func TestShellOnlyOptionsDoNotAffectPython(t *testing.T) {
	// python3 -O takes no value; the script after it must still be found.
	env := newEnv(t).
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/opt/svc/app.py", 0o777, "print(1)\n").
		Write("/etc/inetd.conf", 0o644, "9999 stream tcp nowait root /usr/bin/python3 python3 -O /opt/svc/app.py\n")
	proc(env, "501", "inetd")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/svc/app.py") {
		t.Fatalf("python3 -O must not swallow the script: %v %s", ex, reason)
	}
}

func TestShellStdinScriptNotReported(t *testing.T) {
	// sh -s reads the script from stdin; /opt/svc/arg is a positional parameter.
	env := newEnv(t).
		Write("/bin/sh", 0o755, "ELF").
		Write("/opt/svc/arg", 0o777, "data").
		Write("/etc/inetd.conf", 0o644, "9999 stream tcp nowait root /bin/sh sh -s /opt/svc/arg\n")
	proc(env, "501", "inetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("sh -s positional argument must not be reported as the script: %s", reason)
	}
}

// S-08: xinetd reads /etc/xinetd.d only through an includedir directive in
// xinetd.conf. With a readable xinetd.conf that has none, nothing in the drop-in
// directory is ever loaded, so neither a writable drop-in, a writable drop-in
// directory, nor a writable server named by a drop-in is a path.
func TestXinetdDropInsNotIncludedAreQuiet(t *testing.T) {
	env := newEnv(t).
		Write("/etc/xinetd.conf", 0o644, "defaults\n{\n}\n").
		Mkdir("/etc/xinetd.d", 0o777).
		WriteOwned("/etc/xinetd.d/telnet", 0o666, 0, 0, xinetdUnit("telnet", "root", "/usr/sbin/in.telnetd")).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("drop-ins of a directory xinetd.conf never includes must not be reported: %s", reason)
	}
}

// An includedir line inside a service block is an attribute line, not a directive.
func TestXinetdIncludedirInsideBlockIgnored(t *testing.T) {
	env := newEnv(t).
		Write("/etc/xinetd.conf", 0o644, "defaults\n{\n includedir /etc/xinetd.d\n}\n").
		Mkdir("/etc/xinetd.d", 0o755).
		WriteOwned("/etc/xinetd.d/telnet", 0o666, 0, 0, xinetdUnit("telnet", "root", "/usr/sbin/in.telnetd"))
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("includedir inside a block is not a directive: %s", reason)
	}
}

// True positive kept: the stock includedir /etc/xinetd.d, and a non-stock
// includedir, both load their drop-ins.
func TestXinetdIncludedirDropInsReported(t *testing.T) {
	for _, dir := range []string{"/etc/xinetd.d", "/srv/xinetd.local"} {
		env := newEnv(t).
			Write("/etc/xinetd.conf", 0o644, "defaults\n{\n}\n\nincludedir "+dir+"/   # drop-ins\n").
			Mkdir(dir, 0o755).
			WriteOwned(dir+"/telnet", 0o666, 0, 0, xinetdUnit("telnet", "root", "/usr/sbin/in.telnetd")).
			WriteOwned(dir+"/telnet.rpmnew", 0o666, 0, 0, xinetdUnit("telnet", "root", "/usr/sbin/in.telnetd"))
		proc(env, "500", "xinetd")
		ex, reason := scan(env.Target())
		if !ex || !strings.Contains(reason, dir+"/telnet is writable") || !strings.Contains(reason, "CRITICAL") {
			t.Fatalf("%s: an included writable root drop-in must be CRITICAL with xinetd running: %v %s", dir, ex, reason)
		}
		if strings.Contains(reason, "telnet.rpmnew") {
			t.Errorf("%s: includedir skips names with a dot: %s", dir, reason)
		}
	}
	// A world-writable included directory: one new file is enough.
	env := newEnv(t).
		Write("/etc/xinetd.conf", 0o644, "includedir /etc/xinetd.d\n").
		Mkdir("/etc/xinetd.d", 0o777)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "new xinetd service") {
		t.Fatalf("a writable included directory must be reported: %v %s", ex, reason)
	}
}

// True positive kept: a service defined inline in xinetd.conf itself (no
// includedir at all) whose server binary is writable.
func TestXinetdInlineServiceInConfReported(t *testing.T) {
	env := newEnv(t).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.conf", 0o644, "defaults\n{\n}\n"+xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svc/handler.sh") || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "(/etc/xinetd.conf)") {
		t.Fatalf("an inline xinetd.conf service with a writable server must be reported: %v %s", ex, reason)
	}
}

// True positive kept: "include <file>" loads that file, and directives in an
// included file are followed too (nested include/includedir); include loops end.
func TestXinetdIncludeFileAndNestedReported(t *testing.T) {
	env := newEnv(t).
		Write("/etc/xinetd.conf", 0o644, "include /etc/xinetd.extra\n").
		WriteOwned("/etc/xinetd.extra", 0o666, 0, 0, xinetdUnit("extra", "root", "/bin/true")+"includedir /srv/nested\ninclude /etc/xinetd.conf\n").
		Mkdir("/srv/nested", 0o755).
		WriteOwned("/srv/nested/deep", 0o666, 0, 0, xinetdUnit("deep", "root", "/bin/true"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/etc/xinetd.extra is writable") || !strings.Contains(reason, "/srv/nested/deep is writable") {
		t.Fatalf("included file and its nested includedir must be reported: %v %s", ex, reason)
	}
}

// xinetd.conf absent: xinetd exits at start-up without its configuration
// (init.c), so nothing in /etc/xinetd.d is loaded, even with xinetd "running"
// (a stale process keeps its old config) and a world-writable drop-in dir.
// xinetd.conf present but not readable by the scanning user: its includes are
// unknown, so the stock includedir /etc/xinetd.d is assumed.
func TestXinetdConfAbsentVsUnreadable(t *testing.T) {
	build := func(t *testing.T) *probetest.Env {
		env := newEnv(t).
			Mkdir("/etc/xinetd.d", 0o777).
			WriteOwned("/etc/xinetd.d/telnet", 0o666, 0, 0, xinetdUnit("telnet", "root", "/usr/sbin/in.telnetd"))
		proc(env, "500", "xinetd")
		return env
	}
	if ex, reason := scan(build(t).Target()); ex {
		t.Fatalf("absent xinetd.conf loads nothing: %s", reason)
	}

	env := build(t).Write("/etc/xinetd.conf", 0o600, "defaults\n{\n}\n")
	orig := readXinetdFile
	defer func() { readXinetdFile = orig }()
	readXinetdFile = func(tg probe.Target, p string) (string, error) {
		if p == "/etc/xinetd.conf" {
			return "", os.ErrPermission
		}
		return orig(tg, p)
	}
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/etc/xinetd.d/telnet is writable") || !strings.Contains(reason, "new xinetd service") {
		t.Fatalf("unreadable xinetd.conf must keep the stock-layout behaviour: %v %s", ex, reason)
	}
}

// S-01: /dev/stdin, /dev/fd/N and /proc/* resolve to the scanner's own
// descriptors when stat-ed, never to a file the super-server's child runs.
func TestPseudoPathServerTargetsIgnored(t *testing.T) {
	env := newEnv(t).
		Write("/bin/sh", 0o755, "ELF").
		Write("/bin/bash", 0o755, "ELF").
		Write("/dev/stdin", 0o666, "scanner stdin").
		Write("/dev/fd/3", 0o666, "scanner log").
		Write("/proc/self/fd/0", 0o666, "scanner stdin").
		Write("/etc/inetd.conf", 0o644,
			"9998 stream tcp nowait root /bin/sh sh /dev/stdin\n"+
				"9997 stream tcp nowait root /bin/bash bash /dev/fd/3\n"+
				"9996 stream tcp nowait root /proc/self/fd/0 x\n").
		Write("/etc/xinetd.conf", 0o644, "includedir /etc/xinetd.d\n").
		Mkdir("/etc/xinetd.d", 0o755).
		Write("/etc/xinetd.d/fdsvc", 0o644, xinetdUnit("fdsvc", "root", "/dev/fd/3"))
	proc(env, "500", "xinetd")
	proc(env, "501", "inetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("pseudo-path targets must not be reported: %s", reason)
	}
	for _, p := range []string{"/proc", "/proc/1/exe", "/dev/fd/0", "/dev/stdout", "/dev/stderr"} {
		if !pseudoPath(p) {
			t.Errorf("pseudoPath(%q) = false", p)
		}
	}
	for _, p := range []string{"/process/x", "/dev/fdx", "/dev/stdinx", "/usr/sbin/in.telnetd"} {
		if pseudoPath(p) {
			t.Errorf("pseudoPath(%q) = true", p)
		}
	}
}

// Every defaults block xinetd parses - including one in an included drop-in -
// feeds the global enabled/disabled lists, applied after the whole config is
// parsed (parse.c, confparse.c remove_disabled_services).
func TestXinetdDefaultsInIncludedFileApply(t *testing.T) {
	for _, defaults := range []string{
		"defaults\n{\n enabled = other\n}\n",
		"defaults\n{\n disabled = custom\n}\n",
		"defaults\n{\n disabled -= custom\n}\n", // any operator adds (parsers.c)
	} {
		env := stockXinetd(t, 0o755).
			Write("/etc/xinetd.d/aaa-defaults", 0o644, defaults).
			Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
			Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
		proc(env, "500", "xinetd")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q in an included file removes the service: %s", defaults, reason)
		}
	}
	// Only the first defaults block of a file counts; a second one is skipped.
	env := stockXinetd(t, 0o755).
		Write("/etc/xinetd.d/aaa-defaults", 0o644, "defaults\n{\n}\ndefaults\n{\n disabled = custom\n}\n").
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.d/custom", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/svc/handler.sh") {
		t.Fatalf("a second defaults block in one file is ignored by xinetd: %v %s", ex, reason)
	}
}

// The harness layout: defaults { disabled = stext_t24off } then a top-level
// includedir. The disabled service is quiet, the others are reported.
func TestXinetdHarnessLayout(t *testing.T) {
	env := newEnv(t).
		Write("/etc/xinetd.conf", 0o644, "defaults\n{\n disabled = stext_t24off\n}\nincludedir /etc/xinetd.d\n").
		Mkdir("/etc/xinetd.d", 0o755).
		Write("/opt/svc/off.sh", 0o777, "#!/bin/sh\n").
		Write("/opt/svc/on.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.d/stext_t24off", 0o644, xinetdUnit("stext_t24off", "root", "/opt/svc/off.sh")).
		Write("/etc/xinetd.d/stext_t24on", 0o644, xinetdUnit("stext_t24on", "root", "/opt/svc/on.sh")).
		WriteOwned("/etc/xinetd.d/stext_t24cfg", 0o666, 0, 0, xinetdUnit("stext_t24cfg", "root", "/bin/true"))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svc/on.sh") || !strings.Contains(reason, "/etc/xinetd.d/stext_t24cfg is writable") {
		t.Fatalf("enabled services must be reported: %v %s", ex, reason)
	}
	if strings.Contains(reason, "/opt/svc/off.sh") {
		t.Errorf("a service in defaults disabled = must be quiet: %s", reason)
	}
}

// find_next_entry needs "{" alone on the line after "service x" / "defaults";
// "service x {" is a bad entry, skipped up to the next lone "}".
func TestXinetdOneLineBraceRejected(t *testing.T) {
	env := newEnv(t).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.conf", 0o644, "service custom {\n socket_type = stream\n wait = no\n user = root\n server = /opt/svc/handler.sh\n}\n")
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a one-line 'service x {' is rejected by xinetd: %s", reason)
	}
	// A rejected "defaults {" does not apply its lists (FN side stays faithful),
	// and an includedir inside the skipped span is inactive.
	env = newEnv(t).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Mkdir("/srv/skipped", 0o755).
		WriteOwned("/srv/skipped/x", 0o666, 0, 0, xinetdUnit("x", "root", "/bin/true")).
		Write("/etc/xinetd.conf", 0o644, "defaults {\n enabled = other\nincludedir /srv/skipped\n}\n"+xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svc/handler.sh") {
		t.Fatalf("a rejected defaults block does not disable services: %v %s", ex, reason)
	}
	if strings.Contains(reason, "/srv/skipped") {
		t.Errorf("an includedir inside a skipped bad entry is inactive: %s", reason)
	}
	// An unknown top-level line is a bad entry too: skip_entry swallows the
	// lines up to the next lone "}", including directives.
	env = newEnv(t).
		Mkdir("/srv/skipped", 0o755).
		WriteOwned("/srv/skipped/x", 0o666, 0, 0, xinetdUnit("x", "root", "/bin/true")).
		Write("/etc/xinetd.conf", 0o644, "bogus line\nincludedir /srv/skipped\n}\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("an includedir swallowed by skip_entry is inactive: %s", reason)
	}
}

// Attribute-line rules of parse_line / identify_attribute / service_attr_check.
func TestXinetdAttributeParsingRules(t *testing.T) {
	for name, body := range map[string]string{
		"mid-line # is not a comment (server gets 3 values, ignored)": "service custom\n{\n socket_type = stream\n wait = no\n user = root\n server = /opt/svc/handler.sh # note\n}\n",
		"no blank before operator fails the line, service dropped":    "service custom\n{\n socket_type = stream\n wait = no\n user=root\n server = /opt/svc/handler.sh\n}\n",
		"missing socket_type/wait":                                    "service custom\n{\n user = root\n server = /opt/svc/handler.sh\n}\n",
		"missing user":                                                "service custom\n{\n socket_type = stream\n wait = no\n server = /opt/svc/handler.sh\n}\n",
		"disable = Yes is a bad value, service dropped":               "service custom\n{\n socket_type = stream\n wait = no\n disable = Yes\n user = root\n server = /opt/svc/handler.sh\n}\n",
	} {
		env := newEnv(t).
			Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
			Write("/etc/xinetd.conf", 0o644, body)
		proc(env, "500", "xinetd")
		if ex, reason := scan(env.Target()); ex {
			t.Errorf("%s: xinetd does not load this service: %s", name, reason)
		}
	}
	// Braces inside attribute values do not open or close entries, and a
	// leading-'#' line is a comment.
	env := newEnv(t).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/xinetd.conf", 0o644, "service a\n{\n socket_type = stream\n wait = no\n user = nobody\n server = /bin/true\n server_args = { x }\n}\n  # comment }\n"+
			xinetdUnit("custom", "root", "/opt/svc/handler.sh"))
	proc(env, "500", "xinetd")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/svc/handler.sh") {
		t.Fatalf("braces in a value must not hide the next service: %v %s", ex, reason)
	}
}

// A running xinetd started with -f <file> loads that file, not /etc/xinetd.conf.
func TestXinetdRunningWithDashF(t *testing.T) {
	env := newEnv(t).
		Write("/opt/svc/handler.sh", 0o777, "#!/bin/sh\n").
		Write("/opt/xi/xinetd.conf", 0o644, xinetdUnit("custom", "root", "/opt/svc/handler.sh")).
		Write("/etc/xinetd.conf", 0o644, "includedir /etc/xinetd.d\n").
		Mkdir("/etc/xinetd.d", 0o755).
		WriteOwned("/etc/xinetd.d/stock", 0o666, 0, 0, xinetdUnit("stock", "root", "/bin/true")).
		Write("/proc/500/cmdline", 0o444, "/usr/sbin/xinetd\x00-stayalive\x00-pidfile\x00/run/xinetd.pid\x00-f\x00/opt/xi/xinetd.conf\x00")
	proc(env, "500", "xinetd")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/svc/handler.sh") || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("the -f config's service must be reported: %v %s", ex, reason)
	}
	if strings.Contains(reason, "/etc/xinetd.d/stock") {
		t.Errorf("with -f, /etc/xinetd.conf and its includedir are not loaded: %s", reason)
	}
}

// A server path that reaches /proc through a symlink (/run/fdlink -> /proc/self/fd)
// is the scanner's own descriptor too.
func TestServerTargetViaSymlinkIntoProcIgnored(t *testing.T) {
	env := newEnv(t).
		Write("/proc/self/fd/0", 0o666, "scanner stdin")
	env.Symlink(env.Path("/proc/self/fd"), "/run/fdlink").
		Write("/bin/sh", 0o755, "ELF").
		Write("/etc/inetd.conf", 0o644, "9998 stream tcp nowait root /bin/sh sh /run/fdlink/0\n")
	proc(env, "501", "inetd")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a target resolving into /proc must be ignored: %s", reason)
	}
	if !viaProcFS(env.Target(), "/run/fdlink/0") || viaProcFS(env.Target(), "/bin/sh") {
		t.Errorf("viaProcFS mis-classifies paths")
	}
}
