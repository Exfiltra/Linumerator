package sessionsockets

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// listening builds a /proc/net/unix listing that marks each given path as a
// listening (SO_ACCEPTCON) stream socket, so the check treats it as a live
// server. The flags field 00010000 is the SO_ACCEPTCON bit.
func listening(paths ...string) string {
	var b strings.Builder
	b.WriteString("Num       RefCount Protocol Flags    Type St Inode Path\n")
	for i, p := range paths {
		fmt.Fprintf(&b, "0000000000000000: 00000002 00000000 00010000 0001 01 %d %s\n", 10000+i, p)
	}
	return b.String()
}

func newEnv(t *testing.T) *probetest.Env {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to own sockets by uid")
	}
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001, "ann": 1002}).
		WithGroups(map[string]int{"root": 0, "bob": 1001, "ann": 1002, "devs": 2000})
}

func TestCleanTmuxSocketQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/tmp/tmux-0", 0o700).
		Socket("/tmp/tmux-0/default", 0o600)
	env.Write("/proc/net/unix", 0o444, listening("/tmp/tmux-0/default"))

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("default 0600 tmux socket in a 0700 dir must be quiet: %s", reason)
	}
}

// openRootSocket is a 0777 root tmux socket in a 0755 tmux-0 directory: any user
// can connect at the file-system level.
func openRootSocket(t *testing.T) *probetest.Env {
	env := newEnv(t).
		Mkdir("/tmp/tmux-0", 0o755).
		Socket("/tmp/tmux-0/default", 0o777)
	env.Write("/proc/net/unix", 0o444, listening("/tmp/tmux-0/default"))
	return env
}

func TestWorldWritableRootTmuxSocketIsCritical(t *testing.T) {
	env := openRootSocket(t).WithCommands(map[string]string{"tmux": "tmux 2.1\n"})
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("a world-connectable root tmux 2.1 socket must be reported: %s", reason)
	}
	for _, want := range []string{"/tmp/tmux-0/default", "CRITICAL", "any user on the system", "tmux -S", "session socket connectable", "tmux 2.1 (< 3.3, has no server-access ACL)"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

// tmux -V unavailable: keep the finding (pre-3.3 takeover cannot be ruled out) and say so.
func TestUnknownTmuxVersionKeepsFinding(t *testing.T) {
	ex, reason := scan(openRootSocket(t).Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "version unknown") {
		t.Fatalf("unknown tmux version must keep the CRITICAL finding with a note: %v %s", ex, reason)
	}
}

// tmux >= 3.3 with an empty server ACL: other users get "access not allowed", so a
// loose socket alone is not reported (verified live on CentOS 10, tmux 3.3a).
func TestTmux33EmptyACLQuiet(t *testing.T) {
	env := openRootSocket(t).WithCommands(map[string]string{"tmux": "tmux 3.3a\n", "timeout": ""})
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("tmux 3.3 with an empty server-access list must be quiet: %s", reason)
	}
}

func TestTmux33WriteGrantIsCritical(t *testing.T) {
	env := openRootSocket(t).WithCommands(map[string]string{"tmux": "tmux next-3.4\n", "timeout": "ann (W)\n"})
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "tmux next-3.4, >= 3.3") || !strings.Contains(reason, "read-write to user ann") {
		t.Fatalf("a (W) grant on a connectable root socket must be CRITICAL for ann with version note: %v %s", ex, reason)
	}
}

func TestTmux33ReadGrantIsMedium(t *testing.T) {
	env := openRootSocket(t).WithCommands(map[string]string{"tmux": "tmux 3.3a\n", "timeout": "ann (R)\n"})
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "MEDIUM") || !strings.Contains(reason, "tmux 3.3a, >= 3.3") || !strings.Contains(reason, "read-only access to user ann") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("an (R) grant must be MEDIUM read-only with version note: %v %s", ex, reason)
	}
}

// The ACL query fails (e.g. scanner not root, so runuser is refused): LOW, unconfirmed.
func TestTmux33UnreadableACLIsLowUnconfirmed(t *testing.T) {
	env := openRootSocket(t).WithCommands(map[string]string{"tmux": "tmux 3.4\n"})
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "LOW") || !strings.Contains(reason, "tmux 3.4") || !strings.Contains(reason, "unconfirmed") {
		t.Fatalf("an unreadable ACL on tmux >= 3.3 must be LOW and unconfirmed with version note: %v %s", ex, reason)
	}
}

// A (W) grant to a user the socket mode does not let connect gives nothing.
func TestTmux33WriteGrantWithoutSocketAccessQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/tmp/tmux-1001", 0o755).
		Socket("/tmp/tmux-1001/default", 0o770).
		Chown("/tmp/tmux-1001/default", 1001, 2000) // bob:devs
	env.Write("/etc/group", 0o644, "root:x:0:\nbob:x:1001:\nann:x:1002:\ndevs:x:2000:carl\ncarl:x:1003:\n")
	env.Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nann:x:1002:1002::/home/ann:/bin/bash\ncarl:x:1003:1003::/home/carl:/bin/bash\n")
	env.Write("/proc/net/unix", 0o444, listening("/tmp/tmux-1001/default"))
	env.WithCommands(map[string]string{"tmux": "tmux 3.3a\n", "timeout": "ann (W)\n"})
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("ann has a (W) grant but cannot connect (not in devs): %s", reason)
	}
}

// A group-connectable tmux socket owned by a regular user, on tmux < 3.3: HIGH
// (takeover yields bob, not root), via a group with a non-owner member.
func TestGroupWritableTmuxSocketOwnedByUser(t *testing.T) {
	env := newEnv(t).
		Mkdir("/tmp/tmux-1001", 0o755).
		Socket("/tmp/tmux-1001/default", 0o770).
		Chown("/tmp/tmux-1001/default", 1001, 2000) // bob:devs, group-writable
	env.Write("/etc/group", 0o644, "root:x:0:\nbob:x:1001:\nann:x:1002:\ndevs:x:2000:ann\n")
	env.Write("/proc/net/unix", 0o444, listening("/tmp/tmux-1001/default"))
	env.WithCommands(map[string]string{"tmux": "tmux 3.2a\n"})

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "group devs") {
		t.Fatalf("a group-connectable tmux 3.2a socket must be reported for group devs: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "HIGH") || strings.Contains(reason, "CRITICAL") {
		t.Errorf("non-root session socket should be HIGH: %s", reason)
	}
}

// GNU screen is out of scope (FIFO endpoint; screen refuses other users itself).
func TestScreenSocketNotReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/run/screen", 0o755).
		Mkdir("/run/screen/S-root", 0o777).
		Socket("/run/screen/S-root/1.pts", 0o777)
	env.Write("/proc/net/unix", 0o444, listening("/run/screen/S-root/1.pts"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a screen socket must not be reported by T-23: %s", reason)
	}
}

// cmdline writes a NUL-separated /proc/<pid>/cmdline, as the kernel exposes it.
func cmdline(e *probetest.Env, pid string, argv ...string) *probetest.Env {
	return e.Write("/proc/"+pid+"/cmdline", 0o444, strings.Join(argv, "\x00")+"\x00")
}

// A custom `tmux -S <path>` socket outside a tmux-<uid> directory (HTB Valentine's
// /.devs/dev_sess) is discovered from the tmux server's command line and reported.
func TestCustomTmuxSocketViaCmdlineReported(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/val", 0o755).
		Socket("/opt/val/dev_sess", 0o777).
		WithCommands(map[string]string{"tmux": "tmux 2.1\n"})
	env.Write("/proc/net/unix", 0o444, listening("/opt/val/dev_sess"))
	cmdline(env, "500", "/usr/bin/tmux", "-S", "/opt/val/dev_sess", "new-session", "-d")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("a custom -S tmux socket must be discovered from cmdline: %s", reason)
	}
	for _, want := range []string{"/opt/val/dev_sess", "CRITICAL", "any user on the system", "session socket connectable", "tmux 2.1 (< 3.3"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

// The -S path is only honoured when it is also a live listening socket in
// /proc/net/unix: a stale -S argument (nothing listening) is never reported.
func TestCustomTmuxSocketNotListeningIgnored(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/val", 0o755).
		Socket("/opt/val/dev_sess", 0o777).
		WithCommands(map[string]string{"tmux": "tmux 2.1\n"})
	// /proc/net/unix lists an unrelated socket, not the tmux one.
	env.Write("/proc/net/unix", 0o444, listening("/run/other.sock"))
	cmdline(env, "500", "/usr/bin/tmux", "-S", "/opt/val/dev_sess", "new-session", "-d")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a -S path that is not a live listening socket must be quiet: %s", reason)
	}
}

// Without a readable cmdline (hidepid, or an unreadable process) the custom path
// is not discovered, so a non-tmux listener on an /opt path is never classified.
func TestCustomTmuxSocketCmdlineUnreadableQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/val", 0o755).
		Socket("/opt/val/dev_sess", 0o777).
		WithCommands(map[string]string{"tmux": "tmux 2.1\n"})
	env.Write("/proc/net/unix", 0o444, listening("/opt/val/dev_sess"))
	// No /proc/<pid>/cmdline at all.

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("an undiscoverable custom socket must be quiet: %s", reason)
	}
}

// A custom -S socket kept owner-only (0600 under a 0700 dir) is quiet even though
// it is discovered: nobody but the owner can connect.
func TestCustomTmuxSocketCleanQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/val", 0o700).
		Socket("/opt/val/dev_sess", 0o600).
		WithCommands(map[string]string{"tmux": "tmux 2.1\n"})
	env.Write("/proc/net/unix", 0o444, listening("/opt/val/dev_sess"))
	cmdline(env, "500", "/usr/bin/tmux", "-S", "/opt/val/dev_sess")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("an owner-only custom tmux socket must be quiet: %s", reason)
	}
}

// A custom socket on tmux >= 3.3 with a (W) grant is reported for the granted user.
func TestCustomTmuxSocketTmux33WriteGrant(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/val", 0o755).
		Socket("/opt/val/dev_sess", 0o777).
		WithCommands(map[string]string{"tmux": "tmux next-3.4\n", "timeout": "ann (W)\n"})
	env.Write("/proc/net/unix", 0o444, listening("/opt/val/dev_sess"))
	cmdline(env, "500", "tmux", "-S", "/opt/val/dev_sess")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "read-write to user ann") || !strings.Contains(reason, "/opt/val/dev_sess") {
		t.Fatalf("a (W) grant on a custom socket must be CRITICAL for ann: %v %s", ex, reason)
	}
}

func TestTmuxSocketArgs(t *testing.T) {
	cases := []struct {
		argv []string
		want []string
	}{
		{[]string{"tmux", "-S", "/opt/s", "attach"}, []string{"/opt/s"}},
		{[]string{"/usr/bin/tmux", "-S/opt/s"}, []string{"/opt/s"}},
		{[]string{"tmux", "-S", "/opt/./s/"}, []string{"/opt/s"}},
		{[]string{"tmux", "new-session", "-d"}, nil},
		{[]string{"tmux", "-L", "foo", "attach"}, nil},
		{[]string{"tmux", "-S"}, nil}, // dangling -S, no value
	}
	for _, c := range cases {
		got := tmuxSocketArgs(c.argv)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("tmuxSocketArgs(%v) = %v, want %v", c.argv, got, c.want)
		}
	}
}

func TestParseTmuxVersion(t *testing.T) {
	cases := []struct {
		out    string
		known  bool
		hasACL bool
	}{
		{"tmux 2.1", true, false},
		{"tmux 3.2a", true, false},
		{"tmux 3.3", true, true},
		{"tmux 3.3a", true, true},
		{"tmux next-3.4", true, true},
		{"tmux 3.5a", true, true},
		{"tmux master", true, true},
		{"bash: tmux: command not found", false, false},
		{"", false, false},
	}
	for _, c := range cases {
		v := parseTmuxVersion(c.out)
		if v.known != c.known || (v.known && v.hasServerACL() != c.hasACL) {
			t.Errorf("%q: known=%v hasACL=%v, want known=%v hasACL=%v", c.out, v.known, v.hasServerACL(), c.known, c.hasACL)
		}
	}
}

func TestNonSessionSocketIgnored(t *testing.T) {
	env := newEnv(t).
		Mkdir("/run", 0o755).
		Socket("/run/app.sock", 0o777) // world-writable but not a multiplexer
	env.Write("/proc/net/unix", 0o444, listening("/run/app.sock"))

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a non-multiplexer socket must not be reported: %s", reason)
	}
}

func TestStaleSocketPathSkipped(t *testing.T) {
	// /proc/net/unix names a tmux path, but on disk it is a regular file (a
	// leftover), not a socket: nothing to attach to.
	env := newEnv(t).
		Mkdir("/tmp/tmux-0", 0o755).
		Write("/tmp/tmux-0/default", 0o777, "stale")
	env.Write("/proc/net/unix", 0o444, listening("/tmp/tmux-0/default"))

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a non-socket path must be skipped: %s", reason)
	}
}
