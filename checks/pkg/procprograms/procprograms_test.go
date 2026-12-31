package procprograms

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

func TestCleanSystemProcessesQuiet(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/sbin/sshd", 0o755, "ELF").
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/opt/agent/run.py", 0o755, "print(1)\n").
		Write("/proc/100/comm", 0o444, "sshd\n").
		Write("/proc/100/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/100/cmdline", 0o444, "/usr/sbin/sshd\x00-D\x00").
		Symlink("/usr/sbin/sshd", "/proc/100/exe").
		Write("/proc/101/comm", 0o444, "python3\n").
		Write("/proc/101/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/101/cmdline", 0o444, "/usr/bin/python3\x00/opt/agent/run.py\x00/tmp/data.txt\x00").
		Write("/tmp/data.txt", 0o666, "user input, NOT a script").
		Symlink("/usr/bin/python3", "/proc/101/exe")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("read-only root daemon and script (even with writable data arg) must be quiet: %s", reason)
	}
}

func TestWritableRootDaemonBinaryIsCritical(t *testing.T) {
	env := probetest.New(t).
		Write("/opt/vendor/agentd", 0o777, "ELF").
		Write("/proc/200/comm", 0o444, "agentd\n").
		Write("/proc/200/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/200/cmdline", 0o444, "/opt/vendor/agentd\x00--daemon\x00").
		Symlink("/opt/vendor/agentd", "/proc/200/exe")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/opt/vendor/agentd") || !strings.Contains(reason, "PID 200") {
		t.Fatalf("writable root daemon binary must be CRITICAL: %v %s", ex, reason)
	}
}

func TestWritablePythonScriptRunByRootViaEnvIsCritical(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/bin/env", 0o755, "ELF").
		Write("/usr/bin/python3.12", 0o755, "ELF").
		Write("/opt/jobs/sync.py", 0o666, "print('hi')\n").
		Write("/proc/210/comm", 0o444, "python3.12\n").
		Write("/proc/210/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/210/cmdline", 0o444, "/usr/bin/env\x00PYTHONUNBUFFERED=1\x00python3.12\x00-W\x00ignore\x00/opt/jobs/sync.py\x00").
		Symlink("/usr/bin/python3.12", "/proc/210/exe")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/opt/jobs/sync.py") || !strings.Contains(reason, "interpreter script") {
		t.Fatalf("writable python script run by root must be CRITICAL: %v %s", ex, reason)
	}
}

func TestRelativeScriptResolvedThroughProcCwd(t *testing.T) {
	env := probetest.New(t).
		Write("/bin/bash", 0o755, "ELF").
		Write("/opt/worker/loop.sh", 0o777, "#!/bin/sh\n").
		Write("/proc/220/comm", 0o444, "bash\n").
		Write("/proc/220/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/220/cmdline", 0o444, "/bin/bash\x00loop.sh\x00").
		Symlink("/bin/bash", "/proc/220/exe").
		Symlink("/opt/worker", "/proc/220/cwd")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/opt/worker/loop.sh") {
		t.Fatalf("relative script resolved via /proc/<pid>/cwd must be CRITICAL: %v %s", ex, reason)
	}
}

func TestReplaceableDaemonInWritableDirReported(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/opt/custom", 0o777).
		Write("/opt/custom/daemon", 0o755, "ELF").
		Write("/proc/230/comm", 0o444, "daemon\n").
		Write("/proc/230/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/230/cmdline", 0o444, "/opt/custom/daemon\x00").
		Symlink("/opt/custom/daemon", "/proc/230/exe")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "sits in directory /opt/custom") {
		t.Fatalf("0755 root binary in 0777 directory must be replaceable CRITICAL: %v %s", ex, reason)
	}
}

func TestDeletedExeLinkChecksFileNowAtPath(t *testing.T) {
	// L-02: an unlinked running image is never itself a target, but the next start
	// executes whatever now sits at the original path. A root scan (which reads
	// "/proc/<pid>/exe -> ... (deleted)") and a non-root scan (EACCES on exe, falls
	// back to argv[0]) must agree.

	// Upgraded package: the new root-owned 0755 binary at the path stays quiet,
	// and so does a deleted temp/memfd image with nothing at its path.
	quiet := probetest.New(t).
		Write("/opt/app/worker", 0o755, "upgraded ELF").
		Write("/proc/240/comm", 0o444, "worker\n").
		Write("/proc/240/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/240/cmdline", 0o444, "/opt/app/worker\x00").
		Symlink("/opt/app/worker (deleted)", "/proc/240/exe").
		Write("/proc/241/comm", 0o444, "selfextract\n").
		Write("/proc/241/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/241/cmdline", 0o444, "/tmp/.sfx123/run\x00").
		Symlink("/tmp/.sfx123/run (deleted)", "/proc/241/exe").
		Write("/proc/242/comm", 0o444, "runc:[2:INIT]\n").
		Write("/proc/242/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/242/cmdline", 0o444, "runc\x00init\x00").
		Symlink("/memfd:runc_cloned:/proc/self/exe (deleted)", "/proc/242/exe")
	if ex, reason := scan(quiet.Target()); ex {
		t.Fatalf("unlinked image with a 0755 root replacement or nothing at its path must be quiet: %s", reason)
	}

	// A writable file now at the path is what runs as root next: both views report it.
	root := probetest.New(t).
		Write("/opt/app/worker", 0o777, "new file").
		Write("/proc/240/comm", 0o444, "worker\n").
		Write("/proc/240/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/240/cmdline", 0o444, "/opt/app/worker\x00").
		Symlink("/opt/app/worker (deleted)", "/proc/240/exe")
	exR, reasonR := scan(root.Target())
	if !exR || !strings.Contains(reasonR, "CRITICAL") || !strings.Contains(reasonR, "/opt/app/worker is writable") || !strings.Contains(reasonR, "running image was unlinked") {
		t.Fatalf("root view: writable file at an unlinked root binary's path must be CRITICAL: %v %s", exR, reasonR)
	}
	low := probetest.New(t).
		Write("/opt/app/worker", 0o777, "new file").
		Write("/proc/240/comm", 0o444, "worker\n").
		Write("/proc/240/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/240/cmdline", 0o444, "/opt/app/worker\x00")
	exL, reasonL := scan(low.Target())
	if !exL || !strings.Contains(reasonL, "CRITICAL") || !strings.Contains(reasonL, "/opt/app/worker is writable") {
		t.Fatalf("non-root view (exe unreadable): argv[0] file must be CRITICAL: %v %s", exL, reasonL)
	}
}

func TestProcRelativePathsNeverResolvedByScanner(t *testing.T) {
	// S-01: /dev/fd/N, /dev/stdin and /proc/self/... name the opener's own files.
	// Resolved by the scanner they hit the scanner's descriptors/binary (here: the
	// writable sandbox decoys), never the file the inspected process runs.
	for _, c := range []struct{ name, argv string }{
		{"dev-fd", "/bin/bash\x00/dev/fd/3\x00"},
		{"dev-stdin", "/bin/bash\x00/dev/stdin\x00"},
		{"proc-self-fd", "/usr/bin/python3\x00/proc/self/fd/3\x00"},
		{"proc-pid-fd", "/usr/bin/python3\x00/proc/1/fd/3\x00"},
		{"symlink-into-proc", "/bin/bash\x00/run/agent/fds/3\x00"},
		{"argv0-proc-self-exe", "/proc/self/exe\x00init\x00"},
	} {
		env := probetest.New(t).
			Write("/proc/self/fd/3", 0o666, "scanner's own log").
			Write("/proc/self/exe", 0o777, "scanner binary").
			Write("/proc/1/fd/3", 0o666, "decoy").
			Write("/dev/stdin", 0o666, "scanner's own stdin").
			Write("/proc/320/comm", 0o444, "proc\n").
			Write("/proc/320/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/320/cmdline", 0o444, c.argv)
		env.Symlink(env.Path("/proc/self/fd"), "/dev/fd").
			Symlink(env.Path("/proc/self/fd"), "/run/agent/fds")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%s: a /proc-relative path must not be stat'ed by the scanner: %s", c.name, reason)
		}
	}

	// A real script in /dev/shm (not via /proc) is still reported.
	shm := probetest.New(t).
		Write("/dev/shm/job.sh", 0o777, "#!/bin/sh\n").
		Write("/proc/321/comm", 0o444, "bash\n").
		Write("/proc/321/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/321/cmdline", 0o444, "/bin/bash\x00/dev/shm/job.sh\x00")
	if ex, reason := scan(shm.Target()); !ex || !strings.Contains(reason, "/dev/shm/job.sh") {
		t.Fatalf("writable /dev/shm script of a root process must still be reported: %v %s", ex, reason)
	}
}

func TestAttachedAndClusteredInlineCodeNotMistakenForScript(t *testing.T) {
	// S-02: inline code attached to its flag (python3 -c"...", php -r'...') or at
	// the end of a cluster (perl -ne, python -uc) means no script file follows;
	// the trailing writable data file (and any cwd file named like a code token)
	// must never be reported as the interpreter script.
	for _, argv := range []string{
		"/usr/bin/python3\x00-cimport time;time.sleep(30)\x00/opt/d/data.log\x00",
		"/usr/bin/python3\x00-uc\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/python3\x00-uBc\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/python3\x00-mhttp.server\x00/opt/d/data.log\x00",
		"/usr/bin/python3\x00-um\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-neBEGIN{sleep 30}\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-ne\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-lne\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-l0ne\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-0777ne\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-CSDe\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-Mstrict\x00-e\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/perl\x00-S\x00code\x00",
		"/usr/bin/ruby\x00-eputs 1\x00/opt/d/data.log\x00",
		"/usr/bin/ruby\x00-ne\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/ruby\x00-S\x00code\x00",
		"/usr/bin/node\x00-econsole.log(1)\x00/opt/d/data.log\x00",
		"/usr/bin/node\x00-pe\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/node\x00--eval=1\x00/opt/d/data.log\x00",
		"/usr/bin/node\x00--print=1\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00-recho 1;\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00-nr\x00code\x00/opt/d/data.log\x00",
		"/usr/bin/lua\x00-eprint(1)\x00/opt/d/data.log\x00",
	} {
		env := probetest.New(t).
			Write("/opt/d/data.log", 0o666, "log line, NOT a script").
			Write("/opt/d/code", 0o666, "decoy named like the inline code token").
			Write("/proc/330/comm", 0o444, "interp\n").
			Write("/proc/330/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/330/cmdline", 0o444, argv).
			Symlink("/opt/d", "/proc/330/cwd")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q: inline code means no script file; data/code tokens must not be reported: %s", argv, reason)
		}
	}

	// Value-less flags in a cluster, and option values (attached or separate), still
	// leave the real script as the first positional argument.
	for _, c := range []struct{ argv, script string }{
		{"/usr/bin/python3\x00-u\x00/opt/w/run.py\x00", "/opt/w/run.py"},
		{"/usr/bin/python3\x00-Wignore\x00/opt/w/run.py\x00", "/opt/w/run.py"},
		{"/usr/bin/python3\x00-uW\x00ignore\x00/opt/w/run.py\x00", "/opt/w/run.py"},
		{"/usr/bin/perl\x00-lw\x00/opt/w/run.pl\x00", "/opt/w/run.pl"},
		{"/usr/bin/perl\x00-I/opt/lib\x00/opt/w/run.pl\x00", "/opt/w/run.pl"},
		{"/usr/bin/perl\x00-I\x00/opt/lib\x00/opt/w/run.pl\x00", "/opt/w/run.pl"},
		{"/usr/bin/perl\x00-Mstrict\x00/opt/w/run.pl\x00", "/opt/w/run.pl"},
		{"/usr/bin/ruby\x00-rjson\x00/opt/w/run.rb\x00", "/opt/w/run.rb"},
		{"/usr/bin/ruby\x00-wr\x00json\x00/opt/w/run.rb\x00", "/opt/w/run.rb"},
		{"/usr/bin/php\x00-f/opt/w/run.php\x00", "/opt/w/run.php"},
		{"/usr/bin/php\x00-nf\x00/opt/w/run.php\x00", "/opt/w/run.php"},
		{"/usr/bin/php\x00-dmemory_limit=1G\x00/opt/w/run.php\x00", "/opt/w/run.php"},
		{"/usr/bin/lua\x00-lsocket\x00/opt/w/run.lua\x00", "/opt/w/run.lua"},
	} {
		env := probetest.New(t).
			Write("/opt/lib", 0o777, "decoy option value").
			Write("/opt/w/ignore", 0o777, "decoy option value").
			Write("/opt/w/json", 0o777, "decoy option value").
			Write(c.script, 0o777, "code\n").
			Write("/proc/331/comm", 0o444, "interp\n").
			Write("/proc/331/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/331/cmdline", 0o444, c.argv).
			Symlink("/opt/w", "/proc/331/cwd")
		ex, reason := scan(env.Target())
		if !ex || !strings.Contains(reason, c.script+" is writable") || strings.Count(reason, "severity:") != 1 {
			t.Fatalf("%q: exactly the script %s must be reported: %v %s", c.argv, c.script, ex, reason)
		}
	}
}

func TestInlineCodeAndAwkProgramNotMistakenForScript(t *testing.T) {
	// Create writable files with the same names as inline code tokens in cwd to prove
	// -c, -e, -m and inline awk programs are never stat'd as script files.
	env := probetest.New(t).
		Write("/bin/bash", 0o755, "ELF").
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/usr/bin/awk", 0o755, "ELF").
		Write("/tmp/evil", 0o777, "decoy").
		Write("/tmp/http.server", 0o777, "decoy").
		Write("/proc/250/comm", 0o444, "bash\n").
		Write("/proc/250/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/250/cmdline", 0o444, "/bin/bash\x00-c\x00evil\x00").
		Symlink("/tmp", "/proc/250/cwd").
		Write("/proc/251/comm", 0o444, "python3\n").
		Write("/proc/251/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/251/cmdline", 0o444, "/usr/bin/python3\x00-m\x00http.server\x00").
		Symlink("/tmp", "/proc/251/cwd").
		Write("/proc/252/comm", 0o444, "awk\n").
		Write("/proc/252/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/tmp/awkdata", 0o777, "decoy data file").
		Write("/proc/252/cmdline", 0o444, "/usr/bin/awk\x00evil\x00/opt/data/awkdata\x00").
		Write("/opt/data/awkdata", 0o777, "decoy data file").
		Symlink("/tmp", "/proc/252/cwd")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("inline -c/-m/awk code tokens must not be treated as script files: %s", reason)
	}
}

func TestContainerProcessInSeparateRootOrCgroupSkipped(t *testing.T) {
	// A container process running "/tmp/app.py" inside its own rootfs must not
	// match a world-writable "/tmp/app.py" on the host.
	otherRoot := t.TempDir()
	env := probetest.New(t).
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/tmp/app.py", 0o777, "host decoy\n").
		Write("/proc/self/cgroup", 0o444, "0::/user.slice/session-1.scope\n").
		Write("/proc/300/comm", 0o444, "python3\n").
		Write("/proc/300/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/300/cmdline", 0o444, "/usr/bin/python3\x00/tmp/app.py\x00").
		Write("/proc/300/cgroup", 0o444, "0::/machine.slice/libpod-abcdef123456.scope/container\n").
		Symlink(otherRoot, "/proc/300/root")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("container process with different /proc/<pid>/root must be skipped: %s", reason)
	}

	// Also verify the non-root cgroup fallback (no /proc/<pid>/root symlink readable).
	env2 := probetest.New(t).
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/tmp/app.py", 0o777, "host decoy\n").
		Write("/proc/self/cgroup", 0o444, "0::/user.slice/session-1.scope\n").
		Write("/proc/301/comm", 0o444, "python3\n").
		Write("/proc/301/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/301/cmdline", 0o444, "/usr/bin/python3\x00/tmp/app.py\x00").
		Write("/proc/301/cgroup", 0o444, "0::/system.slice/docker-99887766.scope\n")

	if ex, reason := scan(env2.Target()); ex {
		t.Fatalf("container process in docker cgroup must be skipped on host scan: %s", reason)
	}
}

func TestNonRootProcessEscalatesToThatUserHigh(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown file")
	}
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "svc": 1001, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "svc": 1001, "bob": 1002}).
		WriteOwned("/opt/svc/worker.py", 0o666, 1001, 1001, "print(1)\n").
		Write("/usr/bin/python3", 0o755, "ELF").
		Write("/proc/400/comm", 0o444, "python3\n").
		Write("/proc/400/status", 0o444, "Uid:\t1001\t1001\t1001\t1001\n").
		Write("/proc/400/cmdline", 0o444, "/usr/bin/python3\x00/opt/svc/worker.py\x00")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "HIGH") || !strings.Contains(reason, "-> svc") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("non-root process writable script must be HIGH gaining svc: %v %s", ex, reason)
	}
}

func TestWorkerPoolDeduplicatedToSingleFinding(t *testing.T) {
	env := probetest.New(t).
		Write("/opt/app/worker", 0o777, "ELF").
		Write("/proc/500/comm", 0o444, "worker\n").
		Write("/proc/500/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/500/cmdline", 0o444, "/opt/app/worker\x00").
		Write("/proc/501/comm", 0o444, "worker\n").
		Write("/proc/501/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/501/cmdline", 0o444, "/opt/app/worker\x00")

	ex, reason := scan(env.Target())
	if !ex || strings.Count(reason, "/opt/app/worker is writable") != 1 {
		t.Fatalf("duplicate worker processes must produce exactly one finding: %v %s", ex, reason)
	}
}

func TestHidePIDNonRootReturnsUnavailable(t *testing.T) {
	env := probetest.New(t).
		WithMounts(
			"/dev/sda1 / ext4 rw,relatime 0 0",
			"proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=2 0 0",
		).
		Write("/proc/self/status", 0o444, "Uid:\t1001\t1001\t1001\t1001\n")

	ex, reason := scan(env.Target())
	if ex {
		t.Fatalf("hidepid with no visible findings must not be exploitable: %s", reason)
	}
	if _, unavail := probe.IsUnavailable(reason); !unavail {
		t.Fatalf("hidepid for non-root must return probe.Unavailable (error, not false), got: %q", reason)
	}
}

func TestShellOptionValueNotMistakenForScript(t *testing.T) {
	// "bash -o pipefail run.sh": "pipefail" is the option value; the script is run.sh.
	env := probetest.New(t).
		Write("/bin/bash", 0o755, "ELF").
		Write("/opt/w/pipefail", 0o777, "decoy").
		Write("/opt/w/run.sh", 0o755, "#!/bin/sh\n").
		Write("/proc/260/comm", 0o444, "bash\n").
		Write("/proc/260/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/260/cmdline", 0o444, "/bin/bash\x00-o\x00pipefail\x00run.sh\x00").
		Symlink("/bin/bash", "/proc/260/exe").
		Symlink("/opt/w", "/proc/260/cwd")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("-o option value must not be treated as the script: %s", reason)
	}
}

func TestShellOptionFormsResolveRealScript(t *testing.T) {
	// The writable decoys share the option-value names; the real script is
	// root-owned 0755 and must be the only file inspected (so the scan is quiet).
	for _, argv := range []string{
		"/bin/bash\x00+o\x00histexpand\x00run.sh\x00",
		"/bin/bash\x00-eo\x00pipefail\x00run.sh\x00",
		"/bin/bash\x00+x\x00run.sh\x00",
	} {
		env := probetest.New(t).
			Write("/bin/bash", 0o755, "ELF").
			Write("/opt/w/histexpand", 0o777, "decoy").
			Write("/opt/w/pipefail", 0o777, "decoy").
			Write("/opt/w/+o", 0o777, "decoy").
			Write("/opt/w/+x", 0o777, "decoy").
			Write("/opt/w/run.sh", 0o755, "#!/bin/sh\n").
			Write("/proc/270/comm", 0o444, "bash\n").
			Write("/proc/270/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/270/cmdline", 0o444, argv).
			Symlink("/bin/bash", "/proc/270/exe").
			Symlink("/opt/w", "/proc/270/cwd")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q: option tokens must not be treated as the script: %s", argv, reason)
		}
	}

	// And the real script is still found after those options when it is writable.
	env := probetest.New(t).
		Write("/bin/bash", 0o755, "ELF").
		Write("/opt/w/run.sh", 0o777, "#!/bin/sh\n").
		Write("/proc/271/comm", 0o444, "bash\n").
		Write("/proc/271/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/271/cmdline", 0o444, "/bin/bash\x00+o\x00histexpand\x00-eo\x00pipefail\x00run.sh\x00").
		Symlink("/bin/bash", "/proc/271/exe").
		Symlink("/opt/w", "/proc/271/cwd")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/w/run.sh") {
		t.Fatalf("writable script after option tokens must be reported: %v %s", ex, reason)
	}
}

func TestShellStdinScriptArgsNotReported(t *testing.T) {
	for _, argv := range []string{
		"/bin/bash\x00-s\x00/opt/w/arg\x00",
		"/bin/bash\x00-xs\x00/opt/w/arg\x00",
	} {
		env := probetest.New(t).
			Write("/bin/bash", 0o755, "ELF").
			Write("/opt/w/arg", 0o777, "positional parameter, not a script").
			Write("/proc/280/comm", 0o444, "bash\n").
			Write("/proc/280/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/280/cmdline", 0o444, argv).
			Symlink("/bin/bash", "/proc/280/exe")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q: bash -s reads stdin; its argument is not a script: %s", argv, reason)
		}
	}
}

func TestPerlAndRubyOptionValues(t *testing.T) {
	cases := []struct{ argv, script string }{
		{"/usr/bin/perl\x00-C\x00/opt/w/run.pl\x00", "/opt/w/run.pl"},          // perl -C takes no value
		{"/usr/bin/ruby\x00-E\x00UTF-8\x00/opt/w/run.rb\x00", "/opt/w/run.rb"}, // ruby -E is --encoding
	}
	for _, c := range cases {
		env := probetest.New(t).
			Write("/usr/bin/perl", 0o755, "ELF").
			Write("/usr/bin/ruby", 0o755, "ELF").
			Write(c.script, 0o777, "code\n").
			Write("/proc/290/comm", 0o444, "interp\n").
			Write("/proc/290/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/290/cmdline", 0o444, c.argv)
		if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, c.script) {
			t.Fatalf("%q: script %s must be found: %v %s", c.argv, c.script, ex, reason)
		}
	}
}

func TestTmpScriptOfProcessInOtherMountNSSkipped(t *testing.T) {
	// A PrivateTmp service running /tmp/job.sh sees its own /tmp, not the host's.
	env := probetest.New(t).
		Write("/bin/bash", 0o755, "ELF").
		Write("/tmp/job.sh", 0o777, "host decoy\n").
		Write("/proc/295/comm", 0o444, "bash\n").
		Write("/proc/295/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/295/cmdline", 0o444, "/bin/bash\x00/tmp/job.sh\x00").
		Symlink("/bin/bash", "/proc/295/exe").
		Symlink("mnt:[4026531840]", "/proc/self/ns/mnt").
		Symlink("mnt:[4026532999]", "/proc/295/ns/mnt")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("/tmp path of a process in another mount namespace must be skipped: %s", reason)
	}

	same := probetest.New(t).
		Write("/bin/bash", 0o755, "ELF").
		Write("/tmp/job.sh", 0o777, "script\n").
		Write("/proc/296/comm", 0o444, "bash\n").
		Write("/proc/296/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/296/cmdline", 0o444, "/bin/bash\x00/tmp/job.sh\x00").
		Symlink("/bin/bash", "/proc/296/exe").
		Symlink("mnt:[4026531840]", "/proc/self/ns/mnt").
		Symlink("mnt:[4026531840]", "/proc/296/ns/mnt")
	if ex, reason := scan(same.Target()); !ex || !strings.Contains(reason, "/tmp/job.sh") {
		t.Fatalf("/tmp script of a process in the same mount namespace must be reported: %v %s", ex, reason)
	}
}

func TestCrioAndLxdCgroupProcessesSkippedInFallback(t *testing.T) {
	for _, cg := range []string{
		"0::/kubepods.slice/crio-0123abcd.scope\n",
		"0::/lxc.payload.web/system.slice/app.service\n",
		"0::/machine.slice/machine-guest.scope/payload\n",
	} {
		env := probetest.New(t).
			Write("/usr/bin/python3", 0o755, "ELF").
			Write("/opt/app.py", 0o777, "host decoy\n").
			Write("/proc/self/cgroup", 0o444, "0::/user.slice/session-1.scope\n").
			Write("/proc/310/comm", 0o444, "python3\n").
			Write("/proc/310/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/310/cmdline", 0o444, "/usr/bin/python3\x00/opt/app.py\x00").
			Write("/proc/310/cgroup", 0o444, cg)
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q: container process must be skipped: %s", cg, reason)
		}
	}
}

func TestTmpScriptSameMountNSProvenByMountinfoWhenNsLinkUnreadable(t *testing.T) {
	// L-03: a non-root scan cannot readlink another user's /proc/<pid>/ns/mnt, but
	// /proc/<pid>/mountinfo is world-readable. Identical mount tables (system-wide
	// unique mount IDs) prove the same mount namespace, so the host /tmp file is
	// the one the process runs; any difference or read failure stays skipped.
	const host = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"23 22 0:21 / /tmp rw,nosuid,nodev shared:5 - tmpfs tmpfs rw\n"
	const private = "811 790 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"812 811 8:1 /tmp/systemd-private-abc-job.service-x/tmp /tmp rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
	build := func(self, other string) probe.Target {
		env := probetest.New(t).
			Write("/tmp/job.sh", 0o777, "script\n").
			Write("/proc/297/comm", 0o444, "sh\n").
			Write("/proc/297/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/297/cmdline", 0o444, "sh\x00/tmp/job.sh\x00")
		if self != "" {
			env.Write("/proc/self/mountinfo", 0o444, self)
		}
		if other != "" {
			env.Write("/proc/297/mountinfo", 0o444, other)
		}
		return env.Target()
	}

	if ex, reason := scan(build(host, host)); !ex || !strings.Contains(reason, "/tmp/job.sh") || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("identical mountinfo (same mount namespace) must report the /tmp script: %v %s", ex, reason)
	}
	for name, mi := range map[string][2]string{
		"private-tmp":      {host, private},
		"other-unreadable": {host, ""},
		"self-unreadable":  {"", host},
		"both-empty":       {"", ""},
	} {
		if ex, reason := scan(build(mi[0], mi[1])); ex {
			t.Fatalf("%s: /tmp script not provably in our mount namespace must be skipped: %s", name, reason)
		}
	}
}

func TestLongOptionsAndValueFlagsNeverShiftTheScript(t *testing.T) {
	// php --name=value / --name value, node non-boolean long options, python2 -Q,
	// ruby -X (alias of -C) and ruby long options with values, php -f=/-d=/-c=.
	// A data file or option value must never be reported as the script.
	for _, argv := range []string{
		"/usr/bin/php\x00--run=sleep(99);\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00--run\x00sleep(99);\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00--process-code=echo 1;\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00--process-begin=echo 1;\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00--process-end=echo 1;\x00/opt/d/data.log\x00",
		"/usr/bin/php\x00--unknown-opt\x00/opt/d/data.log\x00",
		"/usr/bin/node\x00--redirect-warnings\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--title\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--env-file\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--report-dir\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--diagnostic-dir\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--icu-data-dir\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--openssl-config\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/node\x00--watch-path\x00/opt/d/data.log\x00/opt/w/real.js\x00",
		"/usr/bin/python2\x00-Q\x00/opt/d/data.log\x00/opt/w/real.py\x00",
		"/usr/bin/python3\x00--unknown-opt\x00/opt/d/data.log\x00",
		"/usr/bin/ruby\x00-X\x00/opt/d/data.log\x00/opt/w/real.rb\x00",
		"/usr/bin/ruby\x00--encoding\x00/opt/d/data.log\x00/opt/w/real.rb\x00",
		"/usr/bin/ruby\x00--crash-report\x00/opt/d/data.log\x00/opt/w/real.rb\x00",
		"/usr/bin/perl\x00--unknown-opt\x00/opt/d/data.log\x00",
	} {
		env := probetest.New(t).
			Write("/opt/d/data.log", 0o666, "data, NOT a script").
			Write("/opt/w/real.js", 0o644, "x").
			Write("/opt/w/real.py", 0o644, "x").
			Write("/opt/w/real.rb", 0o644, "x").
			Write("/proc/340/comm", 0o444, "interp\n").
			Write("/proc/340/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/340/cmdline", 0o444, argv).
			Symlink("/opt/w", "/proc/340/cwd")
		if ex, reason := scan(env.Target()); ex {
			t.Fatalf("%q: the data file / option value must not be reported as the script: %s", argv, reason)
		}
	}

	// Positive controls: the real script is still found, and is the only finding.
	for _, c := range []struct{ argv, script string }{
		{"/usr/bin/php\x00--file=/opt/w/real.php\x00/opt/d/data.log\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00--file\x00/opt/w/real.php\x00/opt/d/data.log\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00--process-file=/opt/w/real.php\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00--define=memory_limit=1G\x00/opt/w/real.php\x00/opt/d/data.log\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00--define\x00new\x00/opt/w/real.php\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00-f=/opt/w/real.php\x00/opt/d/data.log\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00-f=\x00/opt/w/real.php\x00/opt/d/data.log\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00-d=x=1\x00/opt/w/real.php\x00", "/opt/w/real.php"},
		{"/usr/bin/php\x00-c=/etc/php.ini\x00/opt/w/real.php\x00", "/opt/w/real.php"},
		{"/usr/bin/python2\x00-Q\x00new\x00/opt/w/real.py\x00/opt/d/data.log\x00", "/opt/w/real.py"},
		{"/usr/bin/python2\x00-Qnew\x00/opt/w/real.py\x00", "/opt/w/real.py"},
		{"/usr/bin/python3\x00--check-hash-based-pycs\x00new\x00/opt/w/real.py\x00", "/opt/w/real.py"},
		{"/usr/bin/python3\x00--check-hash-based-pycs=always\x00/opt/w/real.py\x00", "/opt/w/real.py"},
		{"/usr/bin/ruby\x00-X\x00new\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/ruby\x00-X/opt\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/ruby\x00--encoding\x00new\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/ruby\x00--encoding=UTF-8\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/ruby\x00--disable\x00new\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/ruby\x00--backtrace-limit=5\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/ruby\x00--verbose\x00/opt/w/real.rb\x00", "/opt/w/real.rb"},
		{"/usr/bin/node\x00--inspect\x00/opt/w/real.js\x00/opt/d/data.log\x00", "/opt/w/real.js"},
		{"/usr/bin/node\x00--max-old-space-size=512\x00/opt/w/real.js\x00", "/opt/w/real.js"},
		{"/usr/bin/node\x00--require\x00new\x00/opt/w/real.js\x00", "/opt/w/real.js"},
	} {
		env := probetest.New(t).
			Write("/opt/d/data.log", 0o666, "data, NOT a script").
			Write("/opt/w/new", 0o666, "decoy option value").
			Write(c.script, 0o777, "code\n").
			Write("/proc/341/comm", 0o444, "interp\n").
			Write("/proc/341/status", 0o444, "Uid:\t0\t0\t0\t0\n").
			Write("/proc/341/cmdline", 0o444, c.argv).
			Symlink("/opt/w", "/proc/341/cwd")
		ex, reason := scan(env.Target())
		if !ex || !strings.Contains(reason, c.script+" is writable") || strings.Count(reason, "severity:") != 1 {
			t.Fatalf("%q: exactly the script %s must be reported: %v %s", c.argv, c.script, ex, reason)
		}
	}
}

// --- Cluster 4: Python interpreter library-path hijack by a running process ---

func TestProcPythonStdlibModuleHijack(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0}).
		WithGroups(map[string]int{"root": 0}).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o644, "# os\n").
		Write("/usr/lib/python3.12/ftplib.py", 0o666, "# writable\n").
		Write("/opt/j.py", 0o644, "import ftplib\n").
		Write("/proc/300/comm", 0o444, "python3.12\n").
		Write("/proc/300/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/300/cmdline", 0o444, "/usr/bin/python3.12\x00/opt/j.py\x00").
		Symlink("/usr/bin/python3.12", "/proc/300/exe")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python3.12/ftplib.py") {
		t.Fatalf("proc python stdlib hijack missed: %v %q", ex, reason)
	}
	if strings.Contains(reason, "/usr/lib/python3.12/os.py") {
		t.Fatalf("frozen os.py (py3.12) must not be reported: %q", reason)
	}
}

func TestProcPythonCleanStdlibQuiet(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0}).
		WithGroups(map[string]int{"root": 0}).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o644, "# os\n").
		Write("/usr/lib/python3.12/ftplib.py", 0o644, "# read-only\n").
		Write("/opt/j.py", 0o644, "import ftplib\n").
		Write("/proc/300/comm", 0o444, "python3.12\n").
		Write("/proc/300/status", 0o444, "Uid:\t0\t0\t0\t0\n").
		Write("/proc/300/cmdline", 0o444, "/usr/bin/python3.12\x00/opt/j.py\x00").
		Symlink("/usr/bin/python3.12", "/proc/300/exe")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("read-only python stdlib must be clean: %q", reason)
	}
}
