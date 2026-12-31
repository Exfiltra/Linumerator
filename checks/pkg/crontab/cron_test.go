package crontab

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func newEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001, "bob": 1002}).
		WithGroups(map[string]int{"root": 0, "alice": 1001, "bob": 1002, "staff": 50}).
		Mkdir("/etc/cron.d", 0o755).
		Mkdir("/etc/cron.daily", 0o755).
		Mkdir("/var/spool/cron/crontabs", 0o1730).
		Mkdir("/opt", 0o755).
		Write("/etc/crontab", 0o644, "17 *	* * *	root	cd / && run-parts --report /etc/cron.hourly\n")
}

func TestCleanCronPasses(t *testing.T) {
	if ex, reason := scan(newEnv(t).Target()); ex {
		t.Fatalf("stock cron reported: %s", reason)
	}
}

func TestAlignedRootJobWithWritableScript(t *testing.T) {
	// The classic missed case: columns aligned with several spaces.
	env := newEnv(t).
		Write("/opt/backup.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/cron.d/backup", 0o644, "*/5 * * * * root    /opt/backup.sh\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/backup.sh") {
		t.Fatalf("aligned root cron job missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "runs as root") {
		t.Errorf("expected exploit command: %s", reason)
	}
}

func TestSingleSpaceAndTabEntries(t *testing.T) {
	for _, line := range []string{
		"*/5 * * * * root /opt/x.sh\n",
		"*/5 * * * *\troot\t/opt/x.sh\n",
	} {
		env := newEnv(t).
			Write("/opt/x.sh", 0o777, "#!/bin/sh\n").
			Write("/etc/cron.d/j", 0o644, line)
		if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/x.sh") {
			t.Fatalf("entry %q missed: %v %q", line, ex, reason)
		}
	}
}

func TestRebootEntry(t *testing.T) {
	env := newEnv(t).
		Write("/opt/boot.sh", 0o777, "#!/bin/sh\n").
		Write("/etc/cron.d/boot", 0o644, "@reboot root /opt/boot.sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/boot.sh") {
		t.Fatalf("@reboot entry missed: %v %q", ex, reason)
	}
}

func TestNonWritableScriptIsClean(t *testing.T) {
	env := newEnv(t).
		Write("/opt/safe.sh", 0o755, "#!/bin/sh\n").
		Write("/etc/cron.d/safe", 0o644, "* * * * * root /opt/safe.sh\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root-owned 0755 script is not exploitable: %s", reason)
	}
}

func TestUserToUserViaSpoolCrontab(t *testing.T) {
	// alice's crontab runs a script bob can write: bob escalates to alice.
	env := newEnv(t).
		WriteOwned("/opt/alice-job.sh", 0o775, 1001, 50, "#!/bin/sh\n"). // group staff writable
		WriteOwned("/var/spool/cron/crontabs/alice", 0o600, 1001, 1001, "* * * * * /opt/alice-job.sh\n").
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\nstaff:x:50:bob\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("user-to-user cron escalation missed: %q", reason)
	}
	if !strings.Contains(reason, "-> alice") || !strings.Contains(reason, "/opt/alice-job.sh") {
		t.Errorf("expected escalation to alice: %s", reason)
	}
}

func TestRhelSpoolCrontabWritableScript(t *testing.T) {
	// The Issue 1 regression: on RHEL-family hosts per-user crontabs live in
	// /var/spool/cron/<user> (no "crontabs" level). This is the case the bug hid: a
	// clean 0600 crontab (how cron actually stores it — anything looser is refused
	// with "BAD FILE MODE") whose job runs a writable script. The job runs as alice,
	// so a script bob can write is a user-to-user escalation. Verified on CentOS.
	env := newEnv(t).
		WriteOwned("/opt/alice-job.sh", 0o775, 1001, 50, "#!/bin/sh\n"). // group staff writable
		WriteOwned("/var/spool/cron/alice", 0o600, 1001, 1001, "* * * * * /opt/alice-job.sh\n").
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\nstaff:x:50:bob\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("RHEL per-user cron escalation missed: %q", reason)
	}
	if !strings.Contains(reason, "-> alice") || !strings.Contains(reason, "/opt/alice-job.sh") {
		t.Errorf("expected escalation to alice via the RHEL spool path: %s", reason)
	}
}

func TestDebianSpoolNotReadTwice(t *testing.T) {
	// Scanning both spool layouts must not double-count on Debian: /var/spool/cron
	// contains the "crontabs" subdirectory, which is skipped as a directory, so the
	// Debian crontab is read exactly once. (dedupe() is a further backstop.)
	env := newEnv(t).
		WriteOwned("/opt/alice-job.sh", 0o775, 1001, 50, "#!/bin/sh\n").
		WriteOwned("/var/spool/cron/crontabs/alice", 0o600, 1001, 1001, "* * * * * /opt/alice-job.sh\n").
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\nstaff:x:50:bob\n")

	_, reason := scan(env.Target())
	if n := strings.Count(reason, "(/var/spool/cron/crontabs/alice)"); n != 1 {
		t.Fatalf("Debian spool crontab counted %d times, want 1: %s", n, reason)
	}
}

func TestWorldWritableSpoolFileNotReported(t *testing.T) {
	// A world-writable (non-0600) spool crontab is NOT a path, even when a non-owner
	// can reach and write it: cron refuses any spool crontab that is group- or
	// world-writable ("INSECURE MODE (mode 0600 expected)") and never runs it, so a
	// planted job would not execute (VM-verified on Ubuntu, CentOS, Kali, AlmaLinux).
	// The spool dir is 1730 root:crontab (Debian/Ubuntu); bob is in group crontab, so
	// he can search it and write the 0666 file - yet it is still not reportable.
	env := newEnv(t).
		WithGroups(map[string]int{"crontab": 107}).
		Write("/etc/group", 0o644, "root:x:0:\nalice:x:1001:\nbob:x:1002:\nstaff:x:50:\ncrontab:x:107:bob\n").
		Chown("/var/spool/cron/crontabs", 0, 107).
		Chmod("/var/spool/cron/crontabs", 0o1730).
		WriteOwned("/var/spool/cron/crontabs/alice", 0o666, 1001, 1001, "* * * * * /bin/true\n")
	ex, reason := scan(env.Target())
	if ex {
		t.Fatalf("world-writable spool crontab should be suppressed (cron ignores non-0600), got: %v %q", ex, reason)
	}
}

func TestWritableSpoolFileBehindStockSpoolDirNotReported(t *testing.T) {
	// Stock Ubuntu: 1730 root:crontab with no members; stock RHEL: /var/spool/cron
	// 0700 root:root. Either way nobody but root and alice reaches the file
	// (both VM-verified), so a 0666 mode alone is not a finding.
	for _, layout := range []struct {
		name string
		dir  string
		mode os.FileMode
		gid  int
	}{
		{"debian", "/var/spool/cron/crontabs", 0o1730, 107},
		{"rhel", "/var/spool/cron", 0o700, 0},
	} {
		t.Run(layout.name, func(t *testing.T) {
			env := newEnv(t).
				WithGroups(map[string]int{"crontab": 107}).
				Mkdir(layout.dir, 0o755).
				Chown(layout.dir, 0, layout.gid).
				Chmod(layout.dir, layout.mode).
				WriteOwned(layout.dir+"/alice", 0o666, 1001, 1001, "* * * * * /bin/true\n")
			if ex, reason := scan(env.Target()); ex {
				t.Fatalf("unreachable spool crontab reported: %s", reason)
			}
		})
	}
}

func TestOrphanOwnerDoesNotPanic(t *testing.T) {
	// Script owned by a uid with no account: the old code dereferenced nil here.
	env := newEnv(t).
		WriteOwned("/opt/orphan.sh", 0o777, 4242, 0, "#!/bin/sh\n").
		Write("/etc/cron.d/orphan", 0o644, "* * * * * root /opt/orphan.sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/orphan.sh") {
		t.Fatalf("orphan-owned writable script: %v %q", ex, reason)
	}
}

func TestWritableRunPartsScript(t *testing.T) {
	env := newEnv(t).Write("/etc/cron.daily/backup", 0o777, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/etc/cron.daily/backup") {
		t.Fatalf("writable run-parts script missed: %v %q", ex, reason)
	}
}

func TestDottedRunPartsScriptSkipped(t *testing.T) {
	// A ".dpkg-old" packaging leftover is a Debian artifact, and Debian run-parts
	// skips any dotted name.
	env := newEnv(t).
		Write("/etc/debian_version", 0o644, "kali-rolling\n").
		Write("/etc/cron.daily/backup.dpkg-old", 0o777, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("run-parts ignores dotted names; should be clean: %s", reason)
	}
}

func TestRunPartsDottedScriptReportedOnCronie(t *testing.T) {
	// RHEL/Fedora run-parts runs /etc/cron.daily/backup.sh (a dotted name), so a
	// world-writable one must be reported when the host is not Debian.
	env := newEnv(t).Write("/etc/cron.daily/backup.sh", 0o777, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/etc/cron.daily/backup.sh") {
		t.Fatalf("a writable dotted cron.daily script must be reported on cronie, got ex=%v: %s", ex, reason)
	}
}

func TestRunPartsDottedScriptIgnoredOnDebian(t *testing.T) {
	// Control: on Debian the same backup.sh is skipped (strict run-parts naming).
	env := newEnv(t).
		Write("/etc/debian_version", 0o644, "kali-rolling\n").
		Write("/etc/cron.daily/backup.sh", 0o777, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "backup.sh") {
		t.Fatalf("a dotted cron.daily script must be ignored on Debian: %s", reason)
	}
}

func TestRunPartsSwpSkippedOnCronie(t *testing.T) {
	// RHEL run-parts skips a .swp (and ,/.cfsaved/,v) suffix, so a writable one is
	// not a run vector and must not be flagged even on cronie.
	env := newEnv(t).Write("/etc/cron.daily/backup.swp", 0o777, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "backup.swp") {
		t.Fatalf("a .swp run-parts script must be skipped on cronie: %s", reason)
	}
}

func TestRunPartsHashNameReportedOnCronie(t *testing.T) {
	// RHEL run-parts does NOT skip a leading '#', so a writable "#keepme" runs as
	// root and must be reported (cronSkipsName would wrongly skip it - run-parts
	// must use its own rule).
	env := newEnv(t).Write("/etc/cron.daily/#keepme", 0o777, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "#keepme") {
		t.Fatalf("a '#'-named run-parts script must be reported on cronie, got ex=%v: %s", ex, reason)
	}
}

func TestShellScriptIsNotParsedAsCron(t *testing.T) {
	// A cron.d file that is actually a shell script must not yield phantom jobs.
	env := newEnv(t).Write("/etc/cron.d/notcron", 0o644,
		"#!/bin/sh\nif [ -x /usr/sbin/anacron ]; then exit 0; fi\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("shell lines parsed as cron: %s", reason)
	}
}

func TestRedirectToDevNullIsNotAFinding(t *testing.T) {
	// "command -v x > /dev/null && x" (the stock sysstat job): /dev/null is a
	// world-writable char device, not a script the job runs. It must not fire.
	env := newEnv(t)
	env.Mkdir("/dev", 0o755).Write("/dev/null", 0o666, "")
	env.Write("/etc/cron.d/sysstat", 0o644, "*/10 * * * * root command -v sa1 > /dev/null && sa1 1 1\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a /dev/null redirect target was flagged: %s", reason)
	}
}

func TestCronWildcardInjectionFlagged(t *testing.T) {
	// #2(a): the glob directory (/var/www after the cd) must be attacker-writable for
	// the argument-injection attack to work - here world-writable - so it fires.
	env := newEnv(t).Write("/etc/cron.d/backup", 0o644, "0 2 * * * root cd /var/www && tar czf /root/bak.tgz *\n")
	env.Mkdir("/var/www", 0o777)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "wildcard") || !strings.Contains(reason, "tar") {
		t.Fatalf("tar-with-wildcard cron over a writable dir should be flagged: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("wildcard injection is conditional -> HIGH: %q", reason)
	}
}

func TestCronWildcardInNonWritableDirNotFlagged(t *testing.T) {
	// #2(a): same job, but the glob directory is NOT attacker-writable (root:root
	// 0755) - no crafted filename can be planted, so it must not fire.
	env := newEnv(t).Write("/etc/cron.d/backup", 0o644, "0 2 * * * root cd /var/www && tar czf /root/bak.tgz *\n")
	env.Mkdir("/var/www", 0o755)
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "wildcard") {
		t.Fatalf("wildcard over a non-writable dir must not fire: %s", reason)
	}
}

func TestCronPathPrefixedGlobNotFlagged(t *testing.T) {
	// #2(b): tar over /var/www/* expands to /var/www/<name>, never an option-like
	// token, so it is not injectable even though the dir is writable.
	env := newEnv(t).Write("/etc/cron.d/backup", 0o644, "0 2 * * * root tar czf /root/bak.tgz /var/www/*\n")
	env.Mkdir("/var/www", 0o777)
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "wildcard") {
		t.Fatalf("path-prefixed glob is not injectable, must not fire: %s", reason)
	}
}

func TestCronQuotedGlobNotFlagged(t *testing.T) {
	// #2(c): '*' is single-quoted, so the shell never expands it - not injectable.
	env := newEnv(t).Write("/etc/cron.d/backup", 0o644, "0 2 * * * root cd /var/www && tar czf /root/bak.tgz '*'\n")
	env.Mkdir("/var/www", 0o777)
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "wildcard") {
		t.Fatalf("a quoted glob must not fire: %s", reason)
	}
}

func TestCronRmWildcardNotFlagged(t *testing.T) {
	// rm is not an argument-injection tool, so a wildcard with it is not a finding.
	env := probetest.New(t).Write("/etc/cron.d/clean", 0o644, "0 * * * * root rm -f /tmp/*\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("rm with a wildcard must not be flagged: %v %q", ex, reason)
	}
}

// --- regression: /etc/cron.d name rules are distro-dependent ---

func TestCronDottedNameIgnoredOnDebian(t *testing.T) {
	// On Debian-family cron a dotted name (a job disabled by renaming) never runs,
	// so a writable target under it must not be reported.
	env := newEnv(t).
		Write("/etc/debian_version", 0o644, "kali-rolling\n").
		Write("/etc/cron.d/backup.disabled", 0o644, "* * * * * root /opt/disabled.sh\n").
		Write("/opt/disabled.sh", 0o666, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "disabled") {
		t.Fatalf("a dotted (disabled) cron.d job was reported on Debian: %s", reason)
	}
}

func TestCronDottedNameReportedOnCronie(t *testing.T) {
	// On cronie (RHEL/Fedora: no /etc/debian_version) a mid-name dot does NOT
	// disable the job - cronie runs /etc/cron.d/backup.disabled - so hiding it
	// would be a false negative. It must be reported.
	env := newEnv(t).
		Write("/etc/cron.d/backup.disabled", 0o644, "* * * * * root /opt/disabled.sh\n").
		Write("/opt/disabled.sh", 0o666, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/disabled.sh") {
		t.Fatalf("a dotted cron.d job must be reported on cronie, got ex=%v: %s", ex, reason)
	}
}

func TestCronTrailingTildeIgnoredEverywhere(t *testing.T) {
	// A trailing "~" (an editor backup) is skipped by both Debian cron and cronie,
	// so a job in it must not be reported regardless of distro.
	for _, debian := range []bool{true, false} {
		env := newEnv(t).
			Write("/etc/cron.d/backup~", 0o644, "* * * * * root /opt/tildetgt.sh\n").
			Write("/opt/tildetgt.sh", 0o666, "#!/bin/sh\n")
		if debian {
			env = env.Write("/etc/debian_version", 0o644, "kali-rolling\n")
		}
		if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "tildetgt") {
			t.Fatalf("a trailing-~ cron.d job was reported (debian=%v): %s", debian, reason)
		}
	}
}

func TestCronLiveNameReported(t *testing.T) {
	// Control: a valid (dotless) name is reported on either distro.
	env := newEnv(t).
		Write("/etc/cron.d/backupjob", 0o644, "* * * * * root /opt/live.sh\n").
		Write("/opt/live.sh", 0o666, "#!/bin/sh\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/live.sh") {
		t.Fatalf("a live cron.d job should be reported, got ex=%v: %s", ex, reason)
	}
}

// --- Gap 1: writable parent directory lets the script be replaced ---

func TestWritableParentDirReplaceableScript(t *testing.T) {
	// backup.sh is root:root 0755 (not writable), but /opt/pub is world-writable and
	// not sticky, so an attacker can mv it aside and drop their own. Verified on CentOS.
	env := newEnv(t).
		Mkdir("/opt/pub", 0o777).
		Write("/opt/pub/backup.sh", 0o755, "#!/bin/sh\n").
		Write("/etc/cron.d/dirjob", 0o644, "* * * * * root /opt/pub/backup.sh\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/pub/backup.sh") || !strings.Contains(reason, "directory /opt/pub") {
		t.Fatalf("replaceable-via-writable-dir script missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "-> root") || !strings.Contains(reason, "severity: CRITICAL") {
		t.Errorf("a root cron script replaceable via its dir is root code-exec (CRITICAL): %s", reason)
	}
}

func TestStickyParentDirNotReplaceable(t *testing.T) {
	// A sticky world-writable dir (like /tmp) stops a non-owner from unlinking a
	// root-owned file, so the root script there is NOT replaceable: no finding.
	env := newEnv(t).
		Mkdir("/opt/stick", os.ModeSticky|0o777).
		Write("/opt/stick/s.sh", 0o755, "#!/bin/sh\n").
		Write("/etc/cron.d/stickjob", 0o644, "* * * * * root /opt/stick/s.sh\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root script in a sticky dir is not replaceable; should be clean: %s", reason)
	}
}

func TestOwnWritableFileNotAlsoReportedAsDir(t *testing.T) {
	// When the script itself is writable, only the file finding is emitted, not a
	// duplicate parent-directory finding.
	env := newEnv(t).
		Mkdir("/opt/pub2", 0o777).
		Write("/opt/pub2/w.sh", 0o666, "#!/bin/sh\n"). // world-writable file in a writable dir
		Write("/etc/cron.d/dupjob", 0o644, "* * * * * root /opt/pub2/w.sh\n")

	_, reason := scan(env.Target())
	if n := strings.Count(reason, "/opt/pub2/w.sh"); n == 0 {
		t.Fatalf("writable script missed: %s", reason)
	}
	if strings.Contains(reason, "directory /opt/pub2") {
		t.Errorf("parent-dir finding must not duplicate the file finding: %s", reason)
	}
}

// --- Gap 2: relative command resolved through a writable custom PATH dir ---

func TestPathHijackViaWritableCustomPathDir(t *testing.T) {
	// alice's crontab sets PATH to include a world-writable /opt/wbin and runs a bare
	// "myjob.sh"; an attacker plants myjob.sh there and cron runs it as alice.
	// Verified on CentOS with a real cron tick (ran as uid=alice).
	env := newEnv(t).
		Mkdir("/opt/wbin", 0o777).
		WriteOwned("/var/spool/cron/crontabs/alice", 0o600, 1001, 1001,
			"PATH=/opt/wbin:/usr/bin\n* * * * * myjob.sh\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "myjob.sh") || !strings.Contains(reason, "/opt/wbin") {
		t.Fatalf("PATH hijack via custom crontab PATH missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "-> alice") {
		t.Errorf("the relative command runs as alice: %s", reason)
	}
	// /usr/bin is a default search dir owned by T-15: it must not be reported here.
	if strings.Contains(reason, "PATH entry /usr/bin") {
		t.Errorf("system PATH dirs are T-15's job, not T-07's: %s", reason)
	}
}

func TestNestedPathHijackInRootRunScript(t *testing.T) {
	// Lab Vector 2 (verified on the Ubuntu VM, ran as uid=0): a root cron sets PATH
	// with an attacker-owned first dir and runs an absolute, root-owned script that
	// calls 'tar' by bare name. The bare command is one hop inside the script; T-07
	// must follow it and flag the PATH hijack.
	env := newEnv(t).
		Mkdir("/home/alice/bin", 0o755).Chown("/home/alice/bin", 1001, 1001).
		Mkdir("/opt/scripts", 0o755).
		WriteOwned("/opt/scripts/collect.sh", 0o755, 0, 0,
			"#!/bin/bash\ncd /var/log\ntar -czf /var/backups/logs.tar.gz .\n").
		Write("/etc/cron.d/logcollect", 0o644,
			"PATH=/home/alice/bin:/usr/local/sbin:/usr/bin:/bin\n* * * * * root /opt/scripts/collect.sh\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "'tar'") || !strings.Contains(reason, "/home/alice/bin") {
		t.Fatalf("nested PATH hijack (bare tar inside a root script) missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "collect.sh") || !strings.Contains(reason, "-> root") {
		t.Errorf("finding should name the followed script and run as root: %s", reason)
	}
	if strings.Contains(reason, "PATH entry /usr/bin") {
		t.Errorf("system PATH dirs are T-15's job, not T-07's: %s", reason)
	}
}

func TestNestedScriptResetsPathNotFlagged(t *testing.T) {
	// If the followed script sets its own safe PATH before the bare command, the
	// writable crontab PATH no longer applies - no finding.
	env := newEnv(t).
		Mkdir("/home/alice/bin", 0o755).Chown("/home/alice/bin", 1001, 1001).
		Mkdir("/opt/scripts", 0o755).
		WriteOwned("/opt/scripts/collect.sh", 0o755, 0, 0,
			"#!/bin/bash\nPATH=/usr/bin:/bin\ntar -czf /tmp/a.tgz .\n").
		Write("/etc/cron.d/logcollect", 0o644,
			"PATH=/home/alice/bin:/usr/bin\n* * * * * root /opt/scripts/collect.sh\n")

	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "'tar'") {
		t.Fatalf("a script that resets PATH to safe dirs must not be flagged: %s", reason)
	}
}

func TestNestedBinaryTargetNotFollowed(t *testing.T) {
	// A compiled binary target (no shebang, no .sh) cannot be parsed, so T-07 does
	// not follow it: no finding, no crash.
	env := newEnv(t).
		Mkdir("/home/alice/bin", 0o755).Chown("/home/alice/bin", 1001, 1001).
		Mkdir("/opt/scripts", 0o755).
		WriteOwned("/opt/scripts/helper", 0o755, 0, 0, "\x7fELF\x02\x01\x01\x00not-a-script\x00tar\x00").
		Write("/etc/cron.d/j", 0o644,
			"PATH=/home/alice/bin:/usr/bin\n* * * * * root /opt/scripts/helper\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a binary target must not be followed/flagged: %s", reason)
	}
}

func TestWritableScriptNotAlsoFollowed(t *testing.T) {
	// When the called script is itself attacker-writable it is reported directly;
	// T-07 does not also follow it, so there is no duplicate nested finding.
	env := newEnv(t).
		Mkdir("/home/alice/bin", 0o755).Chown("/home/alice/bin", 1001, 1001).
		Mkdir("/opt/scripts", 0o755).
		WriteOwned("/opt/scripts/collect.sh", 0o666, 0, 0, "#!/bin/bash\ntar -czf /tmp/a.tgz .\n").
		Write("/etc/cron.d/j", 0o644,
			"PATH=/home/alice/bin:/usr/bin\n* * * * * root /opt/scripts/collect.sh\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/scripts/collect.sh is writable") {
		t.Fatalf("world-writable script should be reported directly: %v %q", ex, reason)
	}
	if strings.Contains(reason, "relative command 'tar'") {
		t.Errorf("an attacker-writable script must not also be followed (duplicate): %s", reason)
	}
}

func TestRelativeCommandWithDefaultPathNotFlagged(t *testing.T) {
	// A relative command and NO PATH= in the crontab resolves on the default search
	// path, which is T-15's responsibility; T-07 must not flag it (no duplication).
	env := newEnv(t).
		Write("/etc/cron.d/reljob", 0o644, "* * * * * root backup.sh\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("relative command on the default PATH is not T-07's finding: %s", reason)
	}
}

func TestBuiltinWithWritablePathNotFlagged(t *testing.T) {
	// 'cd' is a shell builtin, not resolved against PATH, so a writable PATH dir
	// cannot hijack it: no finding.
	env := newEnv(t).
		Mkdir("/opt/wbin2", 0o777).
		WriteOwned("/var/spool/cron/crontabs/bob", 0o600, 1002, 1002,
			"PATH=/opt/wbin2\n* * * * * cd /tmp\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a builtin is not PATH-hijackable; should be clean: %s", reason)
	}
}

func TestCronRedirectAndDataArgsNotExecutables(t *testing.T) {
	// #1: a redirect target (>> /var/log/job.log) and a data operand (tar's output
	// /backup/out.tar), even when group-writable, are NOT programs cron executes and
	// must not be reported as replaceable scripts. Only /usr/bin/tar is a real target
	// here, and it is root-owned and not writable.
	env := newEnv(t).
		WithUsers(map[string]int{"svc": 2000}).
		WithGroups(map[string]int{"grp": 2000})
	env.Mkdir("/usr/bin", 0o755)
	env.WriteOwned("/usr/bin/tar", 0o755, 0, 0, "ELF")
	env.WriteOwned("/backup/out.tar", 0o664, 0, 2000, "data") // group-writable data arg
	env.WriteOwned("/var/log/job.log", 0o664, 0, 2000, "log") // group-writable redirect target
	env.Write("/etc/cron.d/bk", 0o644,
		"0 2 * * * root /usr/bin/tar -czf /backup/out.tar /etc >> /var/log/job.log\n")
	if ex, reason := scan(env.Target()); ex && (strings.Contains(reason, "out.tar") || strings.Contains(reason, "job.log")) {
		t.Fatalf("data/redirect targets must not be flagged as scripts: %s", reason)
	}
}

func TestCronWrapperAndInterpreterTargetsStillCaught(t *testing.T) {
	// #1 must-not-regress: T-07 catches a writable script run through a wrapper
	// (timeout/nice/flock/env/sudo -u) or an interpreter exactly as it catches a
	// bare script. (All VM-confirmed caught today.)
	lines := []string{
		"* * * * * root timeout 300 /opt/job.sh",
		"* * * * * root nice -n 19 /opt/job.sh",
		"* * * * * root flock /var/lock/x /opt/job.sh",
		"* * * * * root /usr/bin/env bash /opt/x.sh",
		"* * * * * root sudo -u svc /opt/x.sh",
	}
	for _, line := range lines {
		env := newEnv(t).
			Write("/opt/job.sh", 0o666, "#!/bin/sh\n").
			Write("/opt/x.sh", 0o666, "#!/bin/sh\n").
			Write("/etc/cron.d/w", 0o644, line+"\n")
		ex, reason := scan(env.Target())
		if !ex || !(strings.Contains(reason, "/opt/job.sh") || strings.Contains(reason, "/opt/x.sh")) {
			t.Errorf("wrapper/interpreter target not caught for %q: ex=%v %s", line, ex, reason)
		}
	}
}

// --- Issue 5 (2026-12-20 second pass): wildcard check must continue past an unusable segment ---

func TestWildcardSecondSegmentStillChecked(t *testing.T) {
	// First segment's dir is not writable; the second, exploitable one must still fire.
	env := newEnv(t).
		Mkdir("/srv/safe", 0o755).
		Mkdir("/srv/upload", 0o777).
		Write("/etc/cron.d/job", 0o644,
			"* * * * * root cd /srv/safe && tar czf /b1.tgz * ; cd /srv/upload && tar czf /b2.tgz *\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/srv/upload") {
		t.Fatalf("second exploitable wildcard segment must be checked: %v %q", ex, reason)
	}
}

// --- Issue 6 (2026-12-20 second pass): SUSE per-user crontabs under /var/spool/cron/tabs ---

func TestSuseSpoolCrontabWritableScript(t *testing.T) {
	env := newEnv(t).
		Mkdir("/var/spool/cron/tabs", 0o700).
		WriteOwned("/opt/alice.sh", 0o777, 1001, 1001, "#!/bin/sh\n").
		WriteOwned("/var/spool/cron/tabs/alice", 0o600, 1001, 1001, "* * * * * /opt/alice.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> alice") || !strings.Contains(reason, "/opt/alice.sh") {
		t.Fatalf("SUSE tabs crontab escalation missed: %v %q", ex, reason)
	}
}

func TestSuseTabsNotReadTwice(t *testing.T) {
	env := newEnv(t).
		Mkdir("/var/spool/cron/tabs", 0o700).
		WriteOwned("/opt/alice.sh", 0o777, 1001, 1001, "#!/bin/sh\n").
		WriteOwned("/var/spool/cron/tabs/alice", 0o600, 1001, 1001, "* * * * * /opt/alice.sh\n")
	_, reason := scan(env.Target())
	if n := strings.Count(reason, "(/var/spool/cron/tabs/alice)"); n != 1 {
		t.Fatalf("SUSE tabs crontab counted %d times, want 1: %q", n, reason)
	}
}

// --- Coverage item 1 (2026-12-20): sticky dir owned by a non-root user is replaceable ---

func TestStickyDirOwnedByUserReplaceable(t *testing.T) {
	// In a sticky dir, only the dir owner (or file owner/root) can unlink a file. A
	// non-root dir owner can therefore replace a root-owned script that runs there.
	env := newEnv(t).
		Mkdir("/opt/astick", os.ModeSticky|0o777).
		Chown("/opt/astick", 1001, 1001). // owned by alice
		Write("/opt/astick/s.sh", 0o755, "#!/bin/sh\n").
		Write("/etc/cron.d/astickjob", 0o644, "* * * * * bob /opt/astick/s.sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "its owner alice") {
		t.Fatalf("sticky dir owned by a non-root user makes its files replaceable: %v %q", ex, reason)
	}
}

// --- Cluster 4: Python interpreter library-path hijack (FriendZone, Symfonos 3) ---

func TestCronPythonWritableStdlibModule(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/job.py", 0o644, "import ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root /usr/bin/python2.7 /opt/job.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("cron python stdlib hijack missed: %v %q", ex, reason)
	}
}

func TestCronPythonCleanStdlibQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o644, "# read-only stdlib module\n").
		Write("/opt/job.py", 0o644, "import ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root /usr/bin/python2.7 /opt/job.py\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("read-only stdlib module must be clean: %q", reason)
	}
}

// --- Cluster 5: git supply chain (Hunit) ---

func TestCronGitPullWritableHook(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Write("/opt/repo/.git/HEAD", 0o644, "ref: refs/heads/master\n").
		Write("/opt/repo/.git/config", 0o644, "[core]\n").
		Write("/opt/repo/.git/hooks/post-merge", 0o777, "#!/bin/sh\n").
		Write("/etc/cron.d/pull", 0o644, "* * * * * root git -C /opt/repo pull\n").
		WithCommands(map[string]string{"git": "git version 2.7.4\n"})
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/repo/.git/hooks/post-merge") {
		t.Fatalf("git pull writable hook missed: %v %q", ex, reason)
	}
}

func TestCronGitFetchDoesNotReportHook(t *testing.T) {
	// fetch runs no merge hook, so a writable (executable) post-merge is not a path
	// via fetch, even on a git that runs reference-transaction.
	env := newEnv(t).
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Write("/opt/repo/.git/HEAD", 0o644, "ref: refs/heads/master\n").
		Write("/opt/repo/.git/config", 0o644, "[core]\n").
		Write("/opt/repo/.git/hooks/post-merge", 0o777, "#!/bin/sh\n").
		Write("/etc/cron.d/fetch", 0o644, "* * * * * root git -C /opt/repo fetch\n").
		WithCommands(map[string]string{"git": "git version 2.52.0\n"})
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("git fetch must not report a merge hook: %q", reason)
	}
}

func gitFetchEnv(t *testing.T, hooksMode os.FileMode, gitVer string) *probetest.Env {
	e := newEnv(t).
		Mkdir("/opt/repo/.git/hooks", hooksMode).
		Write("/opt/repo/.git/HEAD", 0o644, "ref: refs/heads/master\n").
		Write("/opt/repo/.git/config", 0o644, "[core]\n").
		Write("/etc/cron.d/fetch", 0o644, "* * * * * root git -C /opt/repo fetch\n")
	if gitVer != "" {
		e = e.WithCommands(map[string]string{"git": gitVer})
	}
	return e
}

func TestCronGitFetchWritableHooksDirModernGit(t *testing.T) {
	// git >= 2.28: fetch runs reference-transaction on ref updates (VM: git 2.52 ran
	// a planted hook as uid 0 under a root fetch).
	ex, reason := scan(gitFetchEnv(t, 0o777, "git version 2.52.0\n").Target())
	if !ex || !strings.Contains(reason, "reference-transaction") || strings.Contains(reason, "unconfirmed") {
		t.Fatalf("fetch + writable hooks dir on git 2.52 missed or downgraded: %v %q", ex, reason)
	}
}

func TestCronGitFetchWritableRefTxHook(t *testing.T) {
	env := gitFetchEnv(t, 0o755, "git version 2.30.1\n").
		Write("/opt/repo/.git/hooks/reference-transaction", 0o777, "#!/bin/sh\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/repo/.git/hooks/reference-transaction") {
		t.Fatalf("writable reference-transaction hook via fetch missed: %v %q", ex, reason)
	}
}

func TestCronGitFetchOldGitClean(t *testing.T) {
	// git < 2.28 has no reference-transaction hook: fetch runs nothing plantable.
	if ex, reason := scan(gitFetchEnv(t, 0o777, "git version 2.7.4\n").Target()); ex {
		t.Fatalf("fetch on git 2.7.4 must be clean: %q", reason)
	}
}

func TestCronGitFetchUnknownGitUnconfirmed(t *testing.T) {
	ex, reason := scan(gitFetchEnv(t, 0o777, "").Target())
	if !ex || !strings.Contains(reason, "unconfirmed") || !strings.Contains(reason, "2.28") {
		t.Fatalf("fetch with unreadable git version must be kept as unconfirmed: %v %q", ex, reason)
	}
}

func TestCronGitPullWritableConfig(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Write("/opt/repo/.git/HEAD", 0o644, "ref: refs/heads/master\n").
		Write("/opt/repo/.git/config", 0o666, "[core]\n").
		Write("/etc/cron.d/pull", 0o644, "* * * * * root git -C /opt/repo pull\n").
		WithCommands(map[string]string{"git": "git version 2.7.4\n"})
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/repo/.git/config") {
		t.Fatalf("writable git config missed: %v %q", ex, reason)
	}
}

// --- Cluster 5: glob / directory execute-consumers (Topology, Inject) ---

func TestCronGnuplotGlobWritableDir(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/gnuplot", 0o777).
		Write("/etc/cron.d/plot", 0o644, "* * * * * root gnuplot /opt/gnuplot/*.plt\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "gnuplot") || !strings.Contains(reason, "/opt/gnuplot") {
		t.Fatalf("gnuplot glob consumer missed: %v %q", ex, reason)
	}
}

func TestCronRunPartsWritableDir(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/rp", 0o777).
		Write("/etc/cron.d/rp", 0o644, "* * * * * root run-parts /opt/rp\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/opt/rp") {
		t.Fatalf("run-parts dir consumer missed: %v %q", ex, reason)
	}
}

func TestCronGlobNonWritableDirClean(t *testing.T) {
	env := newEnv(t).
		Mkdir("/opt/gnuplot", 0o755).
		Write("/etc/cron.d/plot", 0o644, "* * * * * root gnuplot /opt/gnuplot/*.plt\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("gnuplot over a 0755 dir must be clean: %q", reason)
	}
}

func TestCronDataConsumerNotFlagged(t *testing.T) {
	// cat is a data-only consumer: a glob over a writable dir is not code execution.
	env := newEnv(t).
		Mkdir("/opt/data", 0o777).
		Write("/etc/cron.d/cat", 0o644, "* * * * * root cat /opt/data/*.log\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("data-only consumer (cat) must not be flagged: %q", reason)
	}
}

func TestCronGitPullNonExecHookNotReported(t *testing.T) {
	// A writable but NON-executable existing hook is inert: git runs only executable
	// hooks, and a non-owner cannot set the execute bit. The hooks dir here is 0755,
	// so no new hook can be planted either. VM-verified.
	env := newEnv(t).
		Mkdir("/opt/repo/.git/hooks", 0o755).
		Write("/opt/repo/.git/HEAD", 0o644, "ref: refs/heads/master\n").
		Write("/opt/repo/.git/config", 0o644, "[core]\n").
		Write("/opt/repo/.git/hooks/post-merge", 0o666, "#!/bin/sh\n").
		Write("/etc/cron.d/pull", 0o644, "* * * * * root git -C /opt/repo pull\n").
		WithCommands(map[string]string{"git": "git version 2.7.4\n"})
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("non-executable writable hook must not be reported: %q", reason)
	}
}

func TestCronGitPullWritableHooksDir(t *testing.T) {
	// A writable hooks DIRECTORY lets the actor plant a new, executable hook they own.
	env := newEnv(t).
		Mkdir("/opt/repo/.git/hooks", 0o777).
		Write("/opt/repo/.git/HEAD", 0o644, "ref: refs/heads/master\n").
		Write("/opt/repo/.git/config", 0o644, "[core]\n").
		Write("/etc/cron.d/pull", 0o644, "* * * * * root git -C /opt/repo pull\n").
		WithCommands(map[string]string{"git": "git version 2.7.4\n"})
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/repo/.git/hooks") {
		t.Fatalf("writable hooks directory missed: %v %q", ex, reason)
	}
}

// --- Shell globConsumerFindings regression tests (live Ubuntu 16.04 / CentOS 10 FPs) ---

func TestCronShellInlineAndDataArgGlobsQuiet(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
	}{
		{"sh -c glob", `/bin/sh -c 'rm -f /tmp/val_*.tmp'`},
		{"bash -ec glob", `/bin/bash -ec 'rm -f /tmp/val_*.tmp'`},
		{"bash -xc glob", `/bin/bash -xc 'rm -f /tmp/val_*.tmp'`},
		{"bash attached -c glob", `/bin/bash -c'rm -f /tmp/val_*.tmp'`},
		{"bash -s glob", `/bin/bash -s /var/tmp/val_*.log`},
		{"bash -o option then -c", `/bin/bash -o pipefail -c 'rm -f /tmp/val_*.tmp'`},
		{"bash +o option then -c", `/bin/bash +o pipefail -c 'rm -f /tmp/val_*.tmp'`},
		{"bash --rcfile then -c", `/bin/bash --rcfile /tmp/rc -c 'rm -f /tmp/val_*.tmp'`},
		{"bash data arg glob", `/bin/bash /opt/noop.sh /var/tmp/val_*.log`},
		{"bash -euo pipefail data arg glob", `/bin/bash -euo pipefail /opt/noop.sh /var/tmp/val_*.log`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newEnv(t).
				Mkdir("/tmp", 0o777).
				Mkdir("/var/tmp", 0o777).
				Write("/opt/noop.sh", 0o755, "#!/bin/sh\n").
				Write("/etc/cron.d/j", 0o644, "* * * * * root "+tc.cmd+"\n")
			if ex, reason := scan(env.Target()); ex {
				t.Fatalf("%s (%q) must not fire: %s", tc.name, tc.cmd, reason)
			}
		})
	}
}

func TestCronShellFirstPositionalGlobReported(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
	}{
		{"plain", `/bin/bash /opt/scripts/*.sh`},
		{"with data arg", `/bin/bash /opt/scripts/*.sh /var/tmp/ignored.log`},
		{"after --", `/bin/bash -- /opt/scripts/*.sh`},
		{"after -euo pipefail", `/bin/bash -euo pipefail /opt/scripts/*.sh /var/tmp/ignored.log`},
		{"after -onoclobber", `/bin/bash -onoclobber /opt/scripts/*.sh`},
		{"after --init-file", `/bin/bash --init-file /etc/profile /opt/scripts/*.sh`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newEnv(t).
				Mkdir("/opt/scripts", 0o777).
				Write("/etc/cron.d/j", 0o644, "* * * * * root "+tc.cmd+"\n")
			ex, reason := scan(env.Target())
			if !ex || !strings.Contains(reason, "/opt/scripts") {
				t.Fatalf("%s (%q) missed writable shell script glob: %v %q", tc.name, tc.cmd, ex, reason)
			}
		})
	}
}

func TestCronGnuplotGlobAfterOtherArgStillReported(t *testing.T) {
	// Non-shell consumers keep scanning all non-option operands.
	env := newEnv(t).
		Mkdir("/opt/plt", 0o777).
		Write("/opt/header.plt", 0o644, "# safe\n").
		Write("/etc/cron.d/plot", 0o644, "* * * * * root gnuplot /opt/header.plt /opt/plt/*.plt\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "gnuplot") || !strings.Contains(reason, "/opt/plt") {
		t.Fatalf("gnuplot second-operand glob missed: %v %q", ex, reason)
	}
}

// --- Python relative script and shebang regression tests (live Ubuntu 16.04 / CentOS 10 FNs) ---

func TestCronPythonRelativeScriptAfterCd(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o644, "# frozen on 3.12\n").
		Write("/usr/lib/python3.12/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o644, "import ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root cd /opt/app && python3 job.py\n")
	env.Symlink(env.Path("/usr/bin/python3.12"), "/usr/bin/python3")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python3.12/ftplib.py") {
		t.Fatalf("cron cd + relative python3 script missed writable ftplib.py: %v %q", ex, reason)
	}
}

func TestCronPythonRelativeScriptWithOptionsAndInlineQuiet(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o644, "import ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root cd /opt/app && python2.7 -W once job.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("cron python2.7 -W once relative script missed ftplib.py: %v %q", ex, reason)
	}

	// Inline -c must not read the code string as a script file (only startup os.py stays read-only).
	inlineEnv := newEnv(t).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o644, "# os\n").
		Write("/usr/lib/python3.12/ftplib.py", 0o666, "# writable\n").
		Write("/opt/app/job.py", 0o644, "import ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root cd /opt/app && python3.12 -c 'print(1)' job.py\n")
	if ex, reason := scan(inlineEnv.Target()); ex {
		t.Fatalf("python -c must not inspect trailing args as a script file: %s", reason)
	}
}

func TestCronPythonDirectShebangPy27(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o755, "#!/usr/bin/python2.7\nimport ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root /opt/app/job.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("cron direct python2.7 shebang missed writable ftplib.py: %v %q", ex, reason)
	}
}

func TestCronPythonEnvShebangPy3(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/usr/lib/python3.12", 0o755).
		Write("/usr/lib/python3.12/os.py", 0o644, "# frozen on 3.12\n").
		Write("/usr/lib/python3.12/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o755, "#!/usr/bin/env python3\nimport ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root /opt/app/job.py\n")
	env.Symlink(env.Path("/usr/bin/python3.12"), "/usr/bin/python3")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python3.12/ftplib.py") {
		t.Fatalf("cron env python3 shebang missed writable ftplib.py: %v %q", ex, reason)
	}
}

func TestCronPythonRelativeShebangAfterCd(t *testing.T) {
	env := newEnv(t).
		Mkdir("/usr/lib/python2.7", 0o755).
		Write("/usr/lib/python2.7/os.py", 0o644, "# os\n").
		Write("/usr/lib/python2.7/ftplib.py", 0o666, "# writable stdlib module\n").
		Write("/opt/app/job.py", 0o755, "#!/usr/bin/python2.7\nimport ftplib\n").
		Write("/etc/cron.d/pyjob", 0o644, "* * * * * root cd /opt/app && ./job.py\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("cron cd + relative python shebang missed writable ftplib.py: %v %q", ex, reason)
	}
}

func TestCronNonTarWildcardOmitsProseExploitAndChecksDir(t *testing.T) {
	env := newEnv(t).
		Mkdir("/var/www", 0o777).
		Write("/etc/cron.d/sync", 0o644, "0 2 * * * root cd /var/www && rsync -a * /srv/bak/\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("expected rsync wildcard finding")
	}
	if strings.Contains(reason, "exploit:") {
		t.Errorf("non-tar wildcard must not emit prose in exploit::\n%s", reason)
	}
	if !strings.Contains(reason, "confirm:  namei -l '/var/www'") {
		t.Errorf("wildcard confirm must inspect writable cwd, not crontab:\n%s", reason)
	}
}
