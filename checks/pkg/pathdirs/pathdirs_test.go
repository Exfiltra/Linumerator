package pathdirs

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func TestNoPathDirsIsClear(t *testing.T) {
	// An empty sandbox has none of the search-path directories: nothing to report.
	if ex, reason := scan(probetest.New(t).Target()); ex {
		t.Fatalf("absent search-path dirs must be clear: %s", reason)
	}
}

func TestStandardPermsAreClear(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/usr/local/bin", 0o755).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/bin", 0o755)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("root-owned 0755 search-path dirs are not writable: %s", reason)
	}
}

func TestWorldWritablePathDirIsCritical(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/usr/bin", 0o755).
		Mkdir("/usr/local/bin", 0o777)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/local/bin") {
		t.Fatalf("world-writable PATH dir missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Errorf("a writable PATH dir is root code execution: %q", reason)
	}
	if !strings.Contains(reason, "run any command") {
		t.Errorf("the outcome (run any command as root) should be stated: %q", reason)
	}
}

func TestStickyWorldWritablePathDirStillReported(t *testing.T) {
	// The sticky bit stops deleting others' files but not creating new ones, so a
	// new command name can still be planted.
	env := probetest.New(t).Mkdir("/usr/local/bin", 0o1777)
	if ex, reason := scan(env.Target()); !ex {
		t.Fatalf("sticky world-writable PATH dir is still plantable: %s", reason)
	}
}

func TestGroupWritableByNonRootGroupReported(t *testing.T) {
	// Needs root to chown to a non-root group; skips otherwise.
	env := probetest.New(t).
		WithGroups(map[string]int{"root": 0, "devs": 1500}).
		Mkdir("/usr/local/bin", 0o775).
		Chown("/usr/local/bin", 0, 1500).
		// devs must have a real member, else the group-write confers nothing (audit #12).
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nsvc:x:1500:1500::/home/svc:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\ndevs:x:1500:svc\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "devs") {
		t.Fatalf("group-writable PATH dir missed: %v %q", ex, reason)
	}
}

func TestOwnedByNonRootReported(t *testing.T) {
	// Needs root to chown; skips otherwise. An owner can chmod+write regardless of mode.
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "svc": 1600}).
		Mkdir("/usr/local/bin", 0o755).
		Chown("/usr/local/bin", 1600, 0)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "svc") {
		t.Fatalf("non-root-owned PATH dir missed: %v %q", ex, reason)
	}
}

func TestFileInsteadOfDirIgnored(t *testing.T) {
	// If a search-path name is somehow a regular file, it is not a plant target.
	env := probetest.New(t).Write("/usr/local/bin", 0o777, "x")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a regular file at a PATH name is not a directory finding: %s", reason)
	}
}

// --- PATH values defined in /etc ---

// TestEtcPathSourcesTable covers every PATH source T-16 parses, with the stock
// distribution content that must stay clean next to the misconfigurations that
// must be reported.
func TestEtcPathSourcesTable(t *testing.T) {
	cases := []struct {
		name, file, body string
		wantHit          bool
		wantText         string
	}{
		{"environment stock", "/etc/environment", `PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"` + "\n", false, ""},
		{"environment dot", "/etc/environment", "PATH=.:/usr/bin\n", true, "defines PATH containing '.'"},
		{"environment trailing colon", "/etc/environment", "PATH=/usr/bin:\n", true, "empty ':' entry"},
		{"profile debian stock", "/etc/profile", "if [ \"$(id -u)\" -eq 0 ]; then\n  PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nelse\n  PATH=\"/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games\"\nfi\nexport PATH\n", false, ""},
		{"profile guarded prepend", "/etc/profile", "[ -d /opt/foo ] && PATH=/opt/foo:$PATH\n", false, ""},
		{"profile case append", "/etc/profile", "case \":$PATH:\" in *:/snap/bin:*) ;; *) PATH=$PATH:/snap/bin ;; esac\n", false, ""},
		{"profile param default", "/etc/profile", "PATH=\"${PATH:+$PATH:}/opt/y\"\n", false, ""},
		{"profile MANPATH not PATH", "/etc/profile", "MANPATH=.:/usr/man\nexport MANPATH\n", false, ""},
		{"profile appended dot", "/etc/profile", "export PATH=$PATH:.\n", true, "defines PATH containing '.'"},
		{"bashrc function body", "/etc/bash.bashrc", "pathmunge () {\n  PATH=$PATH:$1\n}\n", false, ""},
		{"bashrc PATH inside string", "/etc/bash.bashrc", "echo \"PATH=.:x # not real\"\n", false, ""},
		{"sudoers stock secure_path", "/etc/sudoers", "Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\n", false, ""},
		{"sudoers relative secure_path", "/etc/sudoers", "Defaults secure_path=bin:/usr/bin\n", true, `relative entry "bin"`},
		{"crontab stock", "/etc/crontab", "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n", false, ""},
		{"crontab empty entry", "/etc/crontab", "PATH=::/usr/bin\n", true, "empty ':' entry"},
		{"cron.d dot", "/etc/cron.d/app", "PATH=.:/usr/bin:/bin\n", true, "/etc/cron.d/app defines PATH containing '.'"},
		{"login.defs stock", "/etc/login.defs", "ENV_SUPATH\tPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games\n", false, ""},
		{"login.defs dot in SUPATH", "/etc/login.defs", "ENV_SUPATH\tPATH=.:/usr/sbin:/usr/bin\n", true, "defines PATH containing '.'"},
		{"systemd relative", "/etc/systemd/system.conf", "[Manager]\nDefaultEnvironment=\"PATH=/usr/bin:tmp\" \"LANG=C\"\n", true, `relative entry "tmp"`},
		{"systemd commented", "/etc/systemd/system.conf", "[Manager]\n#DefaultEnvironment=PATH=.:/usr/bin\n", false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := probetest.New(t).Mkdir("/etc", 0o755).Write(c.file, 0o644, c.body)
			ex, reason := scan(env.Target())
			if ex != c.wantHit {
				t.Fatalf("got %v want %v:\n%s", ex, c.wantHit, reason)
			}
			if c.wantHit && !strings.Contains(reason, c.wantText) {
				t.Errorf("reason missing %q:\n%s", c.wantText, reason)
			}
			if c.wantHit && !strings.Contains(reason, c.file) {
				t.Errorf("finding must name the defining file %s:\n%s", c.file, reason)
			}
		})
	}
}

func TestEtcIgnoredFileNamesNotParsed(t *testing.T) {
	// sudo skips drop-ins containing '.' or ending in '~'; cron skips names with '.'
	// on Debian-family layouts; profile.d only sources *.sh.
	env := probetest.New(t).
		Write("/etc/sudoers.d/old.bak", 0o440, "Defaults secure_path=.:/usr/bin\n").
		Write("/etc/sudoers.d/tmp~", 0o440, "Defaults secure_path=.:/usr/bin\n").
		Write("/etc/profile.d/notes.txt", 0o644, "PATH=.:$PATH\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("files the consumer ignores must not be parsed:\n%s", reason)
	}
}

func TestWritableDirOnEtcPathReported(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/opt/app/bin", 0o777).
		Write("/etc/sudoers", 0o440, "Defaults secure_path=\"/opt/app/bin:/usr/bin\"\n")
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("world-writable directory on secure_path missed: %q", reason)
	}
	for _, want := range []string{"/opt/app/bin is writable by any user on the system", "(on PATH in /etc/sudoers)", "severity: CRITICAL"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q:\n%s", want, reason)
		}
	}
}

func TestEtcPathDirAlreadyInSearchPathReportedOnce(t *testing.T) {
	// /usr/local/bin is in T-16's fixed list; naming it again in /etc/environment
	// must not produce a second finding.
	env := probetest.New(t).
		Mkdir("/usr/local/bin", 0o777).
		Write("/etc/environment", 0o644, "PATH=\"/usr/local/bin:/usr/bin\"\n")
	_, reason := scan(env.Target())
	if n := strings.Count(reason, "/usr/local/bin is writable"); n != 1 {
		t.Fatalf("expected exactly one finding for /usr/local/bin, got %d:\n%s", n, reason)
	}
}
