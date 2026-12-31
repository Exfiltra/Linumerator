package sysvinit

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// postfixEnv is newEnv plus a "filter" delivery account and an attacker "eve".
func postfixEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return newEnv(t).
		WithUsers(map[string]int{"filter": 980, "eve": 1002}).
		WithGroups(map[string]int{"filter": 980, "eve": 1002})
}

// postfixRun marks Postfix as running via a master daemon cmdline.
func postfixRun(e *probetest.Env, pid string) *probetest.Env {
	return e.Write("/proc/"+pid+"/cmdline", 0o444, "/usr/libexec/postfix/master\x00-w\x00")
}

// pipeMaster writes a master.cf with one pipe service.
func pipeMaster(svc, user, argv string) string {
	return "smtp      inet  n       -       n       -       -       smtpd\n" +
		svc + "  unix  -       n       n       -       -       pipe\n" +
		"  flags=Rq user=" + user + " argv=" + argv + " -f ${sender} -- ${recipient}\n"
}

// A referenced pipe transport with a world-writable argv script, Postfix running:
// reported for the configured user (filter), not inert.
func TestPostfixPipeWritableScriptReferenced(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("dfilt", "filter", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = dfilt:dummy\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("a referenced writable pipe script must be reported: %s", reason)
	}
	for _, want := range []string{"/etc/postfix/disclaimer", "any user on the system", "as filter on mail delivery", "dfilt"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
	if strings.Contains(reason, "inert") {
		t.Errorf("running + referenced must not be inert: %s", reason)
	}
}

// Postfix refuses user=root for pipe, so a user=root pipe is never a path.
func TestPostfixPipeUserRootSkipped(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("rfilt", "root", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = rfilt:dummy\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a user=root pipe must be quiet (Postfix refuses it): %s", reason)
	}
}

// Numeric user=980 resolves to filter; a script filter itself owns is not a path.
func TestPostfixNumericUserOwningScriptQuiet(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("nfilt", "980", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = nfilt:dummy\n").
		WriteOwned("/etc/postfix/disclaimer", 0o744, 980, 980, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("filter's own script (numeric user) must be quiet: %s", reason)
	}
}

// A writable pipe script that nothing routes mail to is reported LOW (unreferenced).
func TestPostfixPipeUnreferencedIsLow(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("dfilt", "filter", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "# no content_filter\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "LOW") || !strings.Contains(reason, "not referenced") {
		t.Fatalf("an unreferenced pipe script must be LOW with a note: %v %s", ex, reason)
	}
}

// Referenced but Postfix neither running nor enabled: LOW inert.
func TestPostfixPipeInertWhenStopped(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("dfilt", "filter", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = dfilt:dummy\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n")
	// no postfix process, no enable symlink

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "LOW") || !strings.Contains(reason, "neither running nor enabled") {
		t.Fatalf("a referenced pipe with Postfix down must be LOW inert: %v %s", ex, reason)
	}
}

// Referenced, not running, but enabled (wants symlink): reported full, not inert.
func TestPostfixPipeEnabledNotRunningReported(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("dfilt", "filter", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = dfilt:dummy\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n").
		Write("/usr/lib/systemd/system/postfix.service", 0o644, "[Service]\n")
	env.Symlink("/usr/lib/systemd/system/postfix.service", "/etc/systemd/system/multi-user.target.wants/postfix.service")

	ex, reason := scan(env.Target())
	if !ex || strings.Contains(reason, "inert") {
		t.Fatalf("enabled Postfix must report the referenced pipe (not inert): %v %s", ex, reason)
	}
}

// Stock master.cf (commented pipe examples, non-pipe active services) is quiet.
func TestPostfixStockQuiet(t *testing.T) {
	stock := "smtp      inet  n       -       n       -       -       smtpd\n" +
		"pickup    unix  n       -       n       60      1       pickup\n" +
		"local     unix  -       n       n       -       -       local\n" +
		"#maildrop  unix  -       n       n       -       -       pipe\n" +
		"#  flags=DRXhu user=vmail argv=/usr/local/bin/maildrop -d ${recipient}\n"
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, stock).
		Write("/etc/postfix/main.cf", 0o644, "myhostname = mail\n")
	postfixRun(env, "600")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("stock master.cf must be quiet: %s", reason)
	}
}

// Script not writable, but its directory lets another user replace it: reported.
func TestPostfixPipeReplaceableViaDir(t *testing.T) {
	env := postfixEnv(t).
		Mkdir("/opt/pf", 0o777). // world-writable dir: anyone can swap the script
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("dfilt", "filter", "/opt/pf/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = dfilt:dummy\n").
		WriteOwned("/opt/pf/disclaimer", 0o755, 0, 0, "#!/bin/sh\nexit 0\n") // root-owned, not writable
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "replace it via its writable directory") {
		t.Fatalf("a replaceable pipe script must be reported: %v %s", ex, reason)
	}
}

// Reference via transport_maps flat file.
func TestPostfixReferenceViaTransportMaps(t *testing.T) {
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, pipeMaster("dfilt", "filter", "/etc/postfix/disclaimer")).
		Write("/etc/postfix/main.cf", 0o644, "transport_maps = hash:/etc/postfix/transport\n").
		Write("/etc/postfix/transport", 0o644, "# map\nexample.com  dfilt:\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex || strings.Contains(reason, "not referenced") {
		t.Fatalf("a pipe referenced via transport_maps must be reported (not LOW-unreferenced): %v %s", ex, reason)
	}
}

// Reference via a master.cf -o content_filter override on another service.
func TestPostfixReferenceViaMasterOverride(t *testing.T) {
	master := pipeMaster("dfilt", "filter", "/etc/postfix/disclaimer") +
		"submission inet n       -       n       -       -       smtpd\n" +
		"  -o content_filter=dfilt:dummy\n"
	env := postfixEnv(t).
		Write("/etc/postfix/master.cf", 0o644, master).
		Write("/etc/postfix/main.cf", 0o644, "# none\n").
		Write("/etc/postfix/disclaimer", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex || strings.Contains(reason, "not referenced") {
		t.Fatalf("a pipe referenced via -o override must be reported: %v %s", ex, reason)
	}
}

// argv spanning continuation lines: the script is still found.
func TestPostfixArgvContinuationLines(t *testing.T) {
	master := "smtp      inet  n       -       n       -       -       smtpd\n" +
		"scalemail unix  -       n       n       -       2       pipe\n" +
		"  flags=R user=filter argv=/opt/pf/store\n" +
		"  ${nexthop} ${user} ${extension}\n"
	env := postfixEnv(t).
		Mkdir("/opt/pf", 0o755).
		Write("/etc/postfix/master.cf", 0o644, master).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = scalemail:x\n").
		Write("/opt/pf/store", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/pf/store") {
		t.Fatalf("a multi-line argv script must be found: %v %s", ex, reason)
	}
}

// An interpreter argv (argv=/bin/sh /opt/pf/s.sh) resolves to the script argument.
func TestPostfixInterpreterArgvScript(t *testing.T) {
	master := "smtp      inet  n       -       n       -       -       smtpd\n" +
		"ifilt     unix  -       n       n       -       -       pipe\n" +
		"  flags=Rq user=filter argv=/bin/sh /opt/pf/s.sh ${recipient}\n"
	env := postfixEnv(t).
		Mkdir("/opt/pf", 0o755).
		Write("/bin/sh", 0o755, "ELF").
		Write("/etc/postfix/master.cf", 0o644, master).
		Write("/etc/postfix/main.cf", 0o644, "content_filter = ifilt:x\n").
		Write("/opt/pf/s.sh", 0o666, "#!/bin/sh\nexit 0\n")
	postfixRun(env, "600")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/pf/s.sh") {
		t.Fatalf("the interpreter's script argument must be checked: %v %s", ex, reason)
	}
}

func TestPipeUserAndArgv(t *testing.T) {
	cases := []struct {
		args      []string
		user, arg string
		ok        bool
	}{
		{strings.Fields("flags=Rq user=filter argv=/x/y -f a"), "filter", "/x/y", true},
		{strings.Fields("user=u:grp argv=/x/y"), "u", "/x/y", true},
		{strings.Fields("flags=R argv=/x/y"), "", "", false},   // no user
		{strings.Fields("flags=R user=filter"), "", "", false}, // no argv
	}
	for _, c := range cases {
		user, argv, ok := pipeUserAndArgv(c.args)
		if ok != c.ok || (ok && (user != c.user || argv[0] != c.arg)) {
			t.Errorf("pipeUserAndArgv(%v) = (%q,%v,%v), want (%q,%q,%v)", c.args, user, argv, ok, c.user, c.arg, c.ok)
		}
	}
}
