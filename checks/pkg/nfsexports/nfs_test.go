package nfsexports

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func TestNoExportsIsClean(t *testing.T) {
	if ex, _ := scan(probetest.New(t).Target()); ex {
		t.Fatal("no /etc/exports must be clean")
	}
}

func TestNoRootSquashReported(t *testing.T) {
	env := probetest.New(t).Write("/etc/exports", 0o644,
		"# comment\n/srv/data 192.168.0.0/24(rw,no_root_squash)\n/srv/ro *(ro,root_squash)\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/srv/data") {
		t.Fatalf("no_root_squash export missed: %v %q", ex, reason)
	}
	if strings.Contains(reason, "/srv/ro") {
		t.Errorf("a root_squash export must not be reported: %s", reason)
	}
}

func TestCommentedExportIgnored(t *testing.T) {
	env := probetest.New(t).Write("/etc/exports", 0o644, "# /srv/x *(rw,no_root_squash)\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("commented export reported: %s", reason)
	}
}

func TestInlineCommentNotMatched(t *testing.T) {
	// A trailing comment that merely mentions no_root_squash on a safe export must
	// not be read as an option.
	env := probetest.New(t).Write("/etc/exports", 0o644,
		"/srv/safe *(rw,root_squash)   # do not enable no_root_squash here\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("inline comment matched as an option: %s", reason)
	}
}

func TestReadOnlyNoRootSquashNotReported(t *testing.T) {
	// ro means the client cannot write at all, so no_root_squash is not exploitable.
	env := probetest.New(t).Write("/etc/exports", 0o644, "/srv/ro *(ro,no_root_squash)\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("ro,no_root_squash must not be reported: %s", reason)
	}
}

func TestNoRwDefaultsReadOnlyNotReported(t *testing.T) {
	// The Linux export default is ro; without an explicit rw the share is read-only.
	env := probetest.New(t).Write("/etc/exports", 0o644, "/srv/d *(no_root_squash)\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("no_root_squash without rw (defaults ro) must not be reported: %s", reason)
	}
}

func TestAllSquashNotReported(t *testing.T) {
	// all_squash maps every uid, root included, to anon: root is squashed after all.
	env := probetest.New(t).Write("/etc/exports", 0o644,
		"/srv/a *(rw,no_root_squash,all_squash)\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("all_squash re-squashes root and must not be reported: %s", reason)
	}
}

func TestPerClientOptionsOnOneLine(t *testing.T) {
	// Only the client with rw,no_root_squash is reported; the ro client on the same
	// line is not.
	env := probetest.New(t).Write("/etc/exports", 0o644,
		"/srv/e host1(rw,no_root_squash) host2(ro,root_squash)\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "host1") {
		t.Fatalf("vulnerable per-client spec missed: %v %q", ex, reason)
	}
	if strings.Contains(reason, "host2") {
		t.Errorf("the ro client on the same line must not be reported: %s", reason)
	}
}

func TestSpaceBeforeParensWorldExport(t *testing.T) {
	// "/srv (rw,no_root_squash)" (space before parens) applies the options to the
	// whole world - the most dangerous form - and must be reported.
	env := probetest.New(t).Write("/etc/exports", 0o644, "/srv/w (rw,no_root_squash)\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/srv/w") {
		t.Fatalf("space-before-parens world export missed: %v %q", ex, reason)
	}
}
