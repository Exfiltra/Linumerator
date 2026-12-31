package sudorules

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// TestPackageManagerWildcardsExploitable confirms a sudo rule that pins a
// package-manager subcommand but leaves the package argument wildcarded (the
// Armageddon `snap install *` shape, and the dpkg/rpm/pip/apt/yum equivalents)
// is matched: the wildcard makes the argument attacker-controllable, so the
// GTFOBins install break-out applies.
func TestPackageManagerWildcardsExploitable(t *testing.T) {
	bins := map[string]string{
		"/usr/bin/snap":    "install *",
		"/usr/bin/dpkg":    "-i *",
		"/usr/bin/rpm":     "-ivh *",
		"/usr/bin/pip":     "install *",
		"/usr/bin/apt-get": "install *",
		"/usr/bin/yum":     "localinstall *",
	}
	for bin, args := range bins {
		e := probetest.New(t).
			WithUsers(map[string]int{"root": 0, "alice": 1001}).
			WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001}).
			Mkdir("/etc/sudoers.d", 0o755).
			Write(bin, 0o755, "x").
			Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: "+bin+" "+args+"\n")
		ex, reason := scanSudo(e.Target())
		if !ex || !strings.Contains(reason, "user alice") {
			t.Errorf("%s %s should be exploitable: %v %q", bin, args, ex, reason)
		}
	}
}

// TestPackageManagerPinnedFileNotExploitable confirms the pinned, non-wildcard
// form (a specific root-owned package) is not flagged.
func TestPackageManagerPinnedFileNotExploitable(t *testing.T) {
	e := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "sudo": 27, "alice": 1001}).
		Mkdir("/etc/sudoers.d", 0o755).
		Write("/usr/bin/snap", 0o755, "x").
		Write("/etc/sudoers", 0o440, "alice ALL=(root) NOPASSWD: /usr/bin/snap install /opt/pinned.snap\n")
	if ex, reason := scanSudo(e.Target()); ex && strings.Contains(reason, "snap") {
		t.Fatalf("a pinned specific package should not be exploitable: %q", reason)
	}
}
