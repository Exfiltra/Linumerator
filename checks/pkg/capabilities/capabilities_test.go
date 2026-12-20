package capabilities

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func env(t *testing.T, getcap string) *probetest.Env {
	t.Helper()

	return probetest.New(t).WithCommands(map[string]string{"getcap": getcap})
}

func TestBenignCapabilitiesPass(t *testing.T) {
	output := "/usr/bin/ping cap_net_raw=ep\n" +
		"/usr/bin/mtr-packet cap_net_raw=ep\n" +
		"/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0 cap_sys_nice=ep\n"

	exploitable, reason := scan(env(t, output).Target())
	if exploitable {
		t.Fatalf("routine capabilities reported: %s", reason)
	}
	if reason != "Not exploitable" {
		t.Errorf("reason = %q", reason)
	}
}

func TestNoneffectiveCapabilityIgnored(t *testing.T) {
	// getcap prints removed capabilities with a trailing "-", which cannot be
	// raised by the program.
	exploitable, _ := scan(env(t, "/usr/bin/game cap_setuid=-\n").Target())
	if exploitable {
		t.Fatal("a removed capability must not be reported")
	}
}

func TestSetuidCapability(t *testing.T) {
	output := "/usr/local/bin/helper cap_setuid=ep\n"

	exploitable, reason := scan(env(t, output).Target())
	if !exploitable {
		t.Fatal("cap_setuid=ep is a direct path to root")
	}
	for _, want := range []string{"/usr/local/bin/helper", "cap_setuid", "setuid(0)"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestMultipleDangerousCapabilitiesOnOneBinary(t *testing.T) {
	output := "/opt/tools/shell cap_setuid=ep cap_dac_override=ep\n"

	exploitable, reason := scan(env(t, output).Target())
	if !exploitable {
		t.Fatal("combined capabilities must be reported")
	}
	if !strings.Contains(reason, "cap_setuid") || !strings.Contains(reason, "cap_dac_override") {
		t.Errorf("both capabilities should appear: %s", reason)
	}
	if n := strings.Count(reason, "/opt/tools/shell carries"); n != 2 {
		t.Errorf("expected one finding per capability, got %d:\n%s", n, reason)
	}
}

func TestPermittedOnlyCapabilityCounts(t *testing.T) {
	// A permitted capability can be raised by the process itself, so it works the
	// same way.
	exploitable, reason := scan(env(t, "/usr/bin/tool cap_sys_module=p\n").Target())
	if !exploitable || !strings.Contains(reason, "kernel module") {
		t.Fatalf("cap_sys_module=p = %v %q", exploitable, reason)
	}
}

func TestGetcapUnavailableIsNotAFinding(t *testing.T) {
	exploitable, reason := scan(probetest.New(t).Target())
	if exploitable {
		t.Fatalf("missing tool must never fail the check: %s", reason)
	}
	if !strings.Contains(reason, "libcap") {
		t.Errorf("an absent tool must be part of the reason: %s", reason)
	}
}

func TestGarbageLinesIgnored(t *testing.T) {
	output := "not a path cap_setuid=ep\n\n/usr/bin/x\n  \n\trelative cap_sys_admin=ep\n"

	if exploitable, reason := scan(env(t, output).Target()); exploitable {
		t.Fatalf("unparsable lines reported: %s", reason)
	}
}

func TestEveryDocumentedCapabilityIsKnown(t *testing.T) {
	for name, cap := range dangerous {
		if !strings.HasPrefix(name, "cap_") {
			t.Errorf("capability %q is not lower-case prefixed", name)
		}
		if cap.effect == "" || cap.command == nil {
			t.Errorf("capability %q has no documented effect/command", name)
		}
	}
}

func TestGroupedCapabilitiesAreParsed(t *testing.T) {
	// libcap >= 2.41 groups capabilities that share flags.
	exploitable, reason := scan(env(t, "/usr/local/bin/x cap_setuid,cap_net_raw=ep\n").Target())
	if !exploitable || !strings.Contains(reason, "cap_setuid") {
		t.Fatalf("grouped cap_setuid missed: %v %q", exploitable, reason)
	}
}

func TestAllCapabilitiesForm(t *testing.T) {
	exploitable, reason := scan(env(t, "/usr/local/bin/x =ep\n").Target())
	if !exploitable || !strings.Contains(reason, "every capability") {
		t.Fatalf("=ep (all caps) missed: %v %q", exploitable, reason)
	}
}

func TestOldLibcapSeparator(t *testing.T) {
	exploitable, reason := scan(env(t, "/usr/local/bin/x = cap_setuid+ep\n").Target())
	if !exploitable || !strings.Contains(reason, "cap_setuid") {
		t.Fatalf("old 'file = cap+ep' form missed: %v %q", exploitable, reason)
	}
}

func TestInheritableOnlyIsNotAFinding(t *testing.T) {
	// cap_setuid=i cannot be raised by an unprivileged caller: false positive.
	if exploitable, reason := scan(env(t, "/usr/local/bin/x cap_setuid=i\n").Target()); exploitable {
		t.Fatalf("inheritable-only capability reported: %s", reason)
	}
}

func TestFownerCapabilityReported(t *testing.T) {
	ex, reason := scan(env(t, "/usr/local/bin/tool cap_fowner=ep\n").Target())
	if !ex || !strings.Contains(reason, "cap_fowner") {
		t.Fatalf("cap_fowner should be reported: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "bypass file-ownership") {
		t.Errorf("the outcome should be stated: %q", reason)
	}
}

// --- regression: capabilities on a nosuid mount are ignored by the kernel ---

func TestCapOnNosuidMountSkipped(t *testing.T) {
	env := probetest.New(t).
		WithMounts(
			"/dev/sda1 / ext4 rw,relatime 0 0",
			"tmpfs /tmp tmpfs rw,nosuid,nodev 0 0",
		).
		WithCommands(map[string]string{"getcap": "/tmp/evilcap cap_setuid=ep\n"})
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a capability on a nosuid mount should be ignored: %s", reason)
	}
}

func TestCapOnSuidMountReported(t *testing.T) {
	// Control: the same capability on a mount that honours setuid is reported.
	env := probetest.New(t).
		WithMounts("/dev/sda1 / ext4 rw,relatime 0 0").
		WithCommands(map[string]string{"getcap": "/usr/bin/evilcap cap_setuid=ep\n"})
	if ex, _ := scan(env.Target()); !ex {
		t.Fatal("a capability on a normal mount should be reported")
	}
}

func TestCommaJoinedClauseNotCollapsed(t *testing.T) {
	// A single clause with several dangerous caps (as /usr/bin/systemd-detect-virt
	// carries on some hosts) must yield one finding per cap. Before the fix, dedupe
	// keyed on the shared clause text and dropped cap_sys_ptrace.
	output := "/usr/bin/x cap_dac_override,cap_sys_ptrace+ep\n"
	exploitable, reason := scan(env(t, output).Target())
	if !exploitable {
		t.Fatal("must be reported")
	}
	if !strings.Contains(reason, "cap_dac_override") || !strings.Contains(reason, "cap_sys_ptrace") {
		t.Errorf("both caps in the clause must appear (ptrace was dropped by dedupe): %s", reason)
	}
	if !strings.Contains(reason, "inject code") {
		t.Errorf("cap_sys_ptrace's own effect must appear, not only cap_dac_override's: %s", reason)
	}
}

func TestRootCapabilityIsCritical(t *testing.T) {
	// cap_setuid is instant root; it must not render as LOW (the old default for a
	// finding with no actor/victim and no explicit severity).
	_, reason := scan(env(t, "/usr/bin/evil cap_setuid=ep\n").Target())
	// Must render severity AND who can abuse it AND what they gain.
	for _, want := range []string{"CRITICAL", "who:", "any user who can execute the file", "root"} {
		if !strings.Contains(reason, want) {
			t.Errorf("cap_setuid finding missing %q, got: %s", want, reason)
		}
	}
}

func TestReadOnlyCapabilityIsMedium(t *testing.T) {
	// cap_dac_read_search reads any file as root but cannot write: MEDIUM, not CRITICAL.
	_, reason := scan(env(t, "/usr/bin/reader cap_dac_read_search=ep\n").Target())
	if !strings.Contains(reason, "MEDIUM") {
		t.Errorf("cap_dac_read_search -> MEDIUM, got: %s", reason)
	}
}

func TestPackagedUidmapHelpersAllowlisted(t *testing.T) {
	// #6: on RHEL/Fedora the rootless-container helpers ship with these exact
	// capabilities by design; they are not an escalation primitive, so T-06 must
	// not flag them. (On Debian/Ubuntu they ship setuid-root and never reach T-06.)
	output := "/usr/bin/newuidmap cap_setuid=ep\n/usr/bin/newgidmap cap_setgid=ep\n"
	exploitable, reason := scan(env(t, output).Target())
	if exploitable {
		t.Errorf("packaged newuidmap/newgidmap must not be flagged, got: %s", reason)
	}
}

func TestUidmapAllowlistIsPathAndCapPinned(t *testing.T) {
	// The allowlist must not become a blanket pass: the same capability on a
	// relocated copy, a different capability on the helper, or a look-alike name
	// must all still fire.
	cases := []string{
		"/tmp/newuidmap cap_setuid=ep\n",        // right name+cap, wrong path
		"/usr/bin/newuidmap cap_sys_admin=ep\n", // right name+path, other cap
		"/usr/bin/newuidmapx cap_setuid=ep\n",   // look-alike name
		"/usr/bin/newuidmap cap_setgid=ep\n",    // helper with the OTHER map's cap
	}
	for _, out := range cases {
		if exploitable, _ := scan(env(t, out).Target()); !exploitable {
			t.Errorf("must still flag: %q", out)
		}
	}
}

// --- Coverage item 2 (2026-12-20): getcap abs-path lookup + namespaced-capability FP ---

func TestNamespacedCapabilityIgnored(t *testing.T) {
	// A namespaced file capability (libcap >= 2.41) applies only inside a user
	// namespace, not on the host, so it must not be reported.
	output := "/opt/app/helper cap_setuid=ep [rootid=1000]\n"
	if ex, reason := scan(env(t, output).Target()); ex {
		t.Fatalf("namespaced cap_setuid must not be a host finding: %s", reason)
	}
}

func TestGetcapResolvedFromSbin(t *testing.T) {
	// getcap lives in /usr/sbin; a low-priv PATH would miss it. The check must resolve
	// the absolute path and still run - here the canned output is keyed by that path.
	env := probetest.New(t).
		WithCommands(map[string]string{"/usr/sbin/getcap": "/usr/local/bin/helper cap_setuid=ep\n"}).
		Write("/usr/sbin/getcap", 0o755, "x")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/usr/local/bin/helper") {
		t.Fatalf("getcap resolved from /usr/sbin must still report: %v %q", ex, reason)
	}
}
