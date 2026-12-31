package capabilities

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// --- attribute builders ---------------------------------------------------

// caps returns the bitmask of the named capabilities.
func caps(names ...string) uint64 {
	var m uint64
	for _, n := range names {
		found := false
		for bit, known := range capNames {
			if known == n {
				m |= 1 << uint(bit)
				found = true
			}
		}
		if !found {
			panic("unknown capability " + n)
		}
	}
	return m
}

// v2 builds a revision-2 security.capability value, the form setcap writes.
func v2(permitted, inheritable uint64, effective bool) []byte {
	b := make([]byte, 20)
	magic := uint32(vfsCapRevision2)
	if effective {
		magic |= vfsCapFlagEffective
	}
	le := binary.LittleEndian
	le.PutUint32(b[0:], magic)
	le.PutUint32(b[4:], uint32(permitted))
	le.PutUint32(b[8:], uint32(inheritable))
	le.PutUint32(b[12:], uint32(permitted>>32))
	le.PutUint32(b[16:], uint32(inheritable>>32))
	return b
}

// v3 builds a revision-3 (namespaced) value.
func v3(permitted uint64, effective bool, rootID uint32) []byte {
	b := append(v2(permitted, 0, effective), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(b[0:], uint32(vfsCapRevision3)|uint32(b[0]&1))
	binary.LittleEndian.PutUint32(b[20:], rootID)
	return b
}

// ep is the common "cap_x=ep" form.
func ep(names ...string) []byte { return v2(caps(names...), 0, true) }

// withCap writes an executable root-owned file at path carrying raw.
func withCap(e *probetest.Env, path string, raw []byte) *probetest.Env {
	return e.Write(path, 0o755, "x").WithXattr(path, "security.capability", raw)
}

func capEnv(t *testing.T, files map[string][]byte) *probetest.Env {
	t.Helper()
	e := probetest.New(t)
	for p, raw := range files {
		withCap(e, p, raw)
	}
	return e
}

// --- decoder --------------------------------------------------------------

func TestDecodeRealSetcapBytes(t *testing.T) {
	// Bytes read back with os.getxattr on the lab VMs (2026-12-29) after setcap.
	// libcap 2.24 (Ubuntu 16.04, cap_last_cap 37) writes all 64 bits for "=ep";
	// libcap 2.6x (CentOS Stream 10, AlmaLinux 9.6, cap_last_cap 40) writes 0..40.
	cases := []struct {
		name, hex string
		permitted uint64
		effective bool
		lastCap   int
		all       bool
	}{
		{"cap_setuid+ep", "0100000280000000000000000000000000000000", caps("cap_setuid"), true, 40, false},
		{"cap_sys_module+p", "0000000200000100000000000000000000000000", caps("cap_sys_module"), false, 40, false},
		{"cap_sys_admin,cap_syslog+ep", "0100000200002000000000000400000000000000", caps("cap_sys_admin", "cap_syslog"), true, 40, false},
		{"=ep libcap 2.24", "01000002ffffffff00000000ffffffff00000000", ^uint64(0), true, 37, true},
		{"=p libcap 2.24", "00000002ffffffff00000000ffffffff00000000", ^uint64(0), false, 37, true},
		{"=ep libcap 2.6x", "01000002ffffffff00000000ff01000000000000", 1<<41 - 1, true, 40, true},
	}
	for _, c := range cases {
		raw, _ := hex.DecodeString(c.hex)
		got, err := decodeVFSCap(raw)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got.permitted != c.permitted || got.effective != c.effective || got.revision != 2 {
			t.Errorf("%s: got %+v", c.name, got)
		}
		if got.allPermitted(c.lastCap) != c.all {
			t.Errorf("%s: allPermitted(%d) = %v", c.name, c.lastCap, !c.all)
		}
	}
	// "setcap -n 1000" (libcap 2.6x) and a raw write on 4.15 both store this v3 form.
	raw, _ := hex.DecodeString("0100000380000000000000000000000000000000e8030000")
	if got, err := decodeVFSCap(raw); err != nil || got.rootID != 1000 || got.permitted != caps("cap_setuid") {
		t.Errorf("namespaced v3: %+v %v", got, err)
	}
}

func TestDecodeRevisions(t *testing.T) {
	// Revision 1: 32-bit sets, 12 bytes.
	r1 := make([]byte, 12)
	binary.LittleEndian.PutUint32(r1[0:], vfsCapRevision1|vfsCapFlagEffective)
	binary.LittleEndian.PutUint32(r1[4:], uint32(caps("cap_setuid")))
	if c, err := decodeVFSCap(r1); err != nil || c.permitted != caps("cap_setuid") || !c.effective {
		t.Errorf("revision 1: %+v %v", c, err)
	}
	// Revision 3 carries the root id.
	if c, err := decodeVFSCap(v3(caps("cap_setuid"), true, 1000)); err != nil || c.rootID != 1000 || c.revision != 3 {
		t.Errorf("revision 3: %+v %v", c, err)
	}
	// A capability above 31 lands in the high word.
	if c, _ := decodeVFSCap(ep("cap_bpf")); c.permitted != 1<<39 {
		t.Errorf("high word: %x", c.permitted)
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	bad := [][]byte{
		nil,
		{1, 2},
		v2(caps("cap_setuid"), 0, true)[:19], // short revision 2
		append(v2(caps("cap_setuid"), 0, true), 0),       // long revision 2
		append(v2(caps("cap_setuid"), 0, true), 0, 0, 0), // revision 2 at 23 bytes
		{0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0},             // unknown revision
	}
	for _, b := range bad {
		if _, err := decodeVFSCap(b); err == nil {
			t.Errorf("accepted malformed %x", b)
		}
	}
}

func TestCapText(t *testing.T) {
	c, _ := decodeVFSCap(v2(caps("cap_setuid", "cap_net_raw"), caps("cap_net_raw"), true))
	if got := c.text(40); got != "cap_setuid=ep cap_net_raw=eip" {
		t.Errorf("text = %q", got)
	}
	c, _ = decodeVFSCap(v2(1<<45, 0, false))
	if got := c.text(40); got != "45=p" {
		t.Errorf("unnamed capability text = %q", got)
	}
}

// --- scan -----------------------------------------------------------------

func TestNoCapabilitiesNeedsNoTool(t *testing.T) {
	// T-06 used to report "error" when getcap was missing. It now reads the
	// attribute itself, so a host with no libcap is answered, not skipped.
	exploitable, reason := scan(probetest.New(t).Target())
	if exploitable || reason != "Not exploitable" {
		t.Fatalf("empty host = %v %q", exploitable, reason)
	}
}

func TestBenignCapabilitiesPass(t *testing.T) {
	e := capEnv(t, map[string][]byte{
		"/usr/bin/ping":       ep("cap_net_raw"),
		"/usr/bin/mtr-packet": ep("cap_net_raw"),
		"/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0": ep("cap_sys_nice"),
	})
	exploitable, reason := scan(e.Target())
	if exploitable || reason != "Not exploitable" {
		t.Fatalf("routine capabilities reported: %v %q", exploitable, reason)
	}
}

func TestSetuidCapability(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/usr/local/bin/helper": ep("cap_setuid")})
	exploitable, reason := scan(e.Target())
	if !exploitable {
		t.Fatal("cap_setuid=ep is a direct path to root")
	}
	for _, want := range []string{"/usr/local/bin/helper", "cap_setuid=ep", "setuid(0)"} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason missing %q: %s", want, reason)
		}
	}
}

func TestMultipleDangerousCapabilitiesOnOneBinary(t *testing.T) {
	// One finding per dangerous capability, even though they share the attribute
	// (formerly the comma-joined-clause dedupe regression: ptrace was dropped).
	e := capEnv(t, map[string][]byte{"/opt/tools/shell": ep("cap_dac_override", "cap_sys_ptrace")})
	exploitable, reason := scan(e.Target())
	if !exploitable {
		t.Fatal("combined capabilities must be reported")
	}
	if n := strings.Count(reason, "/opt/tools/shell carries"); n != 2 {
		t.Errorf("expected one finding per capability, got %d:\n%s", n, reason)
	}
	if !strings.Contains(reason, "inject code") || !strings.Contains(reason, "read and write any file") {
		t.Errorf("each capability's own effect must appear: %s", reason)
	}
}

func TestPermittedOnlyCapabilityCounts(t *testing.T) {
	// Without the effective bit the program can still raise a permitted capability
	// itself, so it counts.
	e := capEnv(t, map[string][]byte{"/usr/bin/tool": v2(caps("cap_sys_module"), 0, false)})
	exploitable, reason := scan(e.Target())
	if !exploitable || !strings.Contains(reason, "kernel module") || !strings.Contains(reason, "cap_sys_module=p") {
		t.Fatalf("cap_sys_module=p = %v %q", exploitable, reason)
	}
}

func TestInheritableOnlyIsNotAFinding(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/usr/local/bin/x": v2(0, caps("cap_setuid"), true)})
	if exploitable, reason := scan(e.Target()); exploitable {
		t.Fatalf("inheritable-only capability reported: %s", reason)
	}
}

func TestAllCapabilitiesForm(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/usr/local/bin/x": v2(1<<41-1, 0, true)}).
		Write("/proc/sys/kernel/cap_last_cap", 0o444, "40\n")
	exploitable, reason := scan(e.Target())
	if !exploitable || !strings.Contains(reason, "every capability") || !strings.Contains(reason, "carries =ep") {
		t.Fatalf("=ep (all caps) missed: %v %q", exploitable, reason)
	}
	if n := strings.Count(reason, "/usr/local/bin/x carries"); n != 1 {
		t.Errorf("all caps should collapse to one finding, got %d:\n%s", n, reason)
	}
}

func TestAllCapabilitiesFollowsKernelLastCap(t *testing.T) {
	// On a kernel whose cap_last_cap is 37, "setcap =ep" writes bits 0..37.
	e := capEnv(t, map[string][]byte{"/usr/local/bin/x": v2(1<<38-1, 0, true)}).
		Write("/proc/sys/kernel/cap_last_cap", 0o444, "37\n")
	if _, reason := scan(e.Target()); !strings.Contains(reason, "every capability") {
		t.Fatalf("=ep on a cap_last_cap=37 kernel missed: %q", reason)
	}
}

func TestNamespacedCapabilityIgnored(t *testing.T) {
	// A revision-3 capability with a non-zero root id applies only inside that
	// user namespace, not on the host.
	e := capEnv(t, map[string][]byte{"/opt/app/helper": v3(caps("cap_setuid"), true, 1000)})
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("namespaced cap_setuid must not be a host finding: %s", reason)
	}
	// Control: rootid 0 is the host's root and applies.
	e = capEnv(t, map[string][]byte{"/opt/app/helper": v3(caps("cap_setuid"), true, 0)})
	if ex, _ := scan(e.Target()); !ex {
		t.Fatal("a revision-3 capability with rootid 0 applies on the host")
	}
}

func TestMalformedAttributeIgnored(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/usr/local/bin/x": ep("cap_setuid")[:16]})
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("the kernel refuses a malformed attribute; got %s", reason)
	}
}

func TestEveryDocumentedCapabilityIsKnown(t *testing.T) {
	for name, cap := range dangerous {
		if cap.effect == "" || cap.gains == "" {
			t.Errorf("capability %q has no documented effect/gains", name)
		}
		caps(name) // panics if the decoder has no number for it
	}
}

func TestFownerCapabilityReported(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/usr/local/bin/tool": ep("cap_fowner")})
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "bypass file-ownership") {
		t.Fatalf("cap_fowner should be reported with its outcome: %v %q", ex, reason)
	}
}

func TestRootCapabilityIsCritical(t *testing.T) {
	_, reason := scan(capEnv(t, map[string][]byte{"/usr/bin/evil": ep("cap_setuid")}).Target())
	for _, want := range []string{"CRITICAL", "who:", "any user who can execute the file", "root"} {
		if !strings.Contains(reason, want) {
			t.Errorf("cap_setuid finding missing %q, got: %s", want, reason)
		}
	}
}

func TestReadOnlyCapabilityIsMedium(t *testing.T) {
	_, reason := scan(capEnv(t, map[string][]byte{"/usr/bin/reader": ep("cap_dac_read_search")}).Target())
	if !strings.Contains(reason, "MEDIUM") {
		t.Errorf("cap_dac_read_search -> MEDIUM, got: %s", reason)
	}
}

// --- where the kernel would not grant the capability -----------------------

func TestCapOnNosuidMountSkipped(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/tmp/evilcap": ep("cap_setuid")}).
		WithMounts("/dev/sda1 / ext4 rw,relatime 0 0", "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a capability on a nosuid mount should be ignored: %s", reason)
	}
}

func TestCapOnSuidMountReported(t *testing.T) {
	e := capEnv(t, map[string][]byte{"/tmp/evilcap": ep("cap_setuid")}).
		WithMounts("/dev/sda1 / ext4 rw,relatime 0 0")
	if ex, _ := scan(e.Target()); !ex {
		t.Fatal("a capability on a normal mount should be reported")
	}
}

func TestNonExecutableFileIgnored(t *testing.T) {
	// execve needs an execute bit, so a 0644 file's capability is never applied.
	e := probetest.New(t).Write("/usr/local/bin/x", 0o644, "x").
		WithXattr("/usr/local/bin/x", "security.capability", ep("cap_setuid"))
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("non-executable file reported: %s", reason)
	}
}

func TestRootOnlyExecutableIgnored(t *testing.T) {
	// 0700 root:root - only root can run it, and root gains nothing.
	e := probetest.New(t).Write("/usr/local/bin/x", 0o700, "x").
		WithXattr("/usr/local/bin/x", "security.capability", ep("cap_setuid"))
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("root-only binary reported: %s", reason)
	}
}

func TestUnreachableDirectoryIgnored(t *testing.T) {
	e := probetest.New(t).Mkdir("/opt/private", 0o700)
	withCap(e, "/opt/private/x", ep("cap_setuid"))
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("binary in a 0700 root directory reported: %s", reason)
	}
}

func TestGroupExecutableNamesGroup(t *testing.T) {
	e := probetest.New(t).
		WithUsers(map[string]int{"alice": 1001}).
		WithGroups(map[string]int{"ops": 1500})
	if err := os.WriteFile(e.Path("/etc/group"), []byte("root:x:0:\nops:x:1500:alice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.WriteOwned("/usr/local/bin/x", 0o750, 0, 1500, "x").
		WithXattr("/usr/local/bin/x", "security.capability", ep("cap_setuid"))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "ops") {
		t.Fatalf("0750 root:ops binary should name group ops: %v %q", ex, reason)
	}
}

func TestGroupWithoutMembersIgnored(t *testing.T) {
	// 0750 root:empty - the group has no member, so only root can run it. VM
	// regression (2026-12-29): reported as "members of group st_t06e".
	e := probetest.New(t).WithGroups(map[string]int{"empty": 1600})
	e.WriteOwned("/usr/local/bin/x", 0o750, 0, 1600, "x").
		WithXattr("/usr/local/bin/x", "security.capability", ep("cap_setuid"))
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("group with no members reported: %s", reason)
	}
}

func TestAdminGroupExecutableReported(t *testing.T) {
	// 0750 root:wheel - a wheel member reaches root through sudo only WITH their
	// password; the capability hands root over without it. VM-verified 2026-12-31:
	// a locked-password wheel member got uid 0.
	e := probetest.New(t).
		WithUsers(map[string]int{"alice": 1001}).
		WithGroups(map[string]int{"wheel": 10})
	if err := os.WriteFile(e.Path("/etc/group"), []byte("root:x:0:\nwheel:x:10:alice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.WriteOwned("/usr/local/bin/x", 0o750, 0, 10, "x").
		WithXattr("/usr/local/bin/x", "security.capability", ep("cap_setuid"))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "members of group wheel") || !strings.Contains(reason, "WITHOUT a password") {
		t.Fatalf("admin-group cap binary must be reported with the no-password note: %v %q", ex, reason)
	}
}

func TestRootGroupExecutableReported(t *testing.T) {
	// 0750 root:root with a non-uid-0 member of the root group (gid 0).
	e := probetest.New(t).WithUsers(map[string]int{"carol": 1003})
	if err := os.WriteFile(e.Path("/etc/group"), []byte("root:x:0:carol\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withCap(e, "/usr/local/bin/x", ep("cap_setuid"))
	e.Chmod("/usr/local/bin/x", 0o750)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "members of group root") {
		t.Fatalf("root-group cap binary with a non-root member must be reported: %v %q", ex, reason)
	}
}

// nologinPasswd writes a passwd file with explicit shells, so a member can be
// marked as unable to log in (operator-style).
func nologinPasswd(t *testing.T, e *probetest.Env, lines string) {
	t.Helper()
	if err := os.WriteFile(e.Path("/etc/passwd"), []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRootGroupNologinMemberIsLow(t *testing.T) {
	// 0750 root:root whose only non-uid-0 root-group member is operator (gid 0,
	// nologin), as on stock RHEL. VM-observed 2026-12-31. Keep the finding - a
	// process running as operator would still escalate - but rate it low and say
	// why, so it does not crowd the real paths.
	e := probetest.New(t)
	nologinPasswd(t, e, "root:x:0:0::/root:/bin/bash\noperator:x:11:0::/root:/sbin/nologin\n")
	if err := os.WriteFile(e.Path("/etc/group"), []byte("root:x:0:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withCap(e, "/usr/local/bin/x", ep("cap_setuid"))
	e.Chmod("/usr/local/bin/x", 0o750)
	ex, reason := scan(e.Target())
	if !ex {
		t.Fatal("a root-group cap binary reachable only by operator should still be reported")
	}
	if !strings.Contains(reason, "operator") || !strings.Contains(reason, "no login shell") {
		t.Fatalf("evidence must name the nologin member and why it is weak: %q", reason)
	}
	if !strings.Contains(reason, "severity: LOW") {
		t.Fatalf("a nologin-only actor must be rated low: %q", reason)
	}
}

func TestNologinGroupPlusRealACLUserStaysCritical(t *testing.T) {
	// operator-only root group AND a named ACL user who can log in: the real actor
	// keeps the finding critical; the weak group is still mentioned.
	e := probetest.New(t)
	nologinPasswd(t, e, "root:x:0:0::/root:/bin/bash\noperator:x:11:0::/root:/sbin/nologin\nbob:x:1001:1001::/home/bob:/bin/bash\n")
	if err := os.WriteFile(e.Path("/etc/group"), []byte("root:x:0:\nbob:x:1001:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withCap(e, "/usr/local/bin/x", ep("cap_setuid"))
	e.Chmod("/usr/local/bin/x", 0o750).WithXattr("/usr/local/bin/x", "system.posix_acl_access",
		aclRaw([3]uint32{0x01, 7, noID}, [3]uint32{0x02, 5, 1001}, [3]uint32{0x04, 5, noID}, [3]uint32{0x10, 5, noID}, [3]uint32{0x20, 0, noID}))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "user bob") {
		t.Fatalf("the real ACL user must be named: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("a real logged-in actor must keep critical: %q", reason)
	}
}

func TestRootGroupWithoutMembersStillIgnored(t *testing.T) {
	e := probetest.New(t)
	withCap(e, "/usr/local/bin/x", ep("cap_setuid"))
	e.Chmod("/usr/local/bin/x", 0o750)
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("0750 root:root with an empty root group reported: %s", reason)
	}
}

// aclRaw builds a system.posix_acl_access value from (tag, perm, id) triples.
func aclRaw(entries ...[3]uint32) []byte {
	b := make([]byte, 4, 4+8*len(entries))
	binary.LittleEndian.PutUint32(b, 2)
	for _, e := range entries {
		var x [8]byte
		binary.LittleEndian.PutUint16(x[0:], uint16(e[0]))
		binary.LittleEndian.PutUint16(x[2:], uint16(e[1]))
		binary.LittleEndian.PutUint32(x[4:], e[2])
		b = append(b, x[:]...)
	}
	return b
}

const noID = 0xffffffff

func TestACLNamedUserCanExecute(t *testing.T) {
	// #1a: 0750 root:root + u:bob:rx. VM: bob got uid 0, ls shows nothing.
	e := probetest.New(t).WithUsers(map[string]int{"bob": 1001})
	withCap(e, "/usr/local/bin/x", ep("cap_setuid"))
	e.Chmod("/usr/local/bin/x", 0o750).WithXattr("/usr/local/bin/x", "system.posix_acl_access",
		aclRaw([3]uint32{0x01, 7, noID}, [3]uint32{0x02, 5, 1001}, [3]uint32{0x04, 5, noID}, [3]uint32{0x10, 5, noID}, [3]uint32{0x20, 0, noID}))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "user bob") || !strings.Contains(reason, "POSIX ACL") {
		t.Fatalf("ACL named user must be reported: %v %q", ex, reason)
	}
}

func TestACLMaskIsNotOwningGroup(t *testing.T) {
	// #1b: 0700 root:ops + u:bob:rx. The mode's group bits (r-x) are the MASK;
	// GROUP_OBJ is ---, so ops members are denied. bob must be named, ops not.
	e := probetest.New(t).WithUsers(map[string]int{"bob": 1001, "alice": 1002})
	if err := os.WriteFile(e.Path("/etc/group"), []byte("root:x:0:\nops:x:1500:alice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.WriteOwned("/usr/local/bin/x", 0o750, 0, 1500, "x").
		WithXattr("/usr/local/bin/x", "security.capability", ep("cap_setuid")).
		WithXattr("/usr/local/bin/x", "system.posix_acl_access",
			aclRaw([3]uint32{0x01, 7, noID}, [3]uint32{0x02, 5, 1001}, [3]uint32{0x04, 0, noID}, [3]uint32{0x10, 5, noID}, [3]uint32{0x20, 0, noID}))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "user bob") {
		t.Fatalf("ACL user must be named: %v %q", ex, reason)
	}
	if strings.Contains(reason, "group ops") {
		t.Fatalf("owning group with GROUP_OBJ=--- must not be named: %q", reason)
	}
}

func TestNonExecutableUserOwnedFileReported(t *testing.T) {
	// #3: 0644 bob:bob + cap_setuid=ep. bob chmod +x, chmod keeps the capability.
	e := probetest.New(t).WithUsers(map[string]int{"bob": 1001})
	e.WriteOwned("/home/bob/x", 0o644, 1001, 1001, "x").
		WithXattr("/home/bob/x", "security.capability", ep("cap_setuid"))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "its owner bob") || !strings.Contains(reason, "chmod +x") {
		t.Fatalf("user-owned non-executable cap file must be reported: %v %q", ex, reason)
	}
}

func TestUnresolvedOwnerReported(t *testing.T) {
	// #4: 0700 25001:0 (LDAP uid absent from /etc/passwd) + cap_setuid=ep.
	e := probetest.New(t)
	e.WriteOwned("/opt/x", 0o700, 25001, 0, "x").
		WithXattr("/opt/x", "security.capability", ep("cap_setuid"))
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "its owner uid 25001") {
		t.Fatalf("cap binary owned by an unresolved uid must be reported: %v %q", ex, reason)
	}
}

func TestSetfcapAndMknodReported(t *testing.T) {
	// #7a/#7b: VM-verified root-equivalent (setfcap) and raw-disk (mknod).
	e := capEnv(t, map[string][]byte{
		"/usr/local/bin/a": ep("cap_setfcap"),
		"/usr/local/bin/b": ep("cap_mknod"),
	})
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "cap_setfcap=ep") || !strings.Contains(reason, "cap_mknod=ep") {
		t.Fatalf("cap_setfcap and cap_mknod must be reported: %v %q", ex, reason)
	}
}

func TestContainerLayerSkipped(t *testing.T) {
	e := capEnv(t, map[string][]byte{
		"/var/lib/containers/storage/overlay/abc/diff/usr/bin/tool": ep("cap_setuid"),
	})
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("container image layer reported (T-12's scope): %s", reason)
	}
}

func TestMergedUsrSymlinkNotDoubleCounted(t *testing.T) {
	// /bin -> usr/bin on merged-/usr hosts: the walk never follows symlinks, so
	// the file is reported once, under its real path.
	e := capEnv(t, map[string][]byte{"/usr/bin/evil": ep("cap_setuid")}).Symlink("usr/bin", "/bin")
	_, reason := scan(e.Target())
	if n := strings.Count(reason, "carries cap_setuid"); n != 1 {
		t.Fatalf("expected one finding, got %d:\n%s", n, reason)
	}
}

func TestWholeFilesystemIsSearched(t *testing.T) {
	// getcap only searched a fixed directory list; the walk covers all of "/",
	// /etc and /var included, plus /dev/shm (pruned from the "/" walk with /dev).
	for _, p := range []string{"/etc/cron.daily/helper", "/var/www/cgi-bin/x", "/dev/shm/x", "/mnt/data/x"} {
		e := capEnv(t, map[string][]byte{p: ep("cap_setuid")})
		if ex, _ := scan(e.Target()); !ex {
			t.Errorf("capability at %s missed", p)
		}
	}
}

// --- allowlist ------------------------------------------------------------

func TestPackagedUidmapHelpersAllowlisted(t *testing.T) {
	e := capEnv(t, map[string][]byte{
		"/usr/bin/newuidmap": ep("cap_setuid"),
		"/usr/bin/newgidmap": ep("cap_setgid"),
	})
	if exploitable, reason := scan(e.Target()); exploitable {
		t.Errorf("packaged newuidmap/newgidmap must not be flagged, got: %s", reason)
	}
}

func TestUidmapAllowlistIsPathAndCapPinned(t *testing.T) {
	cases := map[string][]byte{
		"/tmp/newuidmap":      ep("cap_setuid"),    // right name+cap, wrong path
		"/usr/bin/newuidmap":  ep("cap_sys_admin"), // right name+path, other cap
		"/usr/bin/newuidmapx": ep("cap_setuid"),    // look-alike name
		"/usr/sbin/newuidmap": ep("cap_setgid"),    // helper with the OTHER map's cap
	}
	for p, raw := range cases {
		if exploitable, _ := scan(capEnv(t, map[string][]byte{p: raw}).Target()); !exploitable {
			t.Errorf("must still flag %s", p)
		}
	}
}

func TestEvidenceShowsWholeSetOnlyWhenNeeded(t *testing.T) {
	_, reason := scan(capEnv(t, map[string][]byte{"/usr/local/bin/one": ep("cap_setuid")}).Target())
	if !strings.Contains(reason, "carries cap_setuid=ep") || strings.Contains(reason, "(cap_setuid=ep)") {
		t.Errorf("single-capability evidence should be just the capability: %s", reason)
	}
	_, reason = scan(capEnv(t, map[string][]byte{"/usr/local/bin/two": ep("cap_setuid", "cap_net_raw")}).Target())
	if !strings.Contains(reason, "carries cap_setuid=ep (cap_setuid,cap_net_raw=ep)") {
		t.Errorf("multi-capability evidence should show the whole set: %s", reason)
	}
}
