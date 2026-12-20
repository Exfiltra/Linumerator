package groupprivesc

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// env builds a sandbox with exactly the given /etc/passwd and /etc/group, so each
// test controls memberships, primary GIDs and uids precisely.
func env(t *testing.T, passwd, group string) *probetest.Env {
	return probetest.New(t).
		Write("/etc/passwd", 0o644, passwd).
		Write("/etc/group", 0o644, group)
}

func TestCleanHostIsClear(t *testing.T) {
	// Stock sandbox: only root, no dangerous groups.
	if ex, reason := scan(probetest.New(t).Target()); ex {
		t.Fatalf("a host with no dangerous group membership must be clear: %s", reason)
	}
}

func TestDangerousGroupPresentButEmptyIsClear(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\n",
		"root:x:0:\nlxd:x:140:\ndisk:x:6:\nshadow:x:42:\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("empty dangerous groups are not an escalation: %s", reason)
	}
}

func TestLxdMemberEscalatesToRoot(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n",
		"root:x:0:\nlxd:x:140:alice\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "alice") || !strings.Contains(reason, "-> root") {
		t.Fatalf("lxd member must escalate to root: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") {
		t.Errorf("lxd escalation should be CRITICAL: %q", reason)
	}
}

func TestLxcAliasIsDetected(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n",
		"root:x:0:\nlxc:x:141:bob\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "bob") {
		t.Fatalf("lxc group member missed: %v %q", ex, reason)
	}
}

func TestDiskMemberIsCritical(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\ncarol:x:1003:1003::/home/carol:/bin/bash\n",
		"root:x:0:\ndisk:x:6:carol\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "carol") {
		t.Fatalf("disk member missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Errorf("disk is raw block access == root: %q", reason)
	}
}

func TestAdmMemberIsMediumAndNotRoot(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\ndave:x:1004:1004::/home/dave:/bin/bash\n",
		"root:x:0:\nadm:x:4:dave\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "dave") {
		t.Fatalf("adm member missed: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: MEDIUM") {
		t.Errorf("adm is a sensitive read, expected MEDIUM: %q", reason)
	}
	if strings.Contains(reason, "-> root") {
		t.Errorf("adm does not grant root; the who-line must not claim it: %q", reason)
	}
}

func TestShadowMemberIsMedium(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\neve:x:1005:1005::/home/eve:/bin/bash\n",
		"root:x:0:\nshadow:x:42:eve\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "eve") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("shadow member should be MEDIUM: %v %q", ex, reason)
	}
}

func TestVideoMemberIsLow(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nfrank:x:1006:1006::/home/frank:/bin/bash\n",
		"root:x:0:\nvideo:x:44:frank\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "frank") || !strings.Contains(reason, "severity: LOW") {
		t.Fatalf("video member should be LOW: %v %q", ex, reason)
	}
}

func TestPrimaryGroupMembershipCounts(t *testing.T) {
	// grace's primary GID is disk (6); she is not listed in the group line.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\ngrace:x:1007:6::/home/grace:/bin/bash\n",
		"root:x:0:\ndisk:x:6:\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "grace") {
		t.Fatalf("primary-group disk member missed: %v %q", ex, reason)
	}
}

func TestSudoMemberIsExcluded(t *testing.T) {
	// heidi is in sudo (already root-capable) and also in disk. The disk membership
	// is not a new escalation for her, so nothing is reported. This is the stock
	// first-user case (sudo + adm + video).
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nheidi:x:1008:1008::/home/heidi:/bin/bash\n",
		"root:x:0:\nsudo:x:27:heidi\ndisk:x:6:heidi\nadm:x:4:heidi\nvideo:x:44:heidi\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a sudo member is already privileged; must not be reported: %s", reason)
	}
}

func TestRootEquivalentUidZeroExcluded(t *testing.T) {
	// toor is a second uid-0 account placed in lxd. It is already root.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n",
		"root:x:0:\nlxd:x:140:toor\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a uid-0 account is already root; must not be reported: %s", reason)
	}
}

func TestMultipleGroupsAllReportedAndSorted(t *testing.T) {
	// ivan is in both disk (critical) and adm (medium): two findings.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nivan:x:1009:1009::/home/ivan:/bin/bash\n",
		"root:x:0:\ndisk:x:6:ivan\nadm:x:4:ivan\n")
	ex, reason := scan(e.Target())
	if !ex {
		t.Fatal("ivan is in two dangerous groups")
	}
	if !strings.Contains(reason, "disk group") || !strings.Contains(reason, "adm group") {
		t.Fatalf("both memberships should be reported: %q", reason)
	}
	// Evidence is sorted: "...adm group" sorts before "...disk group".
	if strings.Index(reason, "adm group") > strings.Index(reason, "disk group") {
		t.Errorf("findings should be sorted by evidence: %q", reason)
	}
}

func TestUnrelatedGroupIsIgnored(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\njudy:x:1010:1010::/home/judy:/bin/bash\n",
		"root:x:0:\nplugdev:x:46:judy\ncdrom:x:24:judy\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("non-dangerous groups must be ignored: %s", reason)
	}
}

func TestStaffMemberIsCritical(t *testing.T) {
	// #8: the staff escalation only holds when /usr/local is group-staff writable
	// (historical root:staff 2775). Set that up, then it is CRITICAL -> root.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nkarl:x:1011:1011::/home/karl:/bin/bash\n",
		"root:x:0:\nstaff:x:50:karl\n")
	e.Mkdir("/usr/local/bin", 0o2775)
	e.Chown("/usr/local/bin", 0, 50) // root:staff
	e.Chmod("/usr/local/bin", 0o2775)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "karl") || !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Fatalf("staff -> root CRITICAL expected: %v %q", ex, reason)
	}
}

func TestStaffMemberWithoutWritableUsrLocalIsClear(t *testing.T) {
	// #8: on modern Debian /usr/local/{bin,lib,sbin} are root:root 0755, so staff
	// membership grants nothing - it must not be reported as root.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nkarl:x:1011:1011::/home/karl:/bin/bash\n",
		"root:x:0:\nstaff:x:50:karl\n")
	e.Mkdir("/usr/local/bin", 0o755) // root:root 0755 (default owner)
	if ex, reason := scan(e.Target()); ex && strings.Contains(reason, "karl") {
		t.Fatalf("staff membership without a writable /usr/local must not fire: %s", reason)
	}
}

func TestKmemMemberIsHigh(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nlena:x:1012:1012::/home/lena:/bin/bash\n",
		"root:x:0:\nkmem:x:15:lena\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "lena") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("kmem should be HIGH: %v %q", ex, reason)
	}
}

func TestSslCertAndJournalAreMedium(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nmia:x:1013:1013::/home/mia:/bin/bash\nned:x:1014:1014::/home/ned:/bin/bash\n",
		"root:x:0:\nssl-cert:x:116:mia\nsystemd-journal:x:101:ned\n")
	ex, reason := scan(e.Target())
	if !ex {
		t.Fatal("ssl-cert / systemd-journal members expected")
	}
	if !strings.Contains(reason, "mia") || !strings.Contains(reason, "ned") {
		t.Fatalf("both members should be reported: %q", reason)
	}
	if strings.Count(reason, "severity: MEDIUM") < 2 {
		t.Errorf("both should be MEDIUM: %q", reason)
	}
	if strings.Contains(reason, "mia -> root") || strings.Contains(reason, "ned -> root") {
		t.Errorf("these are sensitive reads, not root: %q", reason)
	}
}

func TestExpectedSyslogAdmNotReported(t *testing.T) {
	// The rsyslog daemon account `syslog` in `adm` is a vendor default on every
	// Ubuntu (it must read the logs it writes) and is not a finding.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nsyslog:x:104:108::/home/syslog:/bin/false\n",
		"root:x:0:\nadm:x:4:syslog\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("vendor-default syslog:adm must not be reported: %s", reason)
	}
}

func TestNonDefaultAccountInAdmReported(t *testing.T) {
	// A human/other account in adm is NOT allowlisted and must still be reported.
	// syslog has its stock non-login passwd entry, so it is the suppressed vendor
	// default; bob is a human account and must still surface.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nsyslog:x:104:108::/home/syslog:/bin/false\nbob:x:1001:1001::/home/bob:/bin/bash\n",
		"root:x:0:\nadm:x:4:syslog,bob\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "bob") {
		t.Fatalf("a non-default account in adm must be reported: %v %q", ex, reason)
	}
	if strings.Contains(reason, "account syslog") {
		t.Errorf("the allowlisted syslog:adm must not appear alongside bob: %s", reason)
	}
}

func TestSyslogInDiskStillReported(t *testing.T) {
	// The allowlist is group-specific: syslog in `disk` (not its default group) is a
	// real finding and must be reported.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nsyslog:x:104:108::/home/syslog:/bin/false\n",
		"root:x:0:\ndisk:x:6:syslog\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "syslog") {
		t.Fatalf("syslog in disk (not a default membership) must be reported: %v %q", ex, reason)
	}
}

func TestExpectedAdmAdmNotReported(t *testing.T) {
	// On RHEL-family hosts the `adm` account ships as a vendor default and is a member
	// of the `adm` group through its PRIMARY GID (adm:x:3:4, GID 4 == the adm group's
	// GID), with no explicit member line — adm:x:4: is empty. This is the exact path
	// that produced the false positive on CentOS. It must not be reported.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nadm:x:3:4:adm:/var/adm:/sbin/nologin\n",
		"root:x:0:\nadm:x:4:\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("vendor-default adm:adm (primary-GID membership) must not be reported: %s", reason)
	}
}

func TestEmptyShellAdmReported(t *testing.T) {
	// An empty shell field means /bin/sh (the account can log in), so even an
	// allowlisted name must still be reported: an attacker can obtain a session.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nadm:x:3:4:adm:/var/adm:\n",
		"root:x:0:\nadm:x:4:\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "account adm") {
		t.Fatalf("an adm account with an empty (=/bin/sh) shell must be reported: %v %q", ex, reason)
	}
}

func TestHumanNamedAdmWithLoginShellReported(t *testing.T) {
	// A real user who happens to be named `adm` but has a login shell is NOT a
	// vendor default: the name match alone must not suppress the finding.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nadm:x:3:4:adm:/var/adm:/bin/bash\n",
		"root:x:0:\nadm:x:4:adm\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "account adm") {
		t.Fatalf("a login-capable account named adm must still be reported: %v %q", ex, reason)
	}
}

func TestHumanNamedAdmWithNormalUIDReported(t *testing.T) {
	// A human account named `adm` created in the normal UID range (>= 1000) is not a
	// system/daemon account, so the UID gate keeps it reported even with nologin.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nadm:x:1500:1500:adm:/home/adm:/sbin/nologin\n",
		"root:x:0:\nadm:x:4:adm\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "account adm") {
		t.Fatalf("an account named adm with UID >= 1000 must still be reported: %v %q", ex, reason)
	}
}

func TestAllowlistedNameMissingPasswdReported(t *testing.T) {
	// An allowlisted name present in the group but with no /etc/passwd entry cannot
	// be confirmed as a non-login system account, so it is reported rather than
	// silently suppressed (defence-in-depth: trust the default only when verifiable).
	e := env(t,
		"root:x:0:0::/root:/bin/bash\n",
		"root:x:0:\nadm:x:4:syslog\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "account syslog") {
		t.Fatalf("an unresolvable allowlisted member must be reported: %v %q", ex, reason)
	}
}

func TestWwwDataInAdmReported(t *testing.T) {
	// www-data (UID 33, /usr/sbin/nologin) is a non-login system account but is NOT a
	// vendor-default member of `adm`. The nologin shell alone must not hide it: an
	// attacker who compromises the web app runs as www-data and would gain adm's log
	// access. This pins the core rule — only an allowlisted pair is ever suppressed.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n",
		"root:x:0:\nadm:x:4:www-data\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "account www-data") {
		t.Fatalf("www-data in adm must be reported despite its nologin shell: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "severity: MEDIUM") {
		t.Errorf("adm membership is a sensitive read (MEDIUM): %q", reason)
	}
}

// --- Coverage item 3 (2026-12-20): daemon-control groups libvirt/incus-admin/microk8s ---

func TestLibvirtMemberReportedWhenDaemonInstalled(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n",
		"root:x:0:\nlibvirt:x:130:alice\n").
		Write("/run/libvirt/libvirt-sock", 0o660, "")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "alice") || !strings.Contains(reason, "-> root") {
		t.Fatalf("libvirt member must escalate to root when libvirtd is present: %v %q", ex, reason)
	}
}

func TestLibvirtWithoutDaemonNotReported(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n",
		"root:x:0:\nlibvirt:x:130:alice\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("libvirt group without the daemon installed must not be reported: %s", reason)
	}
}

func TestIncusAdminMemberReported(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n",
		"root:x:0:\nincus-admin:x:131:bob\n").
		Write("/run/incus/unix.socket", 0o660, "")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "bob") || !strings.Contains(reason, "-> root") {
		t.Fatalf("incus-admin member must escalate to root: %v %q", ex, reason)
	}
}

func TestMicrok8sMemberReported(t *testing.T) {
	e := env(t,
		"root:x:0:0::/root:/bin/bash\ncarol:x:1003:1003::/home/carol:/bin/bash\n",
		"root:x:0:\nmicrok8s:x:132:carol\n").
		Write("/snap/bin/microk8s", 0o755, "x")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "carol") || !strings.Contains(reason, "-> root") {
		t.Fatalf("microk8s member must escalate to root: %v %q", ex, reason)
	}
}

func TestNewDaemonGroupsSkipAdminUser(t *testing.T) {
	// alice is in sudo (already root), so libvirt membership is not a NEW escalation.
	e := env(t,
		"root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n",
		"root:x:0:\nsudo:x:27:alice\nlibvirt:x:130:alice\n").
		Write("/run/libvirt/libvirt-sock", 0o660, "")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("admin user already holds root; libvirt is not a new escalation: %s", reason)
	}
}
