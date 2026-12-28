package credexposure

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func hvEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001}).
		WithGroups(map[string]int{"root": 0, "bob": 1001, "mail": 8})
}

func TestKerberosKeytabWorldReadable(t *testing.T) {
	env := hvEnv(t).Write("/etc/krb5.keytab", 0o644, "\x05\x02keytab-bytes")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "Kerberos keytab") || !strings.Contains(reason, "any user on the system") {
		t.Fatalf("world-readable keytab must be flagged: %v %q", ex, reason)
	}
}

func TestKerberosKeytab0600Quiet(t *testing.T) {
	env := hvEnv(t).Write("/etc/krb5.keytab", 0o600, "\x05\x02keytab-bytes")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 keytab must be quiet: %s", reason)
	}
}

func TestKerberosKeytabWrongMagicIgnored(t *testing.T) {
	env := hvEnv(t).Write("/etc/notes.keytab", 0o644, "just a text file about keytabs")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a non-keytab .keytab file must be ignored: %s", reason)
	}
}

func TestKerberosCcacheWorldReadable(t *testing.T) {
	env := hvEnv(t).Write("/tmp/krb5cc_1001", 0o644, "\x05\x04ccache-bytes")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "credential cache") {
		t.Fatalf("world-readable ccache must be flagged: %v %q", ex, reason)
	}
}

func TestRhostsWildcardInertWithoutListener(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/root", 0o755).
		Write("/root/.rhosts", 0o600, "# trusted\n+ +\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "wildcard trust") || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "inert") {
		t.Fatalf("'+ +' with no rlogind/rshd must be LOW and say inert: %v %q", ex, reason)
	}
}

// tcpListen is a /proc/net/tcp body with one socket in LISTEN (0A) on port.
func tcpListen(portHex string) string {
	return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:" + portHex + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
}

func TestRhostsWildcardRootCriticalWhenRshdListens(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/root", 0o755).
		Write("/root/.rhosts", 0o600, "+ +\n").
		Write("/proc/net/tcp", 0o444, tcpListen("0202")) // 0x0202 = 514 (rshd)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "is listening") {
		t.Fatalf("root .rhosts '+ +' with rshd listening must be CRITICAL: %v %q", ex, reason)
	}
}

// ruserok ignores a group/world-writable trust file, so it must not be reported.
func TestRhostsWritableFileIgnoredByRuserok(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/root", 0o755).
		Write("/root/.rhosts", 0o666, "+ +\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "wildcard trust") {
		t.Fatalf("a world-writable .rhosts is refused by ruserok and must not be reported: %s", reason)
	}
}

func TestRhostsNetgroupIsNotWildcard(t *testing.T) {
	env := hvEnv(t).Write("/etc/hosts.equiv", 0o644, "+@trusted-hosts\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("'+@netgroup' names a netgroup, not every host: %s", reason)
	}
}

func TestHostsEquivNoWildcardQuiet(t *testing.T) {
	env := hvEnv(t).Write("/etc/hosts.equiv", 0o644, "# only named hosts\nbuildhost\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("hosts.equiv without a wildcard must be quiet: %s", reason)
	}
}

func TestCIFSPasswordInMounts(t *testing.T) {
	env := hvEnv(t).WithMounts(
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"//nas/share /mnt/nas cifs rw,username=svc,password=S3cretPw 0 0",
	)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "S3cretPw") || !strings.Contains(reason, "any user on the system") {
		t.Fatalf("CIFS password in /proc/mounts must be flagged: %v %q", ex, reason)
	}
}

func TestTTYAuditReadableLog(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/etc/pam.d", 0o755).
		Write("/etc/pam.d/system-auth", 0o644, "session required pam_tty_audit.so enable=* log_passwd\n").
		Write("/var/log/audit/audit.log", 0o644, "type=TTY msg=...\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "audit.log") || !strings.Contains(reason, "pam_tty_audit") {
		t.Fatalf("readable audit.log under pam_tty_audit must be flagged: %v %q", ex, reason)
	}
}

func TestTTYAuditQuietWithoutPAM(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/etc/pam.d", 0o755).
		Write("/etc/pam.d/system-auth", 0o644, "session required pam_unix.so\n").
		Write("/var/log/audit/audit.log", 0o644, "type=TTY msg=...\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("readable audit.log WITHOUT pam_tty_audit must be quiet: %s", reason)
	}
}

func TestTTYAuditCommentedOrDisableOnlyQuiet(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/etc/pam.d", 0o755).
		Write("/etc/pam.d/system-auth", 0o644, "#session required pam_tty_audit.so enable=*\nsession required pam_tty_audit.so disable=*\n").
		Write("/var/log/audit/audit.log", 0o644, "type=TTY msg=...\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("commented or disable-only pam_tty_audit enables nothing: %s", reason)
	}
}

// Without log_passwd, echo-off input (passwords) is not recorded: MEDIUM, and the
// finding must not claim passwords.
func TestTTYAuditWithoutLogPasswdIsMedium(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/etc/pam.d", 0o755).
		Write("/etc/pam.d/system-auth", 0o644, "session required pam_tty_audit.so enable=root\n").
		Write("/var/log/audit/audit.log", 0o644, "type=TTY msg=...\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || strings.Contains(reason, "including passwords") {
		t.Fatalf("pam_tty_audit without log_passwd must be MEDIUM and not claim passwords: %v %q", ex, reason)
	}
}

// /etc/mtab as a symlink to /proc/self/mounts is the same table: one finding only.
func TestMtabSymlinkNotDoubleReported(t *testing.T) {
	env := hvEnv(t).WithMounts("//nas/share /mnt/nas cifs rw,password=S3cretPw 0 0").
		Symlink("../proc/self/mounts", "/etc/mtab")
	_, reason := scan(env.Target())
	if n := strings.Count(reason, "S3cretPw"); n != 1 {
		t.Fatalf("want exactly one mount-password finding, got %d: %q", n, reason)
	}
}

func TestMailSpoolWorldReadable(t *testing.T) {
	env := hvEnv(t).Write("/var/mail/bob", 0o644, "From: reset@app\nYour reset link: https://app/r/abc\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "mail spool") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("world-readable mail spool must be flagged MEDIUM: %v %q", ex, reason)
	}
}

func TestMailSpool0600Quiet(t *testing.T) {
	env := hvEnv(t).Write("/var/mail/bob", 0o600, "From: x\nbody\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 mail spool must be quiet: %s", reason)
	}
}

// /var/mail is commonly a symlink to /var/spool/mail: each spool reported once.
func TestMailSpoolSymlinkedDirReportedOnce(t *testing.T) {
	env := hvEnv(t).
		Write("/var/spool/mail/bob", 0o644, "From: reset@app\nlink\n").
		Symlink("spool/mail", "/var/mail")
	_, reason := scan(env.Target())
	if n := strings.Count(reason, "mail spool is readable"); n != 1 {
		t.Fatalf("want one mail-spool finding through the symlinked dir, got %d: %q", n, reason)
	}
}

func TestKerberosCcacheIsHighNotCritical(t *testing.T) {
	env := hvEnv(t).Write("/tmp/krb5cc_0", 0o644, "\x05\x04ccache-bytes")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") || strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("a Kerberos ccache is a network identity, HIGH not CRITICAL: %v %q", ex, reason)
	}
}

func TestKerberosCcacheBadVersionIgnored(t *testing.T) {
	env := hvEnv(t).Write("/tmp/krb5cc_1001", 0o644, "\x05\x05not-a-ccache")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0x0505 is not a ccache version: %s", reason)
	}
}

// stockMailPasswd is the identity layout of a stock host: the mail service account
// has primary GID mail and a nologin shell (Ubuntu: mail:x:8:8, CentOS: mail:x:8:12).
const stockMailPasswd = "root:x:0:0::/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n" +
	"ann:x:1002:1002::/home/ann:/bin/bash\nmail:x:8:12:mail:/var/spool/mail:/sbin/nologin\n"

// Stock 0660 owner:mail spool whose group's only other member is the nologin mail
// account: quiet (verified live on Ubuntu 16.04 and CentOS 10 as a false positive).
func TestMailSpoolStock0660OwnerMailQuiet(t *testing.T) {
	env := hvEnv(t)
	env.Write("/etc/passwd", 0o644, stockMailPasswd).
		Write("/etc/group", 0o644, "root:x:0:\nbob:x:1001:\nann:x:1002:\nmail:x:12:\n").
		WriteOwned("/var/mail/bob", 0o660, 1001, 12, "From: x\nbody\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("stock 0660 bob:mail with only the nologin mail account in the group must be quiet: %s", reason)
	}
}

// The same spool once a login account (ann) is in group mail: reported.
func TestMailSpool0660WithLoginMemberInMailGroupReported(t *testing.T) {
	env := hvEnv(t)
	env.Write("/etc/passwd", 0o644, stockMailPasswd).
		Write("/etc/group", 0o644, "root:x:0:\nbob:x:1001:\nann:x:1002:\nmail:x:12:ann\n").
		WriteOwned("/var/mail/bob", 0o660, 1001, 12, "From: x\nbody\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "group mail") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("0660 bob:mail with login account ann in group mail must be reported MEDIUM: %v %q", ex, reason)
	}
}

// pam_tty_audit applies the last matching directive: enable=* then disable=* is off.
func TestTTYAuditEnableOverriddenByLaterDisableAllQuiet(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/etc/pam.d", 0o755).
		Write("/etc/pam.d/system-auth", 0o644, "session required pam_tty_audit.so enable=* disable=* log_passwd\n").
		Write("/var/log/audit/audit.log", 0o644, "type=TTY msg=...\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("enable=* overridden by a later disable=* enables nobody: %s", reason)
	}
}

func TestLineEnablesAudit(t *testing.T) {
	cases := map[string]bool{
		"session required pam_tty_audit.so enable=*":              true,
		"session required pam_tty_audit.so disable=* enable=root": true,
		"session required pam_tty_audit.so enable=root disable=*": false,
		"session required pam_tty_audit.so disable=*":             false,
		"session required pam_tty_audit.so enable= log_passwd":    false,
		"session required pam_tty_audit.so disable=bob enable=*":  true,
	}
	for line, want := range cases {
		if got := lineEnablesAudit(strings.Fields(line)); got != want {
			t.Errorf("%q: got %v want %v", line, got, want)
		}
	}
}

// ruserok refuses a .rhosts not owned by the user or root, and a hosts.equiv not
// owned by root (verified with live ruserok() on glibc 2.23 and 2.39).
func TestRhostsWrongOwnerIgnoredByRuserok(t *testing.T) {
	env := hvEnv(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001, "eve": 1002}).
		Mkdir("/home/bob", 0o755).
		WriteOwned("/home/bob/.rhosts", 0o644, 1002, 1002, "+ +\n") // owned by eve
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "wildcard trust") {
		t.Fatalf("bob's .rhosts owned by eve is refused by ruserok: %s", reason)
	}
}

func TestHostsEquivNonRootOwnerIgnoredByRuserok(t *testing.T) {
	env := hvEnv(t).WriteOwned("/etc/hosts.equiv", 0o644, 1001, 1001, "+\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "wildcard trust") {
		t.Fatalf("hosts.equiv owned by bob is refused by ruserok: %s", reason)
	}
}

// Positive control for the owner rule: bob's own .rhosts is honoured.
func TestRhostsOwnedByUserIsReported(t *testing.T) {
	env := hvEnv(t).
		Mkdir("/home/bob", 0o755).
		WriteOwned("/home/bob/.rhosts", 0o644, 1001, 1001, "+ +\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/home/bob/.rhosts") || !strings.Contains(reason, "severity: LOW") {
		t.Fatalf("bob's own .rhosts with '+ +' must be reported (LOW, no listener): %v %q", ex, reason)
	}
}
