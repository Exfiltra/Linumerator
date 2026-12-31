package capabilities

import (
	"path"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// Stock SSSD privileged helpers.
//
// On RHEL-family systems (verified on CentOS Stream 10, sssd 2.x) the sssd package
// ships its privileged children as 0750 root:sssd with permitted-only file
// capabilities, instead of setuid-root, because sssd runs as the unprivileged
// "sssd" service account:
//
//	/usr/libexec/sssd/krb5_child     cap_dac_read_search,cap_setgid,cap_setuid=p
//	/usr/libexec/sssd/ldap_child     cap_dac_read_search=p
//	/usr/libexec/sssd/selinux_child  cap_setgid,cap_setuid=p
//	/usr/libexec/sssd/sssd_pam       cap_dac_read_search=p
//
// Only the sssd daemon's own account can execute them, and that account has no
// login shell. They are therefore reachable only by an attacker who has already
// compromised the sssd service itself - which is a separate, deliberate design by
// the package, not a misconfiguration. Reporting them flagged every stock
// CentOS Stream 10 host with seven findings.
//
// The skip applies only while EVERY stock property still holds (stockSSSDHelper);
// any deviation - another member in group sssd, a login shell or non-system UID on
// the sssd account, a wider mode, a capability beyond the shipped set, the
// effective flag, another owner or directory - and the file is reported as usual.
var sssdStockCaps = map[string][]string{
	"krb5_child":    {"cap_dac_read_search", "cap_setgid", "cap_setuid"},
	"ldap_child":    {"cap_dac_read_search"},
	"selinux_child": {"cap_setgid", "cap_setuid"},
	"sssd_pam":      {"cap_dac_read_search"},
}

const (
	sssdDir     = "/usr/libexec/sssd"
	sssdAccount = "sssd"
	sssdGroup   = "sssd"
)

// stockSSSDHelper reports whether perm/caps is an unmodified stock SSSD helper
// whose only possible executor is the stock sssd service account. The reason is
// for tests and debugging: which stock property failed.
func stockSSSDHelper(t probe.Target, perm probe.Permission, caps fileCaps) (bool, string) {
	if path.Dir(perm.Path) != sssdDir {
		return false, "not in " + sssdDir
	}
	allowed, ok := sssdStockCaps[path.Base(perm.Path)]
	if !ok {
		return false, "not a known sssd helper"
	}

	// Capabilities: within the shipped set, permitted only (no effective flag, no
	// inheritable), as the package installs them.
	var stock uint64
	for _, name := range allowed {
		for bit, known := range capNames {
			if known == name {
				stock |= 1 << uint(bit)
			}
		}
	}
	if caps.permitted&^stock != 0 {
		return false, "capability beyond the shipped set"
	}
	if caps.effective || caps.inheritable != 0 {
		return false, "flags differ from the shipped =p"
	}

	// File: root-owned, group sssd, no access for others, no write for the group.
	if perm.UID != 0 {
		return false, "not owned by root"
	}
	if perm.Group != sssdGroup {
		return false, "group is not " + sssdGroup
	}
	if perm.Mode&0o007 != 0 || perm.Mode&0o020 != 0 {
		return false, "mode wider than 0750"
	}

	// Group: exists locally and its only member (explicit or by primary GID) is
	// the sssd account. A group not in /etc/group (directory service) cannot be
	// verified.
	if _, ok := t.GroupByName(sssdGroup); !ok {
		return false, "group sssd not in /etc/group"
	}
	for _, m := range t.GroupMembers(sssdGroup) {
		if m != sssdAccount {
			return false, "group sssd has extra member " + m
		}
	}

	// Account: a system account (UID below login.defs UID_MIN, not 0) with no
	// login shell. If the account is absent the group has no member at all, and
	// GroupConfersAccess already keeps the file quiet.
	if a, ok := t.AccountByName(sssdAccount); ok {
		if a.UID == 0 || a.UID >= uidMin(t) {
			return false, "sssd account is not a system account"
		}
		if a.CanLogIn() {
			return false, "sssd account has a login shell"
		}
	}
	return true, ""
}

// uidMin is the first regular-user UID from /etc/login.defs (UID_MIN), 1000 when
// unset or unreadable - the default on every supported distribution.
func uidMin(t probe.Target) int {
	body, err := t.Read("/etc/login.defs")
	if err != nil {
		return 1000
	}
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "UID_MIN" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1000
}
