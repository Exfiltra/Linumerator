package probe

import (
	"strconv"
	"strings"
)

// Account is one line of /etc/passwd.
type Account struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

// Group is one line of /etc/group.
type Group struct {
	Name    string
	GID     int
	Members []string // explicit members (the 4th field); primary-GID users are added by Members().
}

// nologinShells are the shells a system account uses to mean "cannot log in".
// An account with one of these is not a useful escalation victim: nobody runs a
// login session as it, so planting code in its profile buys nothing.
//
// An empty shell field is NOT listed: in /etc/passwd an empty 7th field means the
// system default shell (/bin/sh), so such an account CAN log in. Treating it as
// nologin would wrongly suppress a real, attacker-reachable account.
var nologinShells = map[string]bool{
	"/usr/sbin/nologin": true, "/sbin/nologin": true,
	"/bin/false": true, "/usr/bin/false": true,
}

// CanLogIn reports whether the account has an interactive shell.
func (a Account) CanLogIn() bool { return !nologinShells[a.Shell] }

// Accounts parses the target's /etc/passwd. A malformed line is skipped rather
// than failing the whole scan.
func (t Target) Accounts() []Account {
	data, err := t.Read("/etc/passwd")
	if err != nil {
		return nil
	}

	var accounts []Account
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(fields[2])
		gid, err2 := strconv.Atoi(fields[3])
		if err1 != nil || err2 != nil {
			continue
		}
		accounts = append(accounts, Account{
			Name: fields[0], UID: uid, GID: gid, Home: fields[5], Shell: fields[6],
		})
	}
	return accounts
}

// Groups parses the target's /etc/group.
func (t Target) Groups() []Group {
	data, err := t.Read("/etc/group")
	if err != nil {
		return nil
	}

	var groups []Group
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		gid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		var members []string
		for _, m := range strings.Split(fields[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
		groups = append(groups, Group{Name: fields[0], GID: gid, Members: members})
	}
	return groups
}

// AccountByName returns the named account, or ok=false.
func (t Target) AccountByName(name string) (Account, bool) {
	for _, a := range t.Accounts() {
		if a.Name == name {
			return a, true
		}
	}
	return Account{}, false
}

// GroupByName returns the named group, or ok=false.
func (t Target) GroupByName(name string) (Group, bool) {
	for _, g := range t.Groups() {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// GroupMembers lists every account in a group: its explicit members plus every
// account whose primary GID is the group's. The result is deduplicated and
// keeps the order explicit-members-first.
func (t Target) GroupMembers(name string) []string {
	group, ok := t.GroupByName(name)
	if !ok {
		return nil
	}

	seen := map[string]bool{}
	var members []string
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			members = append(members, n)
		}
	}
	for _, m := range group.Members {
		add(m)
	}
	for _, a := range t.Accounts() {
		if a.GID == group.GID {
			add(a.Name)
		}
	}
	return members
}

// UnprivilegedMembers lists the members of a group that are not root-equivalent,
// i.e. the accounts that actually gain something by abusing the group. An empty
// result means the group has no member who would escalate.
func (t Target) UnprivilegedMembers(group string) []string {
	var out []string
	for _, name := range t.GroupMembers(group) {
		if name == "root" {
			continue
		}
		if a, ok := t.AccountByName(name); ok && a.UID == 0 {
			continue
		}
		out = append(out, name)
	}
	return out
}

// AdminGroups are the groups whose members already hold full root through sudo on
// a stock install, so a rule or resource granted to them is not an escalation.
var AdminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true}

// GroupConfersAccess reports whether granting access to a group actually hands a
// meaningful privilege to some account other than root and the victim - the
// question every group-write/group-read finding must answer before it fires.
//
//   - An admin group (AdminGroups) is skipped: its members already hold root, so
//     reaching the victim's privileges through the group grants nothing new.
//   - Otherwise membership is resolved with GroupMembers, i.e. the explicit
//     4th-field members PLUS accounts whose primary GID is the group's. The
//     primary-GID half is essential: the raw /etc/group line is empty for groups
//     like ssh_keys and syslog, whose only member joins through its primary GID.
//     A group with no non-root, non-victim member confers nothing.
//
// known is false when the group is absent from the local files (GroupByName
// fails): it may be defined by a directory service (LDAP/SSSD), so the caller
// cannot prove it empty and should keep the finding as unconfirmed rather than
// suppress it. When known is true the confers verdict is authoritative.
func (t Target) GroupConfersAccess(group, victim string) (confers, known bool) {
	if AdminGroups[group] {
		return false, true
	}
	if _, ok := t.GroupByName(group); !ok {
		return true, false // unknown: may come from a directory service
	}
	for _, name := range t.UnprivilegedMembers(group) {
		if name != victim {
			return true, true
		}
	}
	return false, true
}

// AdminUsers returns the set of accounts that belong to a root-equivalent admin group
// (AdminGroups), via explicit membership or primary GID. Checks use it to skip a grant
// to a user who already holds root - the grant is not an escalation.
func (t Target) AdminUsers() map[string]bool {
	set := map[string]bool{}
	for group := range AdminGroups {
		for _, name := range t.GroupMembers(group) {
			set[name] = true
		}
	}
	return set
}
