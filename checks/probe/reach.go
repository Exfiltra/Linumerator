package probe

import (
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Reachability: who can actually get to a path.
//
// Opening, chmod-ing or creating anything needs search (execute) permission on
// every directory the kernel looks a name up in on the way. Read permission on a
// directory is neither needed nor enough. Verified on Ubuntu 16.04 (kernel 4.15)
// and CentOS Stream 10 (kernel 6.12) as an unprivileged user:
//
//   - a 0666 file in a 0700 root:root directory: write and read denied;
//   - the same file in a 0711 directory: write and read allowed;
//   - the same file in a 0744 directory (read, no search): read denied;
//   - a 0750 root:G directory: members of G get through, others do not;
//   - a 0700 grandparent blocks access even when the parent is 0755;
//   - a 0000 directory owned by the user: they chmod it and get through;
//   - a file the user owns inside a 0700 root directory: chmod denied;
//   - a symlink in a 0755 directory to a file in a 0700 directory: denied;
//   - a 0700 directory with an ACL entry u:user:x: allowed (mode shows 0710).
//
// So a mode bit alone over-reports: the audience a mode names is narrowed here to
// the accounts that can also search every directory on the way.

// Audience names who the mode bits (and ownership) of a path let in, before
// reachability is considered.
type Audience struct {
	World bool     // any user (the "other" bits)
	Group string   // members of this group; "" for none
	Owner string   // this (non-root) owner, who can chmod the path; "" for none
	Users []string // specific named accounts (e.g. from a POSIX ACL on the path)
	// ACL is set when Users (or Group) come from a POSIX ACL rather than the mode
	// bits, so the evidence can say so - a named-user ACL grant is invisible in ls.
	ACL bool
	// KeepAdmin keeps admin-group (sudo/wheel/admin/root group) members in a
	// narrowed audience. By default they are dropped as "already root", which is
	// right where the grant needs nothing sudo does not already give them. A
	// setuid or capability binary, though, hands root WITHOUT the password sudo
	// demands, so a member whose password is locked or unknown still gains from
	// it (VM-verified: T-04 and T-06). uid-0 accounts and the victim are still
	// dropped.
	KeepAdmin bool
}

// Reached is an Audience after reachability. Scope is the human-readable actor
// ("any user on the system", "members of group adm", "user bob", "its owner bob").
// Limit explains a narrowing, naming the directory that restricts access; it is
// empty when the mode bits alone decided the audience.
type Reached struct {
	Scope     string
	OwnerOnly bool
	Limit     string
}

// userSet is a set of account names, or every account (all), or an answer that
// cannot be worked out from the local files (unknown: a group from a directory
// service, or a directory with a POSIX ACL).
type userSet struct {
	all     bool
	unknown bool
	users   map[string]bool
}

func everyone() userSet     { return userSet{all: true} }
func unknownUsers() userSet { return userSet{unknown: true} }
func someUsers(names ...string) userSet {
	s := userSet{users: map[string]bool{}}
	for _, n := range names {
		if n != "" {
			s.users[n] = true
		}
	}
	return s
}

func (a userSet) intersect(b userSet) userSet {
	switch {
	case a.unknown || b.unknown:
		return unknownUsers()
	case a.all:
		return b
	case b.all:
		return a
	}
	out := someUsers()
	for n := range a.users {
		if b.users[n] {
			out.users[n] = true
		}
	}
	return out
}

// dirLimit is one directory on the way to a path that not every user can search.
type dirLimit struct {
	perm       Permission
	traversers userSet
}

// searchedDirs returns every directory the kernel searches to resolve absolute,
// following symlinks (including absolute and relative links in intermediate
// components) the way path resolution does. "/" is included on a real host and
// left out in a sandbox, whose root is a private temporary directory. When the
// path cannot be resolved (a component is missing or not visible to the scanner),
// it falls back to the lexical ancestors.
func (t Target) searchedDirs(absolute string) []string {
	seen := map[string]bool{}
	var dirs []string
	add := func(d string) {
		if d == "/" && t.Root != "" {
			return
		}
		if !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}

	parts := splitPath(absolute)
	cur := "/"
	hops := 0
	resolved := true
	for len(parts) > 0 {
		p := parts[0]
		parts = parts[1:]
		switch p {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			continue
		}
		add(cur) // a name is looked up in cur: cur must be searchable
		next := path.Join(cur, p)
		fi, err := os.Lstat(t.Path(next))
		if err != nil {
			resolved = false
			break
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			target, err := os.Readlink(t.Path(next))
			if err != nil || hops > 40 {
				resolved = false
				break
			}
			if !strings.HasPrefix(target, "/") {
				target = path.Join(cur, target)
			}
			parts = append(splitPath(target), parts...)
			cur = "/"
			continue
		}
		cur = next
	}

	if !resolved {
		for d := path.Dir(path.Clean("/" + absolute)); ; d = path.Dir(d) {
			add(d)
			if d == "/" {
				break
			}
		}
	}
	return dirs
}

func splitPath(p string) []string {
	return strings.Split(strings.TrimPrefix(path.Clean("/"+p), "/"), "/")
}

// hasACL reports whether a path carries a POSIX access ACL. With an ACL the group
// bits of the mode are only a mask, and named users or groups may hold search
// permission the mode does not show.
func (t Target) hasACL(absolute string) bool {
	if t.Xattr != nil {
		raw, err := t.Xattr(absolute, aclXattr)
		return err == nil && len(raw) > 0
	}
	sz, err := syscall.Getxattr(t.Path(absolute), aclXattr, nil)
	return err == nil && sz > 0
}

// traversers is the set of accounts that can search dir: everyone when the
// "other" execute bit is set; otherwise its owner (who can always chmod it) plus
// the members of its group when the group execute bit is set.
func (t Target) traversers(dir string, perm Permission) userSet {
	if t.hasACL(dir) {
		return unknownUsers()
	}
	if perm.Mode&0o001 != 0 {
		return everyone()
	}
	s := someUsers(ownerKey(perm))
	if perm.Mode&0o010 != 0 {
		if _, ok := t.GroupByName(perm.Group); !ok {
			return unknownUsers() // may be a directory-service group
		}
		for _, m := range t.GroupMembers(perm.Group) {
			s.users[m] = true
		}
	}
	return s
}

// ownerKey names a path's owner, by uid when the account is not in the local files.
func ownerKey(perm Permission) string {
	if perm.Owner != "" {
		return perm.Owner
	}
	return "uid " + strconv.Itoa(perm.UID)
}

// dirLimits lists the directories on the way to absolute that restrict who can
// get through. A directory the scanner cannot stat is treated as unknown.
func (t Target) dirLimits(absolute string) []dirLimit {
	var limits []dirLimit
	for _, d := range t.searchedDirs(absolute) {
		perm, err := t.Stat(d)
		if err != nil {
			limits = append(limits, dirLimit{perm: Permission{Path: d}, traversers: unknownUsers()})
			continue
		}
		tr := t.traversers(d, perm)
		if tr.all {
			continue
		}
		limits = append(limits, dirLimit{perm: perm, traversers: tr})
	}
	return limits
}

// Reach narrows an audience to the accounts that can also search every directory
// on the way to absolute. Accounts with UID 0, the victim and members of the admin
// groups are dropped from a narrowed set, matching GroupConfersAccess. ok is false
// when nobody in the audience can reach the path.
//
// When reachability cannot be worked out (an ACL on a directory, a group absent
// from the local files, a directory the scanner cannot stat) the audience is kept
// as the mode bits name it, so an unknown never hides a finding.
func (t Target) Reach(absolute string, a Audience, victim string) (Reached, bool) {
	if !a.World && a.Group == "" && a.Owner == "" && len(a.Users) == 0 {
		return Reached{}, false
	}
	limits := t.dirLimits(absolute)
	if len(limits) == 0 {
		// Every directory on the way is searchable by all. Mode-based audiences
		// keep their unnarrowed wording; named ACL users must still be filtered of
		// admin/root/victim, which reachUnlimited does.
		if r, ok := t.reachUnlimited(a, victim); ok {
			return r, true
		}
		return unnarrowed(a), true
	}

	gate := everyone()
	for _, l := range limits {
		gate = gate.intersect(l.traversers)
	}
	if gate.unknown {
		return unnarrowed(a), true
	}

	drop := t.dropSetFor(a, victim)
	filter := func(s userSet) []string {
		var out []string
		for n := range s.users {
			if !drop[n] {
				out = append(out, n)
			}
		}
		sort.Strings(out)
		return out
	}

	limit := limitNote(limits)

	if a.World {
		if users := filter(gate); len(users) > 0 {
			return Reached{Scope: userList(users), Limit: limit}, true
		}
	}
	if a.Group != "" {
		var members userSet
		if _, ok := t.GroupByName(a.Group); ok {
			members = someUsers(t.GroupMembers(a.Group)...)
		} else {
			members = unknownUsers()
		}
		got := members.intersect(gate)
		if got.unknown {
			return Reached{Scope: "members of group " + a.Group}, true
		}
		if users := filter(got); len(users) > 0 {
			if len(users) == len(filter(members)) {
				return Reached{Scope: "members of group " + a.Group}, true
			}
			return Reached{Scope: userList(users), Limit: limit}, true
		}
	}
	if len(a.Users) > 0 {
		if users := filter(someUsers(a.Users...).intersect(gate)); len(users) > 0 {
			return Reached{Scope: userList(users), Limit: aclNote(a, limit)}, true
		}
	}
	if a.Owner != "" && gate.users[a.Owner] && !drop[a.Owner] {
		return Reached{Scope: "its owner " + a.Owner, OwnerOnly: true}, true
	}
	return Reached{}, false
}

// reachUnlimited resolves the named-ACL-user audience when no directory on the
// way restricts search (gate is everyone). It still drops admin, root and the
// victim. Mode-based audiences (World, Group, Owner) are left to unnarrowed,
// which keeps their established wording, so this returns ok=false for them.
func (t Target) reachUnlimited(a Audience, victim string) (Reached, bool) {
	if a.World || a.Group != "" || len(a.Users) == 0 {
		return Reached{}, false
	}
	drop := t.dropSetFor(a, victim)
	var users []string
	for _, u := range a.Users {
		if !drop[u] {
			users = append(users, u)
		}
	}
	if len(users) == 0 {
		return Reached{}, false
	}
	sort.Strings(users)
	return Reached{Scope: userList(users), Limit: aclNote(a, "")}, true
}

// dropSet is the set of accounts a narrowed audience never names: every admin-group
// member, every uid 0 account, root, and the victim. They either already hold the
// victim's privileges or are the victim.
func (t Target) dropSet(victim string) map[string]bool {
	drop := t.AdminUsers()
	for _, acct := range t.Accounts() {
		if acct.UID == 0 {
			drop[acct.Name] = true
		}
	}
	drop["root"] = true
	drop[victim] = true
	return drop
}

// dropSetFor is dropSet, minus the admin-group members when the audience keeps
// them (Audience.KeepAdmin).
func (t Target) dropSetFor(a Audience, victim string) map[string]bool {
	if !a.KeepAdmin {
		return t.dropSet(victim)
	}
	drop := map[string]bool{"root": true, victim: true}
	for _, acct := range t.Accounts() {
		if acct.UID == 0 {
			drop[acct.Name] = true
		}
	}
	return drop
}

// aclNoteText explains that a writer was found through a POSIX ACL, which ls does
// not reveal - essential context for an auditor reproducing the finding.
const aclNoteText = "granted by a named POSIX ACL entry the mode bits do not show"

// aclNote appends the ACL explanation to a reachability limit when the audience
// came from an ACL, so the evidence states how the access was granted.
func aclNote(a Audience, limit string) string {
	if !a.ACL {
		return limit
	}
	if limit == "" {
		return aclNoteText
	}
	return limit + "; " + aclNoteText
}

// unnarrowed renders an audience exactly as the mode bits name it.
func unnarrowed(a Audience) Reached {
	switch {
	case a.Group != "" && a.World:
		return Reached{Scope: "group " + a.Group + " and any other user"}
	case a.Group != "":
		return Reached{Scope: "members of group " + a.Group}
	case a.World:
		return Reached{Scope: "any user on the system"}
	case len(a.Users) > 0:
		return Reached{Scope: userList(a.Users), Limit: aclNote(a, "")}
	default:
		return Reached{Scope: "its owner " + a.Owner, OwnerOnly: true}
	}
}

func userList(users []string) string {
	if len(users) == 1 {
		return "user " + users[0]
	}
	if len(users) > 4 {
		return "users " + strings.Join(users[:4], ", ") + " and " + strconv.Itoa(len(users)-4) + " more"
	}
	return "users " + strings.Join(users, ", ")
}

// limitNote names the directory that restricts access, for the evidence line.
func limitNote(limits []dirLimit) string {
	l := limits[0] // the outermost restricting directory gates everything below it
	return "only reachable through " + l.perm.Path + " (" + l.perm.ModeString() + " " + l.perm.OwnerString() + ")"
}
