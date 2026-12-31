package probe

import (
	"encoding/binary"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// POSIX access-ACL decoding.
//
// A write check that only reads the mode bits misses a grant made through a
// POSIX ACL: `setfacl -m u:bob:rw /etc/sudoers` leaves the file root:root 0640 in
// ls output, yet bob can rewrite it. CHANGE-10 already consults ACLs on the
// directories on the way to a path (for reachability); this adds the ACL on the
// target file itself, closing the false negative recorded as gap item 7.
//
// The on-disk format of the system.posix_acl_access xattr is a 4-byte version
// (little-endian, 0x0002) followed by fixed 8-byte entries: a 2-byte tag, a
// 2-byte permission set, and a 4-byte id (0xffffffff when the entry names no
// id). Verified against live files on Ubuntu 16.04 and CentOS Stream 10, whose
// bytes are identical.
const (
	aclTagUserObj  = 0x01 // the owner's permission (== user mode bits)
	aclTagUser     = 0x02 // a named user, with uid in the id field
	aclTagGroupObj = 0x04 // the owning group's permission
	aclTagGroup    = 0x08 // a named group, with gid in the id field
	aclTagMask     = 0x10 // the mask that limits USER, GROUP and GROUP_OBJ
	aclTagOther    = 0x20 // everyone else (== other mode bits)

	aclPermWrite = 0x02
	aclPermExec  = 0x01
	aclVersion   = 0x0002
)

// aclEntry is one decoded entry of a POSIX access ACL.
type aclEntry struct {
	tag  uint16
	perm uint16
	id   uint32
}

// parseACL decodes the raw system.posix_acl_access xattr value. It returns
// ok=false for an empty value, a wrong version, or a truncated buffer, so a
// malformed ACL never produces a bogus writer.
func parseACL(raw []byte) ([]aclEntry, bool) {
	if len(raw) < 4 || binary.LittleEndian.Uint32(raw[:4]) != aclVersion {
		return nil, false
	}
	var entries []aclEntry
	for off := 4; off+8 <= len(raw); off += 8 {
		entries = append(entries, aclEntry{
			tag:  binary.LittleEndian.Uint16(raw[off : off+2]),
			perm: binary.LittleEndian.Uint16(raw[off+2 : off+4]),
			id:   binary.LittleEndian.Uint32(raw[off+4 : off+8]),
		})
	}
	return entries, true
}

// readACL reads and decodes the access ACL of an absolute host path. ok is false
// when the path carries no ACL or it cannot be read. A sandbox target supplies
// the attribute through its Xattr hook (tests cannot set system.* attributes on
// files they do not own), exactly as Getxattr does.
func (t Target) readACL(absolute string) ([]aclEntry, bool) {
	if t.Xattr != nil {
		raw, err := t.Xattr(absolute, aclXattr)
		if err != nil || len(raw) <= 4 {
			return nil, false
		}
		return parseACL(raw)
	}
	size, err := syscall.Getxattr(t.Path(absolute), aclXattr, nil)
	if err != nil || size <= 4 {
		return nil, false
	}
	buf := make([]byte, size)
	n, err := syscall.Getxattr(t.Path(absolute), aclXattr, buf)
	if err != nil || n < 4 {
		return nil, false
	}
	return parseACL(buf[:n])
}

// aclXattr is the extended attribute holding a path's POSIX access ACL.
const aclXattr = "system.posix_acl_access"

// aclWritersFrom turns decoded ACL entries into the extra write grants the mode
// bits do not express. Only ACL_USER and ACL_GROUP entries are "extra": the
// owner, owning group and other classes are already modelled by the mode. It
// also returns the owning group's TRUE effective write (GROUP_OBJ permission AND
// the mask), because when an ACL is present the group mode bits show the mask,
// not the owning group's own permission - so reading the mode bit alone would
// both miss the named grants and MISREAD the owning group (a root:staff 0640
// file with a u:bob:rw ACL shows group rw in ls, yet staff keeps r--). Names are
// resolved against the target's own passwd/group files.
//
// requireExec adds the execute (search) bit to what every entry needs: for a
// directory target, creating or renaming an entry needs write AND search, so an
// entry that grants rw but not x is not a writer. This applies to GROUP_OBJ too:
// under an ACL the mode's group bits are the MASK, so WritersReach's
// perm.Mode&0o010 test reads the mask's x, not the owning group's own x, and only
// this masked GROUP_OBJ value is authoritative.
func (t Target) aclWritersFrom(entries []aclEntry, requireExec bool) (users, groups []string, owningGroupWrite bool) {
	want := uint16(aclPermWrite)
	if requireExec {
		want |= aclPermExec
	}
	g := t.aclGrantsFrom(entries, want)
	return g.Users, g.Groups, g.OwningGroup
}

// ACLGrants is what a POSIX access ACL grants beyond the owner and "other"
// classes, for one permission (write, execute, ...), with the mask applied.
//
//   - Users: named ACL_USER entries, rendered as the account name, or "uid N"
//     when the uid is not in the local passwd file (an LDAP/SSSD account).
//   - Groups: named ACL_GROUP entries, rendered as the group name, or "gid N"
//     when the gid is not in the local group file. An unresolved group is KEPT:
//     its members come from a directory service the local files cannot list, so
//     dropping it would hide a real grant (VM-verified 2026-12-31: an ACL
//     g:25002:rwx on a NOPASSWD sudo target was missed).
//   - OwningGroup: the owning group's TRUE permission (GROUP_OBJ AND mask). With
//     an ACL present the mode's group bits show the mask, not GROUP_OBJ.
type ACLGrants struct {
	Users       []string
	Groups      []string
	OwningGroup bool
}

// aclGrantsFrom resolves the entries that grant every bit of want.
func (t Target) aclGrantsFrom(entries []aclEntry, want uint16) ACLGrants {
	mask := uint16(0xffff)
	hasMask := false
	for _, e := range entries {
		if e.tag == aclTagMask {
			mask, hasMask = e.perm, true
		}
	}
	effective := func(perm uint16) bool {
		if hasMask {
			perm &= mask
		}
		return perm&want == want
	}

	var g ACLGrants
	for _, e := range entries {
		switch e.tag {
		case aclTagUser:
			if effective(e.perm) {
				if name := t.UserName(int(e.id)); name != "" {
					g.Users = append(g.Users, name)
				} else {
					g.Users = append(g.Users, "uid "+strconv.Itoa(int(e.id)))
				}
			}
		case aclTagGroup:
			if effective(e.perm) {
				if name := t.GroupName(int(e.id)); name != "" {
					g.Groups = append(g.Groups, name)
				} else {
					g.Groups = append(g.Groups, "gid "+strconv.Itoa(int(e.id)))
				}
			}
		case aclTagGroupObj:
			g.OwningGroup = effective(e.perm)
		}
	}
	sort.Strings(g.Users)
	sort.Strings(g.Groups)
	return g
}

// ACLExecGrants reads perm.Path's access ACL and returns who it lets execute the
// file beyond the owner and "other" classes. present is false when the file has
// no ACL; the caller then reads the mode bits as usual.
func (t Target) ACLExecGrants(perm Permission) (ACLGrants, bool) {
	entries, ok := t.readACL(perm.Path)
	if !ok {
		return ACLGrants{}, false
	}
	return t.aclGrantsFrom(entries, aclPermExec), true
}

// ACLWriteGrants is ACLExecGrants for write (plus search, for a directory).
func (t Target) ACLWriteGrants(perm Permission) (ACLGrants, bool) {
	entries, ok := t.readACL(perm.Path)
	if !ok {
		return ACLGrants{}, false
	}
	want := uint16(aclPermWrite)
	if perm.IsDir {
		want |= aclPermExec
	}
	return t.aclGrantsFrom(entries, want), true
}

// IsUnresolvedID reports whether a rendered name is a numeric "uid N" / "gid N"
// fallback, i.e. an account or group the local files cannot resolve.
func IsUnresolvedID(name string) bool {
	return strings.HasPrefix(name, "uid ") || strings.HasPrefix(name, "gid ")
}

// aclWriters reads perm.Path's ACL and returns its named-user and named-group
// write grants plus the owning group's true effective write. present is false
// when the path carries no ACL, in which case the caller keeps using the mode
// bits unchanged.
func (t Target) aclWriters(perm Permission) (users, groups []string, owningGroupWrite, present bool) {
	entries, ok := t.readACL(perm.Path)
	if !ok {
		return nil, nil, false, false
	}
	users, groups, owningGroupWrite = t.aclWritersFrom(entries, perm.IsDir)
	return users, groups, owningGroupWrite, true
}
