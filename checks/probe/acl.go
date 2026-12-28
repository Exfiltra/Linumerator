package probe

import (
	"encoding/binary"
	"sort"
	"strconv"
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
// when the path carries no ACL or it cannot be read.
func (t Target) readACL(absolute string) ([]aclEntry, bool) {
	size, err := syscall.Getxattr(t.Path(absolute), "system.posix_acl_access", nil)
	if err != nil || size <= 4 {
		return nil, false
	}
	buf := make([]byte, size)
	n, err := syscall.Getxattr(t.Path(absolute), "system.posix_acl_access", buf)
	if err != nil || n < 4 {
		return nil, false
	}
	return parseACL(buf[:n])
}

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
	mask := uint16(0xffff)
	hasMask := false
	for _, e := range entries {
		if e.tag == aclTagMask {
			mask, hasMask = e.perm, true
		}
	}
	effective := func(perm, want uint16) bool {
		if hasMask {
			perm &= mask
		}
		return perm&want == want
	}
	want := uint16(aclPermWrite)
	if requireExec {
		want |= aclPermExec
	}

	for _, e := range entries {
		switch e.tag {
		case aclTagUser:
			if effective(e.perm, want) {
				if name := t.UserName(int(e.id)); name != "" {
					users = append(users, name)
				} else {
					users = append(users, "uid "+strconv.Itoa(int(e.id)))
				}
			}
		case aclTagGroup:
			if effective(e.perm, want) {
				if name := t.GroupName(int(e.id)); name != "" {
					groups = append(groups, name)
				}
			}
		case aclTagGroupObj:
			owningGroupWrite = effective(e.perm, want)
		}
	}
	sort.Strings(users)
	sort.Strings(groups)
	return users, groups, owningGroupWrite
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
