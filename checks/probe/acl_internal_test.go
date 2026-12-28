package probe

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The two byte strings below were captured verbatim from live files on the lab
// VMs (Ubuntu 16.04 and CentOS Stream 10, identical) with
// `getxattr(path, "system.posix_acl_access")`:
//
//	setfacl -m u:1001:rw on a root:root 0640 file  -> aclUserRW
//	setfacl -m g:1001:rw on a root:root 0640 file  -> aclGroupRW
//
// so the decoder is tested against the real kernel encoding, not a guess.
const (
	aclUserRW  = "0200000001000600ffffffff02000600e903000004000400ffffffff10000600ffffffff20000000ffffffff"
	aclGroupRW = "0200000001000600ffffffff04000400ffffffff08000600e903000010000600ffffffff20000000ffffffff"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// aclTarget builds a sandbox target whose passwd/group resolve uid/gid 1001 to
// a name, so aclWritersFrom can render it.
func aclTarget(t *testing.T) Target {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/group"), []byte("root:x:0:\ndevs:x:1001:bob\n"), 0o644)
	return Sandbox(root, nil)
}

func TestParseACLRealBytes(t *testing.T) {
	entries, ok := parseACL(mustHex(t, aclUserRW))
	if !ok {
		t.Fatal("parseACL rejected a valid ACL")
	}
	// version(4) + 5 entries * 8 = 44 bytes (USER_OBJ, USER, GROUP_OBJ, MASK, OTHER)
	if len(entries) != 5 {
		t.Fatalf("want 5 entries, got %d", len(entries))
	}
	var sawUser bool
	for _, e := range entries {
		if e.tag == aclTagUser {
			sawUser = true
			if e.id != 1001 || e.perm != 0x06 {
				t.Errorf("named user entry wrong: id=%d perm=%d", e.id, e.perm)
			}
		}
	}
	if !sawUser {
		t.Error("named user entry not decoded")
	}
}

func TestParseACLRejectsGarbage(t *testing.T) {
	if _, ok := parseACL([]byte{0x99, 0, 0, 0}); ok {
		t.Error("parseACL accepted a wrong version")
	}
	if _, ok := parseACL([]byte{0x02}); ok {
		t.Error("parseACL accepted a truncated buffer")
	}
}

func TestACLWritersFromNamedUser(t *testing.T) {
	tg := aclTarget(t)
	entries, _ := parseACL(mustHex(t, aclUserRW))
	users, groups, ogWrite := tg.aclWritersFrom(entries, false)
	if len(users) != 1 || users[0] != "bob" {
		t.Fatalf("want named user bob, got %v", users)
	}
	if len(groups) != 0 {
		t.Errorf("want no named groups, got %v", groups)
	}
	// GROUP_OBJ is r-- (perm 4), mask rw (6): effective write must be false, which
	// is the mask-vs-group-bits distinction that makes an ls read wrong.
	if ogWrite {
		t.Error("owning group must NOT be reported writable (mask inflates the mode bits)")
	}
}

func TestACLWritersFromNamedGroup(t *testing.T) {
	tg := aclTarget(t)
	entries, _ := parseACL(mustHex(t, aclGroupRW))
	users, groups, _ := tg.aclWritersFrom(entries, false)
	if len(users) != 0 {
		t.Errorf("want no named users, got %v", users)
	}
	if len(groups) != 1 || groups[0] != "devs" {
		t.Fatalf("want named group devs, got %v", groups)
	}
}

// A mask that denies write must suppress a named-user rw entry: the effective
// permission is entry AND mask.
func TestACLWritersFromMaskDeniesWrite(t *testing.T) {
	tg := aclTarget(t)
	entries, _ := parseACL(mustHex(t, aclUserRW))
	for i := range entries {
		if entries[i].tag == aclTagMask {
			entries[i].perm = 0x04 // read-only mask
		}
	}
	users, _, _ := tg.aclWritersFrom(entries, false)
	if len(users) != 0 {
		t.Fatalf("read-only mask must deny the named user write, got %v", users)
	}
}

// For a directory target, a named ACL entry that grants rw but not x cannot
// create or rename entries (creation needs search), so it is not a writer; the
// same entry with rwx is.
func TestACLWritersFromDirectoryNeedsExec(t *testing.T) {
	tg := aclTarget(t)
	entries, _ := parseACL(mustHex(t, aclUserRW)) // USER perm 6 (rw-), mask 6 (rw-)

	if users, _, _ := tg.aclWritersFrom(entries, true); len(users) != 0 {
		t.Fatalf("rw (no x) ACL on a directory must not be a writer, got %v", users)
	}

	// Grant execute to both the user entry and the mask, then it is a writer.
	for i := range entries {
		if entries[i].tag == aclTagUser || entries[i].tag == aclTagMask {
			entries[i].perm |= aclPermExec // 6 -> 7 (rwx)
		}
	}
	if users, _, _ := tg.aclWritersFrom(entries, true); len(users) != 1 || users[0] != "bob" {
		t.Fatalf("rwx ACL on a directory must report bob, got %v", users)
	}
}

// A directory 0760 root:grp with u:other:r-x: setfacl raises the MASK to rwx, so
// stat shows 0770, but GROUP_OBJ is rw- (no x) and group members cannot create
// entries (verified live: Permission denied). The owning group is not a writer.
func TestACLWritersFromDirectoryOwningGroupNeedsExec(t *testing.T) {
	tg := aclTarget(t)
	entries := []aclEntry{
		{tag: aclTagUserObj, perm: 7, id: 0xffffffff},
		{tag: aclTagUser, perm: 5, id: 1001},
		{tag: aclTagGroupObj, perm: 6, id: 0xffffffff},
		{tag: aclTagMask, perm: 7, id: 0xffffffff},
		{tag: aclTagOther, perm: 0, id: 0xffffffff},
	}
	if _, _, og := tg.aclWritersFrom(entries, true); og {
		t.Fatal("GROUP_OBJ rw- (no x) on a directory must not make the owning group a writer")
	}
	// The same entries on a regular file: write alone is enough.
	if _, _, og := tg.aclWritersFrom(entries, false); !og {
		t.Fatal("GROUP_OBJ rw- on a file is a writer")
	}
	// GROUP_OBJ rwx on the directory: a writer.
	entries[2].perm = 7
	if _, _, og := tg.aclWritersFrom(entries, true); !og {
		t.Fatal("GROUP_OBJ rwx on a directory is a writer")
	}
}

// aclBytes encodes entries in the system.posix_acl_access xattr format.
func aclBytes(entries []aclEntry) []byte {
	b := make([]byte, 4, 4+8*len(entries))
	binary.LittleEndian.PutUint32(b, aclVersion)
	for _, e := range entries {
		var rec [8]byte
		binary.LittleEndian.PutUint16(rec[0:], e.tag)
		binary.LittleEndian.PutUint16(rec[2:], e.perm)
		binary.LittleEndian.PutUint32(rec[4:], e.id)
		b = append(b, rec[:]...)
	}
	return b
}

// Named ACL writers that are root or admin-group members are never reported as
// the actor, whichever path Reach takes.
func TestWritersReachDropsRootAndAdminACLUsers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to set a system.posix_acl_access xattr")
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nadm1:x:1002:1002::/home/adm1:/bin/bash\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/group"), []byte("root:x:0:\nsudo:x:27:adm1\n"), 0o644)
	f := filepath.Join(root, "etc/target")
	os.WriteFile(f, []byte("x"), 0o640)
	acl := aclBytes([]aclEntry{
		{tag: aclTagUserObj, perm: 6, id: 0xffffffff},
		{tag: aclTagUser, perm: 6, id: 0},    // root
		{tag: aclTagUser, perm: 6, id: 1001}, // bob
		{tag: aclTagUser, perm: 6, id: 1002}, // adm1 (sudo)
		{tag: aclTagGroupObj, perm: 4, id: 0xffffffff},
		{tag: aclTagMask, perm: 6, id: 0xffffffff},
		{tag: aclTagOther, perm: 0, id: 0xffffffff},
	})
	if err := syscall.Setxattr(f, "system.posix_acl_access", acl, 0); err != nil {
		t.Skipf("filesystem does not take POSIX ACLs: %v", err)
	}
	tg := Sandbox(root, nil)
	perm, err := tg.Stat("/etc/target")
	if err != nil {
		t.Fatal(err)
	}
	r, ok := tg.WritersReach(perm, "root")
	if !ok || r.Scope != "user bob" {
		t.Fatalf("want scope \"user bob\" (root and sudo member dropped), got %q ok=%v", r.Scope, ok)
	}
}
