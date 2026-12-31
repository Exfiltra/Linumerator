package capabilities

import (
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
)

// Decoding of the security.capability extended attribute (struct vfs_cap_data,
// include/uapi/linux/capability.h). This replaces running getcap: the kernel's
// on-disk format is small and fixed, and reading it in-process means T-06 needs
// no libcap on the target.
//
// Layout, every field a little-endian u32:
//
//	magic_etc                           revision (top byte) | flags (bit 0 = effective)
//	data[0].permitted, data[0].inheritable    capabilities 0..31
//	data[1].permitted, data[1].inheritable    capabilities 32..63   (revision 2 and 3)
//	rootid                                    owning user ns root   (revision 3 only)
//
// The kernel accepts an attribute only at exactly its revision's size and
// refuses to execute the file otherwise, so any other size is rejected here.
const (
	vfsCapRevisionMask  = 0xFF000000
	vfsCapRevision1     = 0x01000000 // 32-bit capabilities, 12 bytes
	vfsCapRevision2     = 0x02000000 // 64-bit capabilities, 20 bytes
	vfsCapRevision3     = 0x03000000 // revision 2 plus rootid, 24 bytes
	vfsCapFlagEffective = 0x000001
)

// fileCaps is one decoded security.capability attribute.
type fileCaps struct {
	permitted   uint64
	inheritable uint64
	effective   bool   // every permitted capability is raised at exec
	rootID      uint32 // revision 3 only: 0 means the host's root
	revision    int
}

var errBadCapXattr = errors.New("malformed security.capability attribute")

// decodeVFSCap decodes a raw security.capability value.
func decodeVFSCap(b []byte) (fileCaps, error) {
	if len(b) < 4 {
		return fileCaps{}, errBadCapXattr
	}
	le := binary.LittleEndian
	magic := le.Uint32(b[0:4])
	c := fileCaps{effective: magic&vfsCapFlagEffective != 0}

	switch magic & vfsCapRevisionMask {
	case vfsCapRevision1:
		if len(b) != 12 {
			return fileCaps{}, errBadCapXattr
		}
		c.revision = 1
		c.permitted = uint64(le.Uint32(b[4:8]))
		c.inheritable = uint64(le.Uint32(b[8:12]))
	case vfsCapRevision2, vfsCapRevision3:
		want := 20
		c.revision = 2
		if magic&vfsCapRevisionMask == vfsCapRevision3 {
			want, c.revision = 24, 3
		}
		if len(b) != want {
			return fileCaps{}, errBadCapXattr
		}
		c.permitted = uint64(le.Uint32(b[4:8])) | uint64(le.Uint32(b[12:16]))<<32
		c.inheritable = uint64(le.Uint32(b[8:12])) | uint64(le.Uint32(b[16:20]))<<32
		if c.revision == 3 {
			c.rootID = le.Uint32(b[20:24])
		}
	default:
		return fileCaps{}, errBadCapXattr
	}
	return c, nil
}

// allPermitted reports whether every capability 0..lastCap is permitted, which is
// what "setcap =ep" (getcap prints "=ep") writes.
func (c fileCaps) allPermitted(lastCap int) bool {
	if lastCap < 0 || lastCap > 63 {
		return false
	}
	want := uint64(1)<<uint(lastCap+1) - 1
	if lastCap == 63 {
		want = ^uint64(0)
	}
	return c.permitted&want == want
}

// flags renders one capability's flags in getcap's order ("eip" subset). bit < 0
// renders the flags shared by the whole permitted set (used for "=ep").
func (c fileCaps) flags(bit int) string {
	var f strings.Builder
	if c.effective {
		f.WriteByte('e')
	}
	if bit >= 0 && c.inheritable&(1<<uint(bit)) != 0 {
		f.WriteByte('i')
	}
	f.WriteByte('p')
	return f.String()
}

// text renders the file's permitted capabilities the way getcap groups them
// ("cap_net_raw,cap_setuid=ep"), for evidence. Capabilities this package has no
// name for are shown by number, as libcap does.
func (c fileCaps) text(lastCap int) string {
	if c.allPermitted(lastCap) {
		return "=" + c.flags(-1)
	}
	groups := map[string][]string{}
	var order []string
	for bit := 0; bit < 64; bit++ {
		if c.permitted&(1<<uint(bit)) == 0 {
			continue
		}
		f := c.flags(bit)
		if _, ok := groups[f]; !ok {
			order = append(order, f)
		}
		groups[f] = append(groups[f], capName(bit))
	}
	parts := make([]string, 0, len(order))
	for _, f := range order {
		parts = append(parts, strings.Join(groups[f], ",")+"="+f)
	}
	return strings.Join(parts, " ")
}

// capName is libcap's name for capability number bit.
func capName(bit int) string {
	if bit >= 0 && bit < len(capNames) {
		return capNames[bit]
	}
	return strconv.Itoa(bit)
}

// capNames maps capability numbers to libcap's names (include/uapi/linux/capability.h).
var capNames = []string{
	"cap_chown",              // 0
	"cap_dac_override",       // 1
	"cap_dac_read_search",    // 2
	"cap_fowner",             // 3
	"cap_fsetid",             // 4
	"cap_kill",               // 5
	"cap_setgid",             // 6
	"cap_setuid",             // 7
	"cap_setpcap",            // 8
	"cap_linux_immutable",    // 9
	"cap_net_bind_service",   // 10
	"cap_net_broadcast",      // 11
	"cap_net_admin",          // 12
	"cap_net_raw",            // 13
	"cap_ipc_lock",           // 14
	"cap_ipc_owner",          // 15
	"cap_sys_module",         // 16
	"cap_sys_rawio",          // 17
	"cap_sys_chroot",         // 18
	"cap_sys_ptrace",         // 19
	"cap_sys_pacct",          // 20
	"cap_sys_admin",          // 21
	"cap_sys_boot",           // 22
	"cap_sys_nice",           // 23
	"cap_sys_resource",       // 24
	"cap_sys_time",           // 25
	"cap_sys_tty_config",     // 26
	"cap_mknod",              // 27
	"cap_lease",              // 28
	"cap_audit_write",        // 29
	"cap_audit_control",      // 30
	"cap_setfcap",            // 31
	"cap_mac_override",       // 32
	"cap_mac_admin",          // 33
	"cap_syslog",             // 34
	"cap_wake_alarm",         // 35
	"cap_block_suspend",      // 36
	"cap_audit_read",         // 37
	"cap_perfmon",            // 38
	"cap_bpf",                // 39
	"cap_checkpoint_restore", // 40
}
