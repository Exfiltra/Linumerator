package writableconfigs

import (
	"os"
	"strings"
	"syscall"
	"unsafe"

	"linumerator/checks/probe"
)

// FS_IOC_GETFLAGS reads the ext2/ext4/XFS/btrfs inode attribute flags set by
// chattr. FS_APPEND_FL (0x20) is the append-only bit (chattr +a): the file can
// be opened only for append - it cannot be truncated, overwritten, renamed or
// deleted, even by its owner, until a process holding CAP_LINUX_IMMUTABLE
// clears the flag. VM-verified on ext4 (Ubuntu 16.04) and XFS (CentOS Stream
// 10): the owning non-root user could append (>>) but not overwrite (>) or
// rename the file.
const (
	fsIOCGetFlagsBase = 0x80006601 // _IOR('f', 1, 0)
	fsAppendFL        = 0x00000020
)

// _IOR('f', 1, long): sizeof(long) == sizeof(uintptr) on Linux (4 on 32-bit,
// 8 on 64-bit), yielding 0x80046601 on i386/arm and 0x80086601 on amd64/arm64.
var fsIOCGetFlags = uintptr(fsIOCGetFlagsBase) | (unsafe.Sizeof(uintptr(0)) << 16)

// appendOnlyProbe reports whether the regular file at the given absolute target
// path (inside t.Root) has the append-only attribute set. known is false when the
// attribute cannot be determined (the file could not be opened, or the filesystem
// does not support FS_IOC_GETFLAGS): callers then fall back to the ordinary
// writability logic. It is a package variable so unit tests can simulate the
// attribute without needing root and a real ext4/XFS mount.
var appendOnlyProbe = realAppendOnly

func realAppendOnly(t probe.Target, absolute string) (appendOnly, known bool) {
	f, err := os.OpenFile(t.Path(absolute), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, false
	}
	defer f.Close()

	var flags uintptr
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fsIOCGetFlags, uintptr(unsafe.Pointer(&flags)))
	if errno != 0 {
		return false, false
	}
	return flags&fsAppendFL != 0, true
}

// hasShebang reports whether file content begins with a "#!" interpreter line,
// the marker of an executable script. Appending lines to an append-only script
// run as root is code execution; appending bytes to a compiled (ELF) program is
// inert, so the distinction decides whether an append-only writable helper is a
// real path.
func hasShebang(content string) bool {
	return strings.HasPrefix(content, "#!")
}
