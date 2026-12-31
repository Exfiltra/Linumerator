package probe

import (
	"path"
	"strings"
	"sync"
)

// walkPruneDirs are never descended by the whole-filesystem walk: kernel virtual
// trees that hold no real on-disk files. Pruning /dev also skips /dev/shm; a
// caller that needs /dev/shm walks it separately.
var walkPruneDirs = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true,
}

// WalkSkipFSTypes are filesystems the whole-filesystem walk does not cross into,
// identified by the mount table:
//   - kernel pseudo-filesystems (no real files);
//   - network and automount filesystems (a dead server could hang the scan);
//   - hypervisor and host-share filesystems (WSL drvfs/9p, virtiofs, VirtualBox
//     and VMware shared folders). These expose the HOST's disks rather than the
//     guest's own system files, and walking them made a WSL scan cross every
//     Windows drive (minutes per walk). This is a scoping decision: a setuid
//     file on such a share is outside this walk and is documented as a known
//     limit of T-04.
//
// Real on-disk and container filesystems - ext*, xfs, btrfs, tmpfs, overlay,
// squashfs - are walked.
var WalkSkipFSTypes = map[string]bool{
	// kernel pseudo-filesystems
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "mqueue": true, "hugetlbfs": true,
	"debugfs": true, "tracefs": true, "securityfs": true, "pstore": true,
	"bpf": true, "configfs": true, "fusectl": true, "binfmt_misc": true,
	"rpc_pipefs": true, "selinuxfs": true, "nsfs": true, "efivarfs": true,
	// network / automount filesystems (hang risk)
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true,
	"ceph": true, "glusterfs": true, "afs": true, "autofs": true,
	"fuse.sshfs": true, "fuse.s3fs": true, "fuse.rclone": true, "fuse.gvfsd-fuse": true,
	"davfs": true, "fuse.davfs2": true,
	// hypervisor / host-share filesystems
	"9p": true, "drvfs": true, "virtiofs": true, "vboxsf": true,
	"vmhgfs": true, "fuse.vmhgfs-fuse": true,
}

// walkMaxDepth bounds the recursion as a safety net. Symlinks are never
// followed, so the tree is acyclic; this only guards a pathologically deep tree.
const walkMaxDepth = 50

// walkCache holds the one whole-filesystem walk per process on the live host. The
// walk collects setuid/setgid files (T-04, T-05, T-12) and file capabilities
// (T-06) together, so the tree is read once however many checks need it.
var walkCache struct {
	sync.Mutex
	done  bool
	setid []Permission
	caps  []FileCap
}

// FileCap is a regular file carrying a security.capability extended attribute,
// with the attribute's raw bytes (a struct vfs_cap_data, undecoded: decoding and
// judging it is T-06's job).
type FileCap struct {
	Perm Permission
	Raw  []byte
}

// capXattr is the extended attribute in which the kernel stores file capabilities.
const capXattr = "security.capability"

// SetIDFiles lists every regular setuid/setgid file reachable from "/" on the
// target (equivalent to "find / -xdev-ish -perm -4000 -o -perm -2000" with the
// prunes above). Symlinks are never followed. On the live host (Root == "") the
// result is computed once per process; sandbox
// targets are always walked fresh so unit tests stay independent.
func SetIDFiles(t Target) []Permission {
	setid, _ := walkOnce(t)
	out := make([]Permission, len(setid))
	copy(out, setid)
	return out
}

// CapabilityFiles lists every regular file reachable from "/" that carries a
// security.capability attribute, plus those under /dev/shm (which the "/" walk
// prunes with /dev). It shares SetIDFiles' walk, prunes and caching. A file is
// read when it has an execute bit, or when a non-root account owns it (the owner
// can chmod +x it, and chmod keeps the capability).
func CapabilityFiles(t Target) []FileCap {
	_, caps := walkOnce(t)
	out := make([]FileCap, len(caps))
	copy(out, caps)
	return out
}

func walkOnce(t Target) ([]Permission, []FileCap) {
	if t.Root != "" {
		return walkFiles(t)
	}
	walkCache.Lock()
	defer walkCache.Unlock()
	if !walkCache.done {
		walkCache.setid, walkCache.caps = walkFiles(t)
		walkCache.done = true
	}
	return walkCache.setid, walkCache.caps
}

func walkFiles(t Target) ([]Permission, []FileCap) {
	prunedMounts := map[string]bool{}
	for _, m := range t.Mounts() {
		if WalkSkipFSTypes[m.FSType] {
			prunedMounts["/"+strings.Trim(m.Point, "/")] = true
		}
	}

	var setid []Permission
	var caps []FileCap
	var walk func(dir string, depth int, wantSetID bool)
	walk = func(dir string, depth int, wantSetID bool) {
		if depth > walkMaxDepth {
			return
		}
		for _, entry := range t.Entries(dir) {
			child := path.Join(dir, entry.Name())
			if entry.IsDir() {
				if walkPruneDirs[child] || prunedMounts[child] {
					continue
				}
				walk(child, depth+1, wantSetID)
				continue
			}
			// Only regular files carry an exploitable setuid bit or file capability;
			// skip symlinks (never followed) and sockets/devices/pipes without a stat.
			if entry.Type() != 0 {
				continue
			}
			perm, ok, _ := t.StatFile(child)
			if !ok {
				continue
			}
			if wantSetID && (perm.SetUID() || perm.SetGID()) {
				setid = append(setid, perm)
			}
			// The kernel applies file capabilities only at execve(2), which needs an
			// execute bit - but a non-root OWNER can add one with chmod, and chmod
			// keeps security.capability (only a write or chown clears it). VM-verified
			// 2026-12-31: a 0644 bob:bob cap_setuid=ep file, chmod +x by bob, gave
			// uid 0. So a non-executable file is read too when a non-root account
			// owns it; root-owned non-executable files stay skipped (cheap walk).
			if perm.Mode&0o111 != 0 || perm.UID != 0 {
				if raw, err := t.Getxattr(child, capXattr); err == nil && len(raw) > 0 {
					caps = append(caps, FileCap{Perm: perm, Raw: raw})
				}
			}
		}
	}
	walk("/", 0, true)
	// /dev/shm is a world-writable tmpfs pruned with /dev above. SetIDFiles keeps
	// its historical scope (T-05 covers /dev/shm itself); capabilities are
	// collected there too, as the getcap-based T-06 always searched it.
	if !prunedMounts["/dev/shm"] {
		walk("/dev/shm", 1, false)
	}
	return setid, caps
}

// IsPrunedMount reports whether point is a mount the shared walk skips.
func IsPrunedMount(t Target, point string) bool {
	for _, m := range t.Mounts() {
		if "/"+strings.Trim(m.Point, "/") == point && WalkSkipFSTypes[m.FSType] {
			return true
		}
	}
	return false
}
