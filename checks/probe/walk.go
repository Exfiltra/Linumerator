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

var setIDCache struct {
	sync.Mutex
	done  bool
	files []Permission
}

// SetIDFiles lists every regular setuid/setgid file reachable from "/" on the
// target (equivalent to "find / -xdev-ish -perm -4000 -o -perm -2000" with the
// prunes above). Symlinks are never followed. On the live host (Root == "") the
// result is computed once per process; sandbox
// targets are always walked fresh so unit tests stay independent.
func SetIDFiles(t Target) []Permission {
	if t.Root != "" {
		return walkSetID(t)
	}
	setIDCache.Lock()
	defer setIDCache.Unlock()
	if !setIDCache.done {
		setIDCache.files = walkSetID(t)
		setIDCache.done = true
	}
	out := make([]Permission, len(setIDCache.files))
	copy(out, setIDCache.files)
	return out
}

func walkSetID(t Target) []Permission {
	prunedMounts := map[string]bool{}
	for _, m := range t.Mounts() {
		if WalkSkipFSTypes[m.FSType] {
			prunedMounts["/"+strings.Trim(m.Point, "/")] = true
		}
	}

	var out []Permission
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > walkMaxDepth {
			return
		}
		for _, entry := range t.Entries(dir) {
			child := path.Join(dir, entry.Name())
			if entry.IsDir() {
				if walkPruneDirs[child] || prunedMounts[child] {
					continue
				}
				walk(child, depth+1)
				continue
			}
			// Only regular files carry an exploitable setuid bit; skip symlinks
			// (the kernel ignores their bit) and sockets/devices/pipes without a stat.
			if entry.Type() != 0 {
				continue
			}
			if perm, ok, _ := t.StatFile(child); ok && (perm.SetUID() || perm.SetGID()) {
				out = append(out, perm)
			}
		}
	}
	walk("/", 0)
	return out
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
