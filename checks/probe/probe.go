// Package probe holds the primitives shared by the Linux checks: the
// filesystem and command target a case inspects, the permission probe that turns
// a file's mode and owner into a verdict, and the Finding type every case
// reports.
//
// Every check is written against a Target so its unit tests can point the
// same production code path at a throwaway root directory instead of the live
// host.
package probe

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CommandRunner executes a program on the inspected target and returns its
// combined output.
type CommandRunner func(name string, args ...string) (string, error)

// Target is the environment a check inspects.
type Target struct {
	// Root prefixes every absolute path the case looks at. The empty string means
	// the real host root; unit tests pass a temporary directory.
	Root string
	// Out receives the human readable finding lines. nil suppresses output.
	Out io.Writer
	// Run executes commands. nil means "no command is available".
	Run CommandRunner
	// Xattr reads an extended attribute of an absolute host path. nil means the
	// real getxattr(2) on Path(absolute). Unit tests set it to supply attributes
	// (such as security.capability) that an unprivileged sandbox cannot write.
	Xattr func(absolute, name string) ([]byte, error)
}

// DefaultOut is where System() targets send their findings. The runner points it
// at a writer that fans out to the terminal (in colour) and the report file (plain)
// before the cases run; it defaults to stdout.
var DefaultOut io.Writer = os.Stdout

// System returns the live host as an inspection target, with findings printed to
// DefaultOut. This is what the binary uses.
func System() Target {
	return Target{Out: DefaultOut, Run: HostCommand}
}

// Sandbox returns a silent target rooted at root, for unit tests. Commands are
// replayed from output, keyed by program name; a name missing from output makes
// the command fail, which is how "tool not installed" is tested.
func Sandbox(root string, output map[string]string) Target {
	return Target{
		Root: root,
		Out:  io.Discard,
		Run: func(name string, args ...string) (string, error) {
			if out, ok := output[name]; ok {
				return out, nil
			}
			return "", fmt.Errorf("%s: command not found", name)
		},
	}
}

// CommandTimeout bounds every external command the live scan runs. Each command
// the checks invoke is a quick, local, read-only query (sudo -n -l, dpkg -S,
// systemctl show, tmux server-access ...); none legitimately runs this long. The
// bound exists so a single hung child can never stall the whole scan - which is
// exactly what happened against a planted tmux socket, where a grandchild ignored
// the inner "timeout 5" wrapper and the scanner blocked indefinitely reading its
// output pipe.
var CommandTimeout = 15 * time.Second

// HostCommand runs a program and returns stdout and stderr together, under
// CommandTimeout. On expiry the child's whole process group is killed (so a
// grandchild cannot keep running), and WaitDelay guarantees the read returns even
// when a surviving descendant still holds the output pipe open. A timeout surfaces
// as a non-nil error with whatever output was produced, which the checks already
// treat as "could not confirm".
func HostCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), CommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	// New process group, so the whole tree can be signalled at once.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// On timeout, SIGKILL the process group (negative pid), not just the leader,
	// so a grandchild that ignores SIGTERM (the default Cancel) is still stopped.
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	// After the leader is gone, do not wait forever on output pipes a leaked
	// descendant may still hold: close them and return shortly.
	cmd.WaitDelay = 2 * time.Second

	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Path resolves an absolute host path, such as "/etc/passwd", inside the
// target's root.
func (t Target) Path(absolute string) string {
	return filepath.Join(t.Root, filepath.Clean("/"+absolute))
}

// Exists reports whether the given absolute host path is present.
func (t Target) Exists(absolute string) bool {
	_, err := os.Stat(t.Path(absolute))
	return err == nil
}

// Read returns the contents of the given absolute host path.
func (t Target) Read(absolute string) (string, error) {
	data, err := os.ReadFile(t.Path(absolute))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Entries lists the names directly inside a directory, returning nil when the
// directory is missing.
func (t Target) Entries(absoluteDir string) []os.DirEntry {
	entries, err := os.ReadDir(t.Path(absoluteDir))
	if err != nil {
		return nil
	}
	return entries
}

// Getxattr returns one extended attribute of an absolute host path, through the
// target's Xattr hook when set and getxattr(2) otherwise. It follows symlinks;
// callers that must not (the filesystem walk) only pass regular files.
func (t Target) Getxattr(absolute, name string) ([]byte, error) {
	if t.Xattr != nil {
		return t.Xattr(absolute, name)
	}
	// 256 bytes covers every security.capability revision (at most 24 bytes); a
	// larger attribute returns ERANGE, which callers treat as unreadable.
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(t.Path(absolute), name, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Command runs a program on the target. It fails when the target has no command
// runner, which keeps the cases that need external tools honest in tests.
func (t Target) Command(name string, args ...string) (string, error) {
	if t.Run == nil {
		return "", fmt.Errorf("%s is not available on this target", name)
	}
	return t.Run(name, args...)
}

// Permission is the ownership and access bits of one inspected path.
type Permission struct {
	Path  string // host path as requested, e.g. "/etc/shadow"
	Mode  os.FileMode
	UID   int
	GID   int
	Owner string // user name, empty when the id is not in the password file
	Group string // group name, empty when the id is not in the group file
	IsDir bool
	Size  int64 // file size in bytes (0 for directories and special files)
}

// Stat probes an absolute host path. Callers treat a returned error as "cannot
// confirm", which is the safe answer for a security test.
func (t Target) Stat(absolute string) (Permission, error) {
	info, err := os.Stat(t.Path(absolute))
	if err != nil {
		return Permission{}, err
	}

	perm := Permission{
		Path:  absolute,
		Mode:  info.Mode(),
		IsDir: info.IsDir(),
		Size:  info.Size(),
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		perm.UID = int(stat.Uid)
		perm.GID = int(stat.Gid)
		perm.Owner = t.UserName(perm.UID)
		perm.Group = t.GroupName(perm.GID)
	}
	return perm, nil
}

// IsSymlink reports whether the final path component is itself a symbolic link,
// without following it (unlike Stat). It is used to tell a real binary from an
// alias that is only a symlink to it (e.g. rbash -> bash, sh -> bash), so a
// renamed-copy match is attributed to the real program, not the alias. A path
// that is absent or cannot be lstatted is reported as not a symlink.
func (t Target) IsSymlink(absolute string) bool {
	fi, err := os.Lstat(t.Path(absolute))
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSymlink != 0
}

// StatFile probes a path that must also be a regular file. Missing paths,
// directories and non-regular files (devices, sockets, pipes - and symlinks that
// resolve to them, such as a service masked to /dev/null) are reported as
// ok=false without an error, because "absent" is a normal answer for these
// checks and a /dev/null is never a writable escalation target.
func (t Target) StatFile(absolute string) (Permission, bool, error) {
	perm, err := t.Stat(absolute)
	if os.IsNotExist(err) {
		return perm, false, nil
	}
	if err != nil {
		return perm, false, err
	}
	if !perm.Mode.IsRegular() {
		return perm, false, nil
	}
	return perm, true, nil
}

// The four questions the checks ask about a mode.
func (p Permission) SetUID() bool        { return p.Mode&os.ModeSetuid != 0 }
func (p Permission) SetGID() bool        { return p.Mode&os.ModeSetgid != 0 }
func (p Permission) WorldWritable() bool { return p.Mode&0o002 != 0 }
func (p Permission) GroupWritable() bool { return p.Mode&0o020 != 0 }

// Sticky reports the sticky bit, which keeps a world-writable directory from
// letting one user delete another's files.
func (p Permission) Sticky() bool { return p.Mode&os.ModeSticky != 0 }

// ConfigTrust models how a privileged program decides whether to load one of its
// own configuration files. Several programs refuse a config file that an
// unprivileged user could have altered, so a writable such file is not a real
// escalation path: the program never acts on the change. Verified on Ubuntu,
// CentOS, Kali and AlmaLinux.
type ConfigTrust int

const (
	// TrustNone: the program acts on its config regardless of owner or mode
	// (PAM, udev, systemd, sshd, Polkit, package-manager hooks). Never suppress.
	TrustNone ConfigTrust = iota
	// TrustSudo: sudo/visudo load a sudoers file only when it is owned by uid 0,
	// is not world-writable, and is group-writable only by group root (gid 0).
	TrustSudo
	// TrustRootOnly: cron, logrotate and doas are stricter than sudo - they
	// require owner uid 0 and refuse any group- or world-writable file (no gid-0
	// exemption).
	TrustRootOnly
)

// Honours reports whether a program with this trust model would load a config
// file in the given permission state. TrustNone always returns true. An ACL write
// grant sets the group-writable mode bit, so TrustRootOnly rejects it and TrustSudo
// accepts it only on a root:root file - matching the observed program behaviour.
func (ct ConfigTrust) Honours(p Permission) bool {
	switch ct {
	case TrustSudo:
		if p.UID != 0 || p.WorldWritable() {
			return false
		}
		return !p.GroupWritable() || p.GID == 0
	case TrustRootOnly:
		return p.UID == 0 && !p.WorldWritable() && !p.GroupWritable()
	default:
		return true
	}
}

// SetidLabel names which set-id bits the file carries: "setuid", "setgid", or
// "setuid+setgid". It is only meaningful on a file that has at least one of them.
func (p Permission) SetidLabel() string {
	switch {
	case p.SetUID() && p.SetGID():
		return "setuid+setgid"
	case p.SetUID():
		return "setuid"
	default:
		return "setgid"
	}
}

// InsecureWrite classifies write access on a file that only root should be able
// to change, naming the audience that can modify it. It is Writers with root as
// the victim, kept for callers that only care about root escalation.
func InsecureWrite(perm Permission) (string, bool) {
	scope, _, ok := Writers(perm, "root")
	return scope, ok
}

// Writers reports who, other than the victim, can change a path, and whether the
// path is reachable only because its owner controls it.
//
// A writer gains the victim's privileges, so the victim itself is never a
// writer worth reporting. Three independent audiences are considered:
//
//   - world write: any user on the system.
//   - group write: members of the file's group. The root group is skipped
//     entirely, because its members are already root (gaining anyone else's
//     privileges through it is meaningless). The victim's own group is skipped
//     for the same reason.
//   - owner: a file's owner can always rewrite it (chmod then write), regardless
//     of the mode, so an owner who is neither root nor the victim is a writer.
//     This is the /etc/shadow-owned-by-bob case that a bit-only check misses.
//
// ownerControls is true when the only reason the path is writable is its owner,
// so the evidence can say "is owned by" rather than "is writable by".
func Writers(perm Permission, victim string) (scope string, ownerControls bool, ok bool) {
	groupWrites := perm.GroupWritable() && perm.Group != "root" && perm.Group != victim
	worldWrites := perm.WorldWritable()
	ownerWrites := perm.Owner != "" && perm.Owner != "root" && perm.Owner != victim
	return writerScope(perm, groupWrites, worldWrites, ownerWrites)
}

// writerScope renders the human-readable "who can write this" scope for a set of
// already-computed write bits. It is the single switch shared by the pure Writers and
// the membership-aware Target.Writers, so the two cannot drift apart.
func writerScope(perm Permission, groupWrites, worldWrites, ownerWrites bool) (scope string, ownerControls bool, ok bool) {
	switch {
	case groupWrites && worldWrites:
		return "group " + perm.GroupNameOrDefault() + " and any other user", false, true
	case groupWrites:
		return "members of group " + perm.GroupNameOrDefault(), false, true
	case worldWrites:
		return "any user on the system", false, true
	case ownerWrites:
		return "its owner " + perm.Owner, true, true
	default:
		return "", false, false
	}
}

// Writers is the membership-aware form of the package-level Writers. It resolves
// the file's group through the target's group database so a path writable only by
// an admin group (whose members are already root) or by a group with no members
// is not reported as an escalation. World and owner writers are treated exactly as
// the pure function does. A group that cannot be proven empty - absent from the
// local files, so possibly from a directory service - is kept (GroupConfersAccess
// returns known=false), erring toward reporting rather than hiding.
//
// Callers that have a Target should prefer this over the pure Writers; the pure
// function remains for contexts with no group database (and for unit tests).
//
// Writers is also reachability-aware (see Reach): the audience is narrowed to the
// accounts that can search every directory on the way to the path, and for a
// directory the writer also needs search permission on the directory itself
// (creating or renaming an entry needs write AND execute). The evidence for a
// narrowed audience comes from WritersReach, which also returns the limit note.
func (t Target) Writers(perm Permission, victim string) (scope string, ownerControls bool, ok bool) {
	r, ok := t.WritersReach(perm, victim)
	return r.Scope, r.OwnerOnly, ok
}

// WritersReach is Writers with the reachability note (Reached.Limit) that explains
// a narrowed audience.
func (t Target) WritersReach(perm Permission, victim string) (Reached, bool) {
	if t.MountOf(perm.Path).ReadOnly() {
		return Reached{}, false // a read-only mount cannot be written, whatever the mode
	}

	// A POSIX ACL on the file can grant write to a named user or group that the
	// mode bits do not show, and (when present) makes the group mode bits the mask
	// rather than the owning group's own permission. aclWriters resolves both.
	aclUsers, aclGroups, aclGroupWrite, hasACL := t.aclWriters(perm)

	groupBit := perm.GroupWritable()
	if hasACL {
		groupBit = aclGroupWrite // the owning group's TRUE effective write under the ACL
	}
	groupWrites := groupBit && perm.Group != "root" && perm.Group != victim
	if groupWrites {
		if confers, known := t.GroupConfersAccess(perm.Group, victim); known && !confers {
			groupWrites = false // admin group, or a group with no non-root members
		}
	}
	worldWrites := perm.WorldWritable()
	if perm.IsDir {
		// Adding or renaming an entry needs write and search on the directory.
		worldWrites = worldWrites && perm.Mode&0o001 != 0
		groupWrites = groupWrites && perm.Mode&0o010 != 0
	}
	ownerWrites := perm.Owner != "" && perm.Owner != "root" && perm.Owner != victim

	// Named ACL writers: the specific users granted write, plus the members of any
	// group granted write through the ACL. Reach drops admin/root/victim and checks
	// each can traverse to the path, exactly as for the mode-based audiences.
	// Root, admin-group members and the victim are dropped here, before Reach, so
	// that no path (including the unknown-gate fallback, which lists the audience
	// unfiltered) can name them as writers.
	var namedUsers []string
	drop := t.dropSet(victim)
	seen := map[string]bool{}
	addNamed := func(u string) {
		if u != "" && !drop[u] && !seen[u] {
			seen[u] = true
			namedUsers = append(namedUsers, u)
		}
	}
	for _, u := range aclUsers {
		addNamed(u)
	}
	var unresolvedGroup string
	for _, g := range aclGroups {
		if g == "root" || g == victim || AdminGroups[g] {
			continue
		}
		if IsUnresolvedID(g) {
			// A gid absent from /etc/group (LDAP/SSSD): its members cannot be listed
			// locally, so it is kept as a group audience rather than dropped.
			if unresolvedGroup == "" {
				unresolvedGroup = g
			}
			continue
		}
		for _, u := range t.GroupMembers(g) {
			addNamed(u)
		}
	}

	// Group and world writers first; then named ACL writers; the owner is the
	// writer only when nobody else is, matching writerScope ("its owner X" means
	// "only its owner").
	if worldWrites || groupWrites || len(namedUsers) > 0 || unresolvedGroup != "" {
		a := Audience{World: worldWrites, Users: namedUsers, ACL: len(namedUsers) > 0}
		if groupWrites {
			a.Group = perm.GroupNameOrDefault()
		} else if unresolvedGroup != "" {
			a.Group, a.ACL = unresolvedGroup, true
		}
		if r, ok := t.Reach(perm.Path, a, victim); ok {
			return r, true
		}
	}
	if !ownerWrites {
		return Reached{}, false
	}
	return t.Reach(perm.Path, Audience{Owner: perm.Owner}, victim)
}

// GroupNameOrDefault renders the group name, or its numeric id.
func (p Permission) GroupNameOrDefault() string {
	if p.Group != "" {
		return p.Group
	}
	return "gid " + strconv.Itoa(p.GID)
}

// ModeString renders the mode the way ls does, including the setuid, setgid and
// sticky bits, so one log line is enough to reproduce a finding.
func (p Permission) ModeString() string {
	bits := uint32(p.Mode.Perm())
	if p.SetUID() {
		bits += 0o4000
	}
	if p.SetGID() {
		bits += 0o2000
	}
	if p.Sticky() {
		bits += 0o1000
	}

	switch {
	case p.SetUID() && p.SetGID():
		return fmt.Sprintf("%04o suid+sgid", bits)
	case p.SetUID():
		return fmt.Sprintf("%04o suid", bits)
	case p.SetGID():
		return fmt.Sprintf("%04o sgid", bits)
	default:
		return fmt.Sprintf("%04o", bits)
	}
}

// OwnerString renders "root:shadow", falling back to raw ids when a name cannot
// be resolved.
func (p Permission) OwnerString() string {
	owner := p.Owner
	if owner == "" {
		owner = strconv.Itoa(p.UID)
	}
	group := p.Group
	if group == "" {
		group = strconv.Itoa(p.GID)
	}
	return owner + ":" + group
}

// UserName resolves a uid against the target's own password file, so sandboxed
// tests get sandboxed names.
func (t Target) UserName(uid int) string {
	// passwd: name:x:UID:GID:gecos:home:shell
	return lookupIDName(t.Path("/etc/passwd"), 2, uid)
}

// GroupName resolves a gid against the target's own group file.
func (t Target) GroupName(gid int) string {
	// group: name:x:GID:members
	return lookupIDName(t.Path("/etc/group"), 2, gid)
}

// lookupIDName scans a colon separated passwd or group file for the numeric id
// at the given field index and returns the name from the first field.
func lookupIDName(file string, idField, id int) string {
	data, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) <= idField {
			continue
		}
		if value, err := strconv.Atoi(fields[idField]); err == nil && value == id {
			return fields[0]
		}
	}
	return ""
}
