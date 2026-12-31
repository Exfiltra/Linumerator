// Package suidbins implements check T-04.
//
// It reports setuid (or setgid) binaries that are exploitable: those whose name
// is a known GTFOBins break-out, and those that are a renamed copy of a real
// shell or interpreter (identified by content, not name, so "cp /bin/bash
// /tmp/rootbash; chmod +s" is caught). A binary owned by root gives root; one
// owned by another user gives that user, so T-04 also finds user-to-user
// escalation. The search covers the system bin directories plus /opt, /srv and
// /home, where a planted setuid binary is most likely to sit.
//
// This replaces a version that searched only /bin, consulted no exploit list
// (so every non-default setuid binary was reported - 13 false positives on a
// stock Kali), and ignored nosuid mounts.
package suidbins

import (
	"crypto/sha256"
	"fmt"
	"path"
	"sort"
	"strings"

	"linumerator/checks/pkg/gtfobins"
	"linumerator/checks/probe"
)

// binLookupDirs are where the real GTFOBins programs live. A setuid file whose
// name is not a GTFOBins entry is hashed and compared against the copies here, so a
// renamed copy (cp /bin/bash /tmp/x; chmod +s, or cp /usr/bin/find /srv/finder) is
// still caught.
var binLookupDirs = []string{"/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/usr/local/sbin"}

// expectedSetuid are programs that ship setuid-root or setgid on Debian/Kali and
// need it to work (they drop or check privileges internally, or the setgid bit
// only grants a low-value system group such as crontab, tty or _ssh with no real
// break-out). A root-owned file with one of these names is not a finding, even
// though many appear in GTFOBins - that is the allowlist that keeps a stock host
// quiet. The match is on base name and owner only, NOT location: a root-owned
// /tmp/su is skipped here too (a setuid file in a scratch dir is T-05's job). A
// copy owned by a non-root user is still reported.
var expectedSetuid = map[string]bool{
	// setuid-root helpers that must run privileged
	"su": true, "sudo": true, "mount": true, "umount": true, "passwd": true,
	"chsh": true, "chfn": true, "gpasswd": true, "newgrp": true, "pkexec": true,
	"fusermount": true, "fusermount3": true, "ping": true, "ping6": true,
	"mount.nfs": true, "mount.cifs": true, "ntfs-3g": true, "ssh-keysign": true,
	"dbus-daemon-launch-helper": true, "polkit-agent-helper-1": true,
	"snap-confine": true, "chrome-sandbox": true, "pppd": true,
	// stock setgid utilities whose group grant is not a meaningful escalation
	"crontab": true, "ssh-agent": true, "wall": true, "write": true,
	"bsd-write": true, "at": true, "expiry": true, "chage": true,
	"dotlockfile": true, "mlocate": true, "locate": true, "screen": true,
	"unix_chkpwd": true, "pam_extrausers_chkpwd": true, "Xorg": true,
}

// Check reports exploitable setuid/setgid binaries.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding
	seen := map[string]bool{}

	// Resolves a renamed setuid binary to the GTFOBins program it is a copy of, by
	// content. Built lazily and reused across the whole scan.
	matcher := newRenameMatcher(t)

	// Package-ownership oracle for the custom-binary ELF audit, discovered once.
	pkg := newPkgOwnership()

	for _, perm := range setuidFilesWalk(t) {
		if seen[perm.Path] {
			continue
		}
		seen[perm.Path] = true

		// Container overlay diff layers. Podman/containers-storage layers are handled
		// fully here: Reach already suppresses a layer nobody can traverse, so a
		// SUID-root (or user-owned, setgid, group-exec-only) binary a non-root user
		// can reach is reported - neither T-12 (Docker data-roots only) nor T-04 used
		// to cover it. For Docker overlay2 layers, skip only the exact file T-12
		// reports (a world-exec SUID-root file under a traversable Docker data-root);
		// a user-owned, setgid or group-exec-only SUID copy in a Docker layer is not
		// covered by T-12 and is still reported here.
		if isDockerOverlayLayerPath(perm.Path) && perm.SetUID() && perm.UID == 0 && perm.Mode&0o001 != 0 {
			continue
		}

		// A nosuid mount neutralises the bit entirely.
		if t.MountOf(perm.Path).BlockSetUID() {
			continue
		}
		base := path.Base(perm.Path)

		// A program that ships setuid/setgid-root by design and needs it is expected
		// under its real name: a root-owned file with that name is trusted and never
		// reported or content-probed, wherever it sits. A copy owned by someone else,
		// or carrying a different name, is not covered by this and is still inspected
		// below.
		if expectedSetuid[base] && perm.Owner == "root" && perm.UID == 0 {
			continue
		}

		victim := perm.Owner
		if perm.SetGID() && !perm.SetUID() {
			victim = perm.Group // setgid alone grants the group's identity
		}
		if victim == "" {
			victim = "root"
		}

		// Gate on execute permission and directory reachability before content-probing
		// or auditing (suppresses 0700 parent dirs, 4700 root:root, 4750 root:sudo,
		// and empty groups).
		actor, note, ok := suidActor(t, perm, victim)
		if !ok {
			continue
		}

		caps := gtfobins.SuidCapabilities(perm.Path)

		// renamedOf is set when the file's name is not itself a GTFOBins entry but
		// its contents match a real GTFOBins program on the host - a renamed setuid
		// copy (e.g. a copy of bash or of find), exploitable regardless of its name.
		renamedOf := ""
		if len(caps) == 0 {
			if match, ok := matcher.match(perm); ok {
				renamedOf = match
				caps = gtfobins.SuidCapabilitiesAs(match, perm.Path)
				if len(caps) == 0 {
					caps = []probe.Capability{{Kind: "shell", Command: perm.Path + " -p   # runs with the file owner's uid"}}
				}
			}
		}
		if len(caps) == 0 {
			// No GTFOBins break-out and no renamed-copy match. A custom (non-distro)
			// setuid-root binary can still be a privilege path through how it execs:
			// a relative command (PATH hijack) or a hardcoded attacker-writable path.
			custom := customBinaryFindings(t, perm, actor, pkg)
			for i := range custom {
				custom[i].Evidence += note
			}
			findings = append(findings, custom...)
			continue
		}

		evidence := "is a " + perm.SetidLabel() + " GTFOBins binary (" + perm.ModeString() + " " + perm.OwnerString() + ")"
		if renamedOf != "" {
			evidence = "is a " + perm.SetidLabel() + " copy of " + renamedOf +
				" under a non-standard name (" + perm.ModeString() + " " + perm.OwnerString() + ")"
		}
		evidence += note
		findings = append(findings, probe.Finding{
			Path:         perm.Path,
			Evidence:     evidence,
			Actor:        actor,
			Gains:        victim,
			Capabilities: caps,
		})
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].Path < findings[j].Path })
	return probe.Verdict(t.Report(findings))
}

// isDockerOverlayLayerPath reports whether p lies inside a Docker overlay2 diff
// layer under the default data-root. Only the world-exec SUID-root file T-12
// reports from such a layer is skipped (at the call site); everything else in a
// Docker layer, and every Podman/containers-storage layer, is audited normally.
func isDockerOverlayLayerPath(p string) bool {
	return strings.HasPrefix(p, "/var/lib/docker/overlay2/") && strings.Contains(p, "/diff/")
}

// suidActor determines who can actually reach and execute a setuid/setgid binary
// to gain victim's privileges. It honours world/group execute bits and applies
// directory-traversal reachability.
//
// For an ordinary (non-admin) group it narrows via probe.Reach/GroupConfersAccess.
// For an admin-like group (sudo/wheel/admin) or the root group (gid 0), probe's
// Reach/dropSet would drop every member on the assumption they already hold root -
// but a setuid binary hands root WITHOUT a password, while sudo demands one. A
// wheel member with a locked or unknown password cannot sudo yet still gets euid 0
// by running the binary. So for those groups suidbins computes traversal
// reachability locally (adminGroupReach) and reports the group scope, returning a
// note for the evidence. It still gates on directory traversal, so a 0700 parent
// suppresses the finding exactly as Reach would.
//
// The returned note is appended to the finding's evidence; it is empty unless an
// admin-like/root group is what confers access.
func suidActor(t probe.Target, perm probe.Permission, victim string) (actor, note string, ok bool) {
	var a probe.Audience
	if perm.Mode&0o001 != 0 {
		a.World = true
	}

	adminActor, adminNote := "", ""
	if perm.Mode&0o010 != 0 && perm.Group != "" && !a.World {
		if isAdminLikeGroup(perm.Group) {
			// Reach would drop admin members; evaluate traversal locally so a locked-
			// password admin member is not silently assumed to already hold root.
			if members := adminGroupReach(t, perm.Path, perm.Group, victim); len(members) > 0 {
				adminActor = groupActorScope(perm.Group, members)
				adminNote = adminGroupNote(perm.Group)
			}
		} else if confers, known := t.GroupConfersAccess(perm.Group, victim); !known || confers {
			a.Group = perm.GroupNameOrDefault()
		}
	}
	if perm.SetGID() && !perm.SetUID() && perm.Owner != "" && perm.Owner != "root" && perm.Owner != victim {
		a.Owner = perm.Owner
	}
	if a.World {
		a.Group = ""
	}

	r, reached := t.Reach(perm.Path, a, victim)
	switch {
	case reached && adminActor != "":
		return r.Scope + "; also " + adminActor, adminNote, true
	case reached:
		return r.Scope, "", true
	case adminActor != "":
		return adminActor, adminNote, true
	default:
		return "", "", false
	}
}

// isAdminLikeGroup reports whether g is a sudo-granting admin group or the root
// group (gid 0). probe.AdminGroups already lists sudo/wheel/admin/root; membership
// in any of these is what Reach/dropSet drops, so these are the groups suidbins
// must evaluate locally rather than through Reach.
func isAdminLikeGroup(g string) bool { return probe.AdminGroups[g] }

// adminGroupNote explains in the evidence why an admin-group grant still matters
// for a setuid binary. For a sudo-granting group the point is that the binary
// yields root without the password sudo would demand; for the root group (gid 0)
// the point is simply that the member is not uid 0.
func adminGroupNote(group string) string {
	if group == "root" {
		return " - members of group root (gid 0) that are not uid 0 can run it to gain the owner's privileges"
	}
	return " - members of admin group " + group +
		" gain the owner's privileges by running this binary WITHOUT a password, even when their own password is locked or unknown (sudo would require it)"
}

// groupActorScope renders the actor for an admin/root group narrowed to the
// members that can actually reach the binary.
func groupActorScope(group string, members []string) string {
	if len(members) == 1 {
		return "user " + members[0]
	}
	return "members of group " + group
}

// adminGroupReach lists the non-root, non-victim members of an admin-like or root
// group that can traverse every directory on the way to the setuid binary. probe's
// Reach drops these members (dropSet), so traversal is computed here from the mode
// bits of the ancestor directories. A directory the scanner cannot stat, or one it
// cannot prove restrictive, is treated as passable so an unknown never hides a
// finding - matching probe.Reach's own bias.
func adminGroupReach(t probe.Target, file, group, victim string) []string {
	var out []string
	for _, m := range t.UnprivilegedMembers(group) {
		if m == victim {
			continue
		}
		if userCanTraverse(t, m, path.Dir(file)) {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// userCanTraverse reports whether user can search every lexical ancestor directory
// of dir (inclusive) up to the root. It mirrors the rule probe.Reach relies on: a
// directory is searchable when its "other" execute bit is set, or the user owns it
// (it can be chmod-ed), or its group-execute bit is set and the user is a member.
// Symlinked and ACL-bearing ancestors cannot be resolved here, so they are treated
// as passable rather than blocking (never hide a finding); this is a narrower
// fallback than Reach, used only for the admin/root-group case Reach cannot score.
func userCanTraverse(t probe.Target, user, dir string) bool {
	for d := path.Clean(dir); ; d = path.Dir(d) {
		perm, err := t.Stat(d)
		if err == nil && perm.IsDir {
			if !dirSearchableBy(t, perm, user) {
				return false
			}
		}
		if d == "/" {
			break
		}
	}
	return true
}

// dirSearchableBy reports whether user can search dir from its mode bits alone.
func dirSearchableBy(t probe.Target, perm probe.Permission, user string) bool {
	if perm.Mode&0o001 != 0 { // world-searchable
		return true
	}
	if perm.Owner == user { // owner can chmod it open
		return true
	}
	if perm.Mode&0o010 != 0 && perm.Group != "" {
		if _, ok := t.GroupByName(perm.Group); !ok {
			return true // directory-service group: cannot prove non-membership
		}
		for _, m := range t.GroupMembers(perm.Group) {
			if m == user {
				return true
			}
		}
	}
	return false
}

// renameMatcher identifies a setuid binary that has been renamed away from its
// GTFOBins name, by matching its contents against the real GTFOBins programs on the
// host. It is size-gated: a renamed copy is byte-identical to its original, so only
// candidates of the same size are ever read and hashed. All state is built lazily
// and cached, so a clean host (no unrecognised setuid files) pays nothing.
type renameMatcher struct {
	t       probe.Target
	bySize  map[int64][]candidate // GTFOBins programs on the host, grouped by size
	indexed bool
	hashes  map[string]string // candidate path -> content hash (lazy)
}

type candidate struct {
	name    string // GTFOBins program name, e.g. "find"
	path    string // where its real copy lives, e.g. "/usr/bin/find"
	symlink bool   // the path is itself a symlink (an alias), not the real binary
}

func newRenameMatcher(t probe.Target) *renameMatcher {
	return &renameMatcher{t: t, hashes: map[string]string{}}
}

// match returns the GTFOBins program name that the setuid file at perm is a copy of.
func (m *renameMatcher) match(perm probe.Permission) (string, bool) {
	if perm.Size == 0 {
		return "", false
	}
	if !m.indexed {
		m.buildIndex()
		m.indexed = true
	}
	peers := m.bySize[perm.Size]
	if len(peers) == 0 {
		return "", false
	}
	sum, ok := hashFile(m.t, perm.Path)
	if !ok {
		return "", false
	}
	// peers is name-sorted (buildIndex). Attribute the copy to the real binary:
	// the first content match whose own path is not a symlink. Aliases that are
	// only a symlink to a real binary (rbash -> bash, sh -> bash) must not shadow
	// it, because an alias's setuid template can differ (e.g. sh omits -p, which a
	// renamed copy of bash needs). Fall back to the first match only when every
	// candidate with this content is itself a symlink (the real binary's own name
	// is not a GTFOBins entry), so coverage is never lost.
	alias := ""
	for _, c := range peers {
		csum, ok := m.hashes[c.path]
		if !ok {
			csum, ok = hashFile(m.t, c.path)
			if !ok {
				continue
			}
			m.hashes[c.path] = csum
		}
		if csum != sum {
			continue
		}
		if !c.symlink {
			return c.name, true
		}
		if alias == "" {
			alias = c.name
		}
	}
	if alias != "" {
		return alias, true
	}
	return "", false
}

// buildIndex stats every GTFOBins program in the lookup directories once (cheap,
// no reads) and groups the ones present by size, so match only reads same-size
// candidates.
func (m *renameMatcher) buildIndex() {
	m.bySize = map[int64][]candidate{}
	seen := map[string]bool{}
	for _, nm := range gtfobins.SuidNames() {
		if seen[nm] {
			continue
		}
		seen[nm] = true
		for _, dir := range binLookupDirs {
			p := path.Join(dir, nm)
			perm, ok, _ := m.t.StatFile(p)
			if !ok || perm.Size == 0 {
				continue
			}
			m.bySize[perm.Size] = append(m.bySize[perm.Size], candidate{name: nm, path: p, symlink: m.t.IsSymlink(p)})
			break // first install of this program is enough
		}
	}
}

// hashFile returns the SHA-256 of a file's contents as hex.
func hashFile(t probe.Target, p string) (string, bool) {
	data, err := t.Read(p)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(data))), true
}

// setuidFilesWalk lists every regular setuid/setgid file on the host through
// the shared probe.SetIDFiles walk (pruned pseudo, network and host-share
// filesystems; computed once per run).
func setuidFilesWalk(t probe.Target) []probe.Permission {
	return probe.SetIDFiles(t)
}
