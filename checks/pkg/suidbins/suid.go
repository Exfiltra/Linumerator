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

	for _, perm := range setuidFilesWalk(t) {
		if seen[perm.Path] {
			continue
		}
		seen[perm.Path] = true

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
			continue // a setuid binary with no known break-out is not a finding
		}

		victim := perm.Owner
		if perm.SetGID() && !perm.SetUID() {
			victim = perm.Group // setgid alone grants the group's identity
		}
		if victim == "" {
			victim = "root"
		}

		evidence := "is a " + perm.SetidLabel() + " GTFOBins binary (" + perm.ModeString() + " " + perm.OwnerString() + ")"
		if renamedOf != "" {
			evidence = "is a " + perm.SetidLabel() + " copy of " + renamedOf +
				" under a non-standard name (" + perm.ModeString() + " " + perm.OwnerString() + ")"
		}
		findings = append(findings, probe.Finding{
			Path:         perm.Path,
			Evidence:     evidence,
			Actor:        "any user on the system",
			Gains:        victim,
			Capabilities: caps,
		})
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].Path < findings[j].Path })
	return probe.Verdict(t.Report(findings))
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
