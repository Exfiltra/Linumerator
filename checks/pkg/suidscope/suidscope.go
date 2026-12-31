// Package suidscope implements check T-05.
//
// Documentation: docs/T-05-setuid-binary-locations.md
package suidscope

import (
	"io/fs"
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// scratchDirs are world-writable by design, so any account can place a binary
// there. A setuid bit inside one of them is a hand-built privilege escalation.
var scratchDirs = []string{"/tmp", "/var/tmp", "/dev/shm"}

// systemDirs hold the binaries a distribution installs. A setuid bit here is
// expected, so only the loader search path (RPATH/RUNPATH) of their setuid
// binaries is inspected. A writable system directory itself is T-15's job.
var systemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin"}

// maxScratchDepth bounds the walk inside the scratch directories.
const maxScratchDepth = 3

// elfTool reads the dynamic section of an ELF binary.
const elfTool = "readelf"

// Check reports setuid or setgid binaries planted in a world-writable scratch
// directory, and setuid system binaries whose library search path an
// unprivileged account can write.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding

	findings = append(findings, scratchFindings(t)...)
	findings = append(findings, loaderPathFindings(t)...)

	sort.Slice(findings, func(i, j int) bool { return findings[i].Path < findings[j].Path })
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// scratchFindings covers setuid or setgid files inside a world-writable scratch
// directory (/tmp, /var/tmp, /dev/shm). A distribution installs no setuid binaries
// there, so one found in such a directory is almost always planted - a backdoor or
// a staged escalation - and is reported as tampering, for an operator to inspect.
//
// Two things are deliberately NOT reported here:
//
//   - The "swap the file to gain its privileges" mechanism. When an unprivileged
//     attacker removes a setuid-root binary and drops their own, the replacement is
//     owned by the attacker; the setuid bit on a file they own runs as themselves,
//     not root, so the bit does not survive the swap. The genuinely dangerous case,
//     an EXISTING setuid binary that is a GTFOBins shell/escape, is T-04's job.
//   - A file owned by an ordinary, unprivileged user: it runs only as that user and
//     escalates no one else, so only a setuid-root file, or a setgid file whose
//     group is root or an admin group (sudo/wheel/admin), is reported.
//
// A setuid bit on a "nosuid" mount cannot elevate anything, so those are skipped -
// what stops a clean /tmp from becoming a false positive.
func scratchFindings(t probe.Target) []probe.Finding {
	var findings []probe.Finding

	for _, dir := range scratchDirs {
		dirPerm, err := t.Stat(dir)
		if err != nil || !dirPerm.IsDir || !dirPerm.WorldWritable() {
			continue
		}
		if t.MountOf(dir).BlockSetUID() {
			continue
		}

		for _, bin := range privilegedFiles(t, dir, 1) {
			gains, sev, ok := scratchPrivilege(bin)
			if !ok {
				continue // owned by an unprivileged account: not an escalation
			}
			findings = append(findings, probe.Finding{
				Path:     bin.Path,
				Evidence: "carries " + bin.SetidLabel() + " in world-writable " + dir + ", which holds no packaged binaries (" + bin.ModeString() + " " + bin.OwnerString() + ")",
				Actor:    "any user on the system",
				Gains:    gains,
				Effect:   "a " + bin.SetidLabel() + " binary in a shared temp directory is almost always planted (a backdoor or staged escalation), not a distribution file",
				Command:  "ls -l " + bin.Path + "; file " + bin.Path + "   # investigate: unexpected " + bin.SetidLabel() + " binary in a temp dir",
				Sev:      sev,
			})
		}
	}

	return findings
}

// scratchPrivilege reports what a setuid/setgid binary parked in a scratch
// directory confers, and whether it confers anything worth reporting: setuid-root
// gains root (Critical); setgid to root or an admin group gains that group (High);
// anything owned by an ordinary user escalates no one else and is not reported.
func scratchPrivilege(bin probe.Permission) (gains string, sev probe.Severity, ok bool) {
	if bin.SetUID() && bin.Owner == "root" {
		return "root", probe.SevCritical, true
	}
	if bin.SetGID() && (bin.Group == "root" || probe.AdminGroups[bin.Group]) {
		return "group " + bin.GroupNameOrDefault(), probe.SevHigh, true
	}
	return "", probe.SevNone, false
}

// loaderPathFindings reads DT_RPATH and DT_RUNPATH from the setuid binaries in the
// system directories. Those paths are searched before the standard library
// directories, so a writable one hands the binary an attacker's library.
func loaderPathFindings(t probe.Target) []probe.Finding {
	var findings []probe.Finding

	for _, dir := range systemDirs {
		for _, bin := range privilegedFiles(t, dir, 1) {
			if !bin.SetUID() {
				continue
			}

			output, err := t.Command(elfTool, "-d", t.Path(bin.Path))
			if err != nil && strings.TrimSpace(output) == "" {
				// No readelf, or nothing readable: staying quiet beats guessing.
				continue
			}

			for _, entry := range loaderPaths(output, bin.Path) {
				perm, err := t.Stat(entry)
				if err != nil {
					continue
				}
				finding, writable := t.Writable(perm,
					"resolves the libraries of the setuid binary "+bin.Path+" through a path an attacker controls")
				if !writable {
					continue
				}
				findings = append(findings, finding)
			}
		}
	}

	return findings
}

// privilegedFiles lists the regular setuid or setgid files under dir, recursing
// up to maxScratchDepth levels. Symlinks are skipped: the kernel ignores their
// setuid bit, so they lead nowhere.
func privilegedFiles(t probe.Target, dir string, depth int) []probe.Permission {
	if depth > maxScratchDepth {
		return nil
	}

	var found []probe.Permission
	for _, entry := range t.Entries(dir) {
		child := path.Join(dir, entry.Name())

		if entry.IsDir() {
			found = append(found, privilegedFiles(t, child, depth+1)...)
			continue
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			continue
		}

		perm, ok, _ := t.StatFile(child)
		if ok && (perm.SetUID() || perm.SetGID()) {
			found = append(found, perm)
		}
	}
	return found
}

// loaderPaths extracts the directories named by RPATH or RUNPATH from
// "readelf -d" output, expanding $ORIGIN to the binary's own directory.
func loaderPaths(readelfOutput, binary string) []string {
	seen := map[string]bool{}
	var dirs []string

	for _, line := range strings.Split(readelfOutput, "\n") {
		if !strings.Contains(line, "RPATH") && !strings.Contains(line, "RUNPATH") {
			continue
		}

		open, closing := strings.Index(line, "["), strings.Index(line, "]")
		if open < 0 || closing < open {
			continue
		}

		for _, entry := range strings.Split(line[open+1:closing], ":") {
			entry = strings.ReplaceAll(strings.TrimSpace(entry), "$ORIGIN", path.Dir(binary))
			if entry == "" || !strings.HasPrefix(entry, "/") || seen[entry] {
				continue
			}
			seen[entry] = true
			dirs = append(dirs, entry)
		}
	}
	return dirs
}
