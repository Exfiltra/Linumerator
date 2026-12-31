// Package capabilities implements check T-06.
//
// Documentation: docs/T-06-dangerous-file-capabilities.md
package capabilities

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// dangerousCap pairs a capability's effect and its severity with a description of
// how it is abused. The command describes the technique in terms of the capability
// itself, not a fabricated flag on the binary: a capability-carrying binary varies
// (an interpreter can be driven directly; a purpose-built tool needs a matching
// weakness), so we state what the capability enables through that binary rather
// than invent an invocation that may not exist.
type dangerousCap struct {
	effect string
	sev    probe.Severity
	gains  string // what the actor ends up with, for the "who -> gains" line
}

// capActor is who can abuse a file capability: anyone able to execute the file.
// File capabilities are granted on the binary, so no sudo rule or group gates
// them - running the program is enough.
const capActor = "any user who can execute the file"

// dangerous lists the capabilities that cross a privilege boundary on their own.
// Narrower ones (cap_net_raw on ping, cap_sys_time on hwclock) are ordinary
// system plumbing and are deliberately not reported. Each entry carries its own
// severity and the identity the actor gains: every capability here reaches root
// except cap_dac_read_search (read-only), cap_setgid (a privileged group, rated
// HIGH) and cap_mknod (raw disk access, rated HIGH). The actor is always "anyone who can execute the file" (capActor); severity
// is set explicitly because a file capability has no run-as victim for the renderer
// to classify from. What the capability enables is stated in effect; the fix (remove
// the capability) is the abuse line, and no runnable exploit is invented for a
// non-interpreter carrier.
var dangerous = map[string]dangerousCap{
	"cap_setuid":          {"call setuid(0) and become root", probe.SevCritical, "root"},
	"cap_setgid":          {"set its gid to any group, including shadow and docker", probe.SevHigh, "a privileged group (disk/shadow/docker), then root"},
	"cap_setpcap":         {"grant itself any other capability, cap_setuid included", probe.SevCritical, "root"},
	"cap_sys_admin":       {"mount filesystems, ptrace and reboot: effectively root", probe.SevCritical, "root"},
	"cap_sys_module":      {"load a kernel module, whose code runs as root", probe.SevCritical, "root"},
	"cap_sys_rawio":       {"read and write physical memory", probe.SevCritical, "root"},
	"cap_dac_override":    {"read and write any file, /etc/shadow included", probe.SevCritical, "root"},
	"cap_dac_read_search": {"read any file, /etc/shadow included", probe.SevMedium, "root-level read of any file (e.g. /etc/shadow, then crack offline)"},
	"cap_sys_ptrace":      {"inject code into any debuggable process, root's included", probe.SevCritical, "root"},
	"cap_chown":           {"hand a protected file to yourself and rewrite it", probe.SevCritical, "root"},
	"cap_fowner":          {"bypass file-ownership checks: chmod or clear the immutable flag on any file, e.g. make /etc/passwd world-writable and add a root user", probe.SevCritical, "root"},
	// VM-verified 2026-12-31 (AlmaLinux 9.6, SELinux Enforcing): a user holding
	// cap_setfcap stamped cap_setuid=ep on their own copy of a binary and got uid 0;
	// a user holding cap_mknod created a block-device node for the root disk and
	// read raw bytes from it.
	"cap_setfcap": {"set any file capability on any file, e.g. stamp cap_setuid=ep on a copy of an interpreter, then run it", probe.SevCritical, "root"},
	"cap_mknod":   {"create device nodes it owns, e.g. a block device for the root disk, then read (and write) raw disk blocks: every file's contents, /etc/shadow included", probe.SevHigh, "raw access to every disk (all file contents, /etc/shadow included), then root"},
}

// allCapsEffect describes "=ep" (and "all=ep"): every capability at once.
const allCapsEffect = "hold every capability at once, which is unconstrained root"

// expectedCaps allowlists capability-carrying binaries that ship this way by design
// on RHEL/Fedora: the rootless-container helpers from shadow-utils. They carry the
// capability only to write a uid/gid map within the caller's /etc/subuid|subgid
// allocation (which root alone grants) and refuse to map uid/gid 0, so they are NOT
// an arbitrary-root primitive - flagging them is a false positive on every stock
// RHEL/Fedora install. (On Debian/Ubuntu these ship setuid-root instead, so T-06
// never sees them there.) Matched by basename AND a standard bin path below, so a
// renamed copy, or one planted outside the system directories, is still reported.
var expectedCaps = map[string]string{
	"newuidmap": "cap_setuid",
	"newgidmap": "cap_setgid",
}

// stdBinDirs are the packaged locations an allowlisted capability binary may sit in.
var stdBinDirs = map[string]bool{
	"/usr/bin": true, "/bin": true, "/usr/sbin": true, "/sbin": true,
}

// allowlistedCap reports whether file carrying capability name is a known-benign
// packaged binary (expectedCaps) at a standard path - in which case T-06 must not
// flag it. A match of the same capability on any other basename or path still fires.
func allowlistedCap(file, name string) bool {
	if want, ok := expectedCaps[path.Base(file)]; ok && want == name {
		return stdBinDirs[path.Dir(file)]
	}
	return false
}

// Check reports binaries that carry a capability which is enough to
// become root, with no password and no exploit.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	lastCap := lastCapability(t)
	interps := newInterpreterIndex(t)

	var findings []probe.Finding
	for _, fc := range probe.CapabilityFiles(t) {
		file := fc.Perm.Path

		// Container overlay diff layers belong to T-12 (CVE-2021-41091), as in T-04:
		// an image's own capability binaries are not host binaries.
		if isContainerLayerPath(file) {
			continue
		}
		// A nosuid mount disables file capabilities exactly as it disables the setuid
		// bit, so a capability on such a mount (a nosuid /tmp or /dev/shm) cannot
		// elevate anyone. T-04 and T-05 apply the same guard.
		if t.MountOf(file).BlockSetUID() {
			continue
		}

		caps, err := decodeVFSCap(fc.Raw)
		if err != nil {
			// The kernel refuses to exec a file whose attribute it cannot decode, so a
			// malformed attribute grants nothing.
			continue
		}
		// A v3 (namespaced) capability whose root id is not 0 applies only inside the
		// user namespace whose root is that uid, never on the host.
		if caps.rootID != 0 {
			continue
		}

		// The stock SSSD helpers (0750 root:sssd, shipped =p capabilities, executable
		// only by the no-login sssd service account) are package design, not a
		// misconfiguration; any deviation from stock is still reported (sssd.go).
		if stock, _ := stockSSSDHelper(t, fc.Perm, caps); stock {
			continue
		}

		found := capFindings(file, caps, lastCap)
		if len(found) == 0 {
			continue
		}
		actor, note, weakOnly, ok := execActor(t, fc.Perm)
		if !ok {
			continue // nobody but root can execute it
		}
		// An exploit command is added only for a content-identified interpreter whose
		// capability is effective at exec (kind computed once per file).
		kind := ""
		if caps.effective {
			kind = interps.kind(fc.Perm)
		}
		for _, cf := range found {
			cf.Actor = actor
			cf.Evidence += note
			if weakOnly {
				// The only actor is a group whose members cannot log in: keep the
				// finding (a service running as that account would still escalate) but
				// drop it to low so it does not crowd the real paths.
				cf.Sev = probe.SevLow
			}
			// abuse: carries the remediation. exploit: is added only for a
			// content-identified interpreter whose cap is effective at exec - a ready
			// one-liner that is guaranteed to run; a non-interpreter carrier gets no
			// exploit line (anti-fabrication), its technique being stated in effect:.
			if kind != "" && cf.exploitCap != "" {
				cf.Exploit = interpreterExploit(kind, cf.exploitCap, file)
			}
			cf.Finding.Command = "setcap -r " + probe.ShellQuote(file) +
				"   # remove the capability (or remove the binary / move it to a nosuid mount)"
			findings = append(findings, cf.Finding)
		}
	}

	findings = probe.Dedupe(findings)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path == findings[j].Path {
			return findings[i].Evidence < findings[j].Evidence
		}
		return findings[i].Path < findings[j].Path
	})

	return probe.Verdict(t.Report(findings))
}

// capFinding is one finding plus the capability name an interpreter exploit would
// be driven through (exploitCap), which lives here rather than on probe.Finding
// because it is only T-06's bookkeeping.
type capFinding struct {
	probe.Finding
	exploitCap string
}

// capFindings turns one file's decoded capabilities into findings. Only a
// permitted capability is reported: with the effective bit it is raised at exec,
// without it the program can raise it itself (capset). An inheritable-only
// capability cannot be gained by an unprivileged caller, whose own inheritable set
// is empty, so it is not a finding. Every finding gets the deterministic confirm
// command; the exploit command is filled in by the caller, which knows whether the
// carrier is an interpreter.
func capFindings(file string, caps fileCaps, lastCap int) []capFinding {
	if caps.permitted == 0 {
		return nil
	}
	confirm := confirmCommand(file)
	if caps.allPermitted(lastCap) {
		clause := "=" + caps.flags(-1)
		return []capFinding{{
			Finding: probe.Finding{
				Path: file, Evidence: "carries " + clause + " (all capabilities)",
				Actor:   capActor,
				Gains:   "root",
				Effect:  allCapsEffect,
				Confirm: confirm,
				Sev:     probe.SevCritical,
			},
			exploitCap: allCapsExploitCap,
		}}
	}

	var findings []capFinding
	for bit, name := range capNames {
		if caps.permitted&(1<<uint(bit)) == 0 {
			continue
		}
		if allowlistedCap(file, name) {
			// A packaged rootless-container helper carrying the capability it ships
			// with by design (newuidmap/cap_setuid, newgidmap/cap_setgid at a
			// standard path): not an escalation primitive - skip it.
			continue
		}
		cap, ok := dangerous[name]
		if !ok {
			continue
		}
		// Evidence names the capability with its own flags in getcap's notation, so
		// one finding per dangerous capability survives Dedupe, plus the file's whole
		// set when it holds more than this one capability.
		evidence := "carries " + name + "=" + caps.flags(bit)
		if whole := caps.text(lastCap); whole != name+"="+caps.flags(bit) {
			evidence += " (" + whole + ")"
		}
		findings = append(findings, capFinding{
			Finding: probe.Finding{
				Path:     file,
				Evidence: evidence,
				Actor:    capActor,
				Gains:    cap.gains,
				Effect:   cap.effect,
				Confirm:  confirm,
				Sev:      cap.sev,
			},
			exploitCap: name,
		})
	}
	return findings
}

// execActor is who can execute perm's file and so gain its capabilities: the
// "other" class, the owning group, named users and groups of a POSIX ACL, and a
// non-root owner, each narrowed to the accounts that can search every directory
// on the way (probe.Reach). A capability binary only root can run grants nobody
// anything new, and ok is false.
//
// Rules, each VM-verified on AlmaLinux 9.6 on 2026-12-31:
//
//   - Under an ACL the mode's group bits are the MASK, not the owning group's
//     own permission: the owning group counts only when GROUP_OBJ AND mask has x,
//     and named ACL users/groups with an effective x are added. Reading the mode
//     alone missed a 0750 root:root file with u:bob:rx (bob got uid 0), and named
//     the wrong actor for 0700 root:G with u:bob:rx (G's members were denied).
//   - A non-root owner always counts, with or without an execute bit (they can
//     chmod +x, and chmod keeps the capability), and whether or not the uid is in
//     /etc/passwd (an LDAP/SSSD or orphaned uid is rendered "uid N").
//   - Admin groups (sudo/wheel/admin) and the root group (gid 0) are NOT treated
//     as already root: their members reach root through sudo WITH their own
//     password, while the capability hands it over without one. A wheel member
//     with a locked password got uid 0 from a 0750 root:wheel cap_setuid binary.
//     note explains this in the evidence.
//
// The actor lists every audience that reaches the file, joined with "; also ".
func execActor(t probe.Target, perm probe.Permission) (actor, note string, weakOnly, ok bool) {
	acl, hasACL := t.ACLExecGrants(perm)

	groupExec := perm.Mode&0o010 != 0
	if hasACL {
		groupExec = acl.OwningGroup
	}

	// Each candidate audience carries whether it is a "weak" actor: a group whose
	// only unprivileged members cannot log in (e.g. operator, primary gid 0 with a
	// nologin shell). Such a group is reported, but if it is the ONLY actor the
	// finding is rated low - no interactive attacker holds it (see execGroup).
	type candidate struct {
		a    probe.Audience
		weak bool
	}
	var cands []candidate
	world := perm.Mode&0o001 != 0
	if world {
		cands = append(cands, candidate{probe.Audience{World: true}, false})
	}
	if groupExec {
		if g, n, weak := execGroup(t, perm.GroupNameOrDefault(), perm.GID); g != "" {
			cands = append(cands, candidate{probe.Audience{Group: g, KeepAdmin: true}, weak})
			note += n
		}
	}
	if hasACL {
		var users []string
		for _, u := range acl.Users {
			if u != "root" {
				users = append(users, u)
			}
		}
		if len(users) > 0 {
			cands = append(cands, candidate{probe.Audience{Users: users, ACL: true, KeepAdmin: true}, false})
		}
		for _, g := range acl.Groups {
			gid := -1
			if grp, found := t.GroupByName(g); found {
				gid = grp.GID
			}
			if name, n, weak := execGroup(t, g, gid); name != "" {
				cands = append(cands, candidate{probe.Audience{Group: name, ACL: true, KeepAdmin: true}, weak})
				note += n
			}
		}
	}
	if perm.UID != 0 {
		owner := perm.Owner
		if owner == "" {
			owner = "uid " + strconv.Itoa(perm.UID)
		}
		cands = append(cands, candidate{probe.Audience{Owner: owner, KeepAdmin: true}, false})
		if perm.Mode&0o111 == 0 {
			note += " - it has no execute bit, but its owner " + owner + " can chmod +x it and chmod keeps the capability"
		}
	}

	var scopes []string
	seen := map[string]bool{}
	anyStrong, anyWeak := false, false
	for _, c := range cands {
		r, reached := t.Reach(perm.Path, c.a, "root")
		if !reached || seen[r.Scope] {
			continue
		}
		if c.a.World && r.Limit == "" {
			return capActor, "", false, true // every user: a real actor, nothing narrower matters
		}
		seen[r.Scope] = true
		scope := r.Scope
		if c.a.ACL && !strings.Contains(scope, "ACL") {
			scope += " (via a POSIX ACL entry ls does not show)"
		}
		scopes = append(scopes, scope)
		if c.weak {
			anyWeak = true
		} else {
			anyStrong = true
		}
	}
	if len(scopes) == 0 {
		return "", "", false, false
	}
	return strings.Join(scopes, "; also "), note, anyWeak && !anyStrong, true
}

// groupLoginStrength reports whether group has an unprivileged member that can
// log in (a real interactive actor), and lists the members that cannot. An
// account missing from the passwd file (e.g. a directory-service member) counts
// as login-capable: it cannot be proven unable to log in.
func groupLoginStrength(t probe.Target, group string) (hasLogin bool, nologin []string) {
	for _, m := range t.UnprivilegedMembers(group) {
		if a, ok := t.AccountByName(m); ok && !interactiveShell(a.Shell) {
			nologin = append(nologin, m)
			continue
		}
		hasLogin = true
	}
	return hasLogin, nologin
}

// nonInteractiveShells are shells that run one fixed action (or nothing) and exit,
// so an account using one cannot run an arbitrary command and is not an actor that
// could abuse a capability binary: the usual nologin/false markers plus the
// single-purpose system shells (sync, halt, shutdown). These are exactly the
// stock gid-0 members on RHEL/Debian (sync 5, shutdown 6, halt 7, operator 11),
// which is why a plain root:root capability binary is not a real path for an
// ordinary attacker. probe.CanLogIn is left untouched (other checks rely on its
// own, narrower definition); this set is T-06-local.
var nonInteractiveShells = map[string]bool{
	"/usr/sbin/nologin": true, "/sbin/nologin": true,
	"/bin/false": true, "/usr/bin/false": true,
	"/bin/sync": true, "/sbin/sync": true,
	"/sbin/shutdown": true, "/usr/sbin/shutdown": true,
	"/sbin/halt": true, "/usr/sbin/halt": true,
}

// interactiveShell reports whether shell can run an arbitrary command. An empty
// shell field means the system default (/bin/sh), which can.
func interactiveShell(shell string) bool { return !nonInteractiveShells[shell] }

// nologinGroupNote explains a group kept only because its members cannot run an
// arbitrary command (nologin / single-purpose system accounts), and is paired
// with a low severity.
func nologinGroupNote(group string, nologin []string) string {
	who := strings.Join(nologin, ", ")
	lead := " - the only non-root member of group " + group + " is " + who + ", a system account with no login shell"
	if len(nologin) > 1 {
		lead = " - the only non-root members of group " + group + " are system accounts with no login shell (" + who + ")"
	}
	return lead + ", so this is not a path for an interactive attacker; a process already running as one of them would still gain root"
}

// execGroup returns the group to name as an executing audience (or "" when it
// confers nothing) and an evidence note. gid < 0 means the gid is unknown.
// Admin groups and the root group are kept when they have a member who is not
// uid 0 (see execActor); an ordinary group follows GroupConfersAccess, and a
// group the local files cannot resolve (LDAP/SSSD, "gid N") is kept.
func execGroup(t probe.Target, group string, gid int) (name, note string, weak bool) {
	if gid == 0 || probe.AdminGroups[group] {
		if len(t.UnprivilegedMembers(group)) == 0 {
			return "", "", false
		}
		if hasLogin, nologin := groupLoginStrength(t, group); !hasLogin && len(nologin) > 0 {
			return group, nologinGroupNote(group, nologin), true
		}
		if gid == 0 || group == "root" {
			return group, " - members of group " + group + " (gid 0) are not uid 0 and gain root by running it", false
		}
		return group, " - members of admin group " + group + " gain root by running it WITHOUT a password, even when their own password is locked or unknown (sudo would require it)", false
	}
	confers, known := t.GroupConfersAccess(group, "root")
	if !known || confers {
		// A resolvable ordinary group with only nologin members is weak too.
		if known {
			if hasLogin, nologin := groupLoginStrength(t, group); !hasLogin && len(nologin) > 0 {
				return group, nologinGroupNote(group, nologin), true
			}
		}
		return group, "", false
	}
	return "", "", false
}

// isContainerLayerPath reports whether p lies inside a Docker or Podman/containers
// overlay diff layer (the same test T-04 applies).
func isContainerLayerPath(p string) bool {
	return (strings.HasPrefix(p, "/var/lib/docker/overlay2/") ||
		strings.HasPrefix(p, "/var/lib/containers/storage/overlay/")) &&
		strings.Contains(p, "/diff/")
}

// lastCapability is the highest capability number the running kernel knows
// (/proc/sys/kernel/cap_last_cap). "setcap =ep" sets exactly bits 0..lastCap, so
// that is what "all capabilities" means on this host. When the file cannot be
// read the highest capability this package names is used.
func lastCapability(t probe.Target) int {
	if s, err := t.Read("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n >= 0 && n < 64 {
			return n
		}
	}
	return len(capNames) - 1
}
