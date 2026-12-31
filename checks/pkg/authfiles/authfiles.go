// Package authfiles implements check T-09.
//
// Documentation: docs/T-09-writable-account-databases.md
package authfiles

import (
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// database is one account file, what writing it buys, and whether non-root read
// access counts as a finding. The hash stores leak crackable material; an
// exposed /etc/passwd or /etc/group is normal and is only a file-permission
// problem once it can be written.
type database struct {
	path        string
	effect      string
	readMatters bool
	writeCmd    string // how an attacker abuses write access to this file
}

var databases = []database{
	{
		path:     "/etc/passwd",
		effect:   "add or edit accounts, including a second UID 0 user",
		writeCmd: `echo "r00t:$(openssl passwd -1 pw):0:0::/root:/bin/bash" >> /etc/passwd   # then: su r00t (pw)`,
	},
	{
		path:        "/etc/shadow",
		effect:      "install a known password hash for any account, root included",
		readMatters: true,
		writeCmd:    `sed -i "s#^root:[^:]*#root:$(openssl passwd -6 pw)#" /etc/shadow   # then: su root (pw)`,
	},
	{
		path:     "/etc/group",
		effect:   "add any account to the sudo, root or wheel group",
		writeCmd: "sed -i 's/^sudo:.*/&,$(id -un)/' /etc/group   # then log in again: sudo -i",
	},
	{
		path:        "/etc/gshadow",
		effect:      "take over group administration through group passwords",
		readMatters: true,
		writeCmd:    "edit the group admin list, then: newgrp sudo",
	},
}

// hashBackups are copies of the hash stores that Linux never reads during login,
// su or sudo. Changing one gives nothing (it only matters if an administrator
// restores it), so only read access is reported: a readable copy leaks the same
// crackable hashes as the live file. /etc/passwd- and /etc/group- hold no hashes
// and are not checked at all. /etc/master.passwd is the BSD hash store; Linux
// does not read it either, so it is treated the same way.
var hashBackups = []string{
	"/etc/shadow-",
	"/etc/shadow~",
	"/etc/shadow.bak",
	"/etc/gshadow-",
	"/etc/gshadow~",
	"/etc/master.passwd",
}

// highRiskGroups are groups whose password hash in /etc/group confers direct
// or near-direct host takeover via newgrp.
var highRiskGroups = map[string]bool{
	"disk":   true,
	"docker": true,
	"lxd":    true,
	"lxc":    true,
	"shadow": true,
}

// Check reports writable account databases (and backups), exposed password
// hash stores, and dangerous account/group records in /etc/passwd and /etc/group.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding

	for _, db := range databases {
		perm, ok, _ := t.StatFile(db.path)
		if !ok {
			continue
		}

		if finding, writable := t.Writable(perm, db.effect); writable {
			finding.Exploit = db.writeCmd
			findings = append(findings, finding)
			continue
		}

		if !db.readMatters {
			continue
		}

		if f, ok := hashReadExposure(t, perm); ok {
			findings = append(findings, f)
		}
	}

	for _, backup := range hashBackups {
		perm, ok, _ := t.StatFile(backup)
		if !ok {
			continue
		}
		if f, ok := hashReadExposure(t, perm); ok {
			findings = append(findings, f)
		}
	}

	findings = append(findings, scanShadowBackups(t)...)
	findings = append(findings, scanPasswdContents(t)...)
	findings = append(findings, scanGroupContents(t)...)

	return probe.Verdict(t.Report(findings))
}

// hashReadExposure reports a hash store that someone other than root can reach and read.
func hashReadExposure(t probe.Target, perm probe.Permission) (probe.Finding, bool) {
	// A hash store (live or backup copy) readable by any user, or by a non-admin, non-shadow group
	// with confirmed unprivileged members, hands its hashes to that audience.
	// Membership in the dedicated "shadow" group is reported by T-14. Reading
	// also needs search permission on every directory on the way (Reach).
	var a probe.Audience
	if perm.Mode&0o004 != 0 {
		a.World = true
	} else {
		a.Group = hashReaderGroup(t, perm)
	}
	r, readable := t.Reach(perm.Path, a, "root")
	if !readable {
		return probe.Finding{}, false
	}
	evidence := "is readable by " + r.Scope + " (" + perm.ModeString() + " " + perm.OwnerString() + ")"
	if a.World && r.Limit == "" {
		evidence = "is readable by anyone (" + perm.ModeString() + " " + perm.OwnerString() + ")"
	}
	if r.Limit != "" {
		evidence += "; " + r.Limit
	}
	evidence += unresolvedGroupNote(t, a.Group)
	return probe.Finding{
		Path:     perm.Path,
		Evidence: evidence,
		Actor:    r.Scope,
		Gains:    "root (after cracking a hash offline)",
		Effect:   "collect every password hash on the host for offline cracking",
		Command:  "chmod 0600 " + perm.Path + " && chown root:root " + perm.Path + "   # portable: RHEL has no shadow group",
		Exploit:  "cp " + perm.Path + " /tmp/h; john /tmp/h   # or hashcat -m 1800",
	}, true
}

func scanPasswdContents(t probe.Target) []probe.Finding {
	data, err := t.Read("/etc/passwd")
	if err != nil {
		return nil
	}

	shadowLocked := shadowLockedAccounts(t)
	readActor, passwdReadableByUsers := fileReadActor(t, "/etc/passwd")

	var findings []probe.Finding
	for _, rawLine := range strings.Split(data, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue // NIS compat entry
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		pw := fields[1]
		uid, err := strconv.Atoi(fields[2])
		if err != nil || name == "" {
			continue
		}
		gid, _ := strconv.Atoi(fields[3])
		shell := strings.TrimSpace(fields[6])
		acc := probe.Account{Name: name, UID: uid, GID: gid, Home: fields[5], Shell: shell}

		// 1. Non-root UID 0 account.
		if name != "root" && uid == 0 {
			locked := isLockedPasswdField(pw) || (pw == "x" && shadowLocked[name])
			sev := probe.SevHigh
			if !acc.CanLogIn() || locked {
				sev = probe.SevMedium
			}
			findings = append(findings, probe.Finding{
				Path:     "/etc/passwd",
				Evidence: "defines non-root account '" + name + "' with UID 0",
				Actor:    "account " + name + " (or anyone who compromises it)",
				Gains:    "root",
				Effect:   "log in or run processes with UID 0 under a non-root account name (" + name + ")",
				Command:  "remove the UID 0 alias '" + name + "' (give it a non-zero UID), or justify and document it",
				Confirm:  "awk -F: '$3==0' /etc/passwd   # lists every UID 0 account; '" + name + "' should not be there",
				Exploit:  "su - " + name + "   # any shell as " + name + " runs with UID 0 (root-equivalent)",
				Sev:      sev,
			})
		}

		// 2. Empty password field in /etc/passwd.
		if pw == "" {
			gains := name
			sev := probe.SevHigh
			if uid == 0 {
				gains = "root"
				sev = probe.SevCritical
			}
			evidence := "account '" + name + "' has an empty password field"
			if !acc.CanLogIn() {
				sev = probe.SevLow
				evidence += " (nologin shell " + shell + ")"
			}
			findings = append(findings, probe.Finding{
				Path:     "/etc/passwd",
				Evidence: evidence,
				Actor:    "any user on the system",
				Gains:    gains,
				Effect:   "authenticate as " + name + " with no password",
				Command:  "lock the account (passwd -l " + name + ") or set a password hash",
				Confirm:  "awk -F: '$2==\"\"' /etc/passwd   # the account with an empty password field",
				Exploit:  "su - " + name + "   # authenticates without a password",
				Sev:      sev,
			})
			continue
		}

		// 3. Password hash stored directly in /etc/passwd.
		if passwdReadableByUsers && !isSafePasswdField(pw) {
			gains := name + " (after cracking hash offline)"
			sev := probe.SevMedium
			if uid == 0 {
				gains = "root (after cracking hash offline)"
				sev = probe.SevHigh
			}
			findings = append(findings, probe.Finding{
				Path:     "/etc/passwd",
				Evidence: "stores a password hash directly in /etc/passwd for account '" + name + "'",
				Actor:    readActor,
				Gains:    gains,
				Effect:   "read password hash for '" + name + "' directly from /etc/passwd and crack it offline",
				Command:  "pwconv   # move the hash out of world-readable /etc/passwd into /etc/shadow, then rotate it",
				Confirm:  "awk -F: '$2!=\"\" && $2!=\"x\" && $2!~/^[!*]/' /etc/passwd   # account line carrying an inline password hash",
				Exploit:  "awk -F: '$1==\"" + name + "\"' /etc/passwd > /tmp/pw && john /tmp/pw   # crack the hash offline",
				Sev:      sev,
			})
		}
	}
	return findings
}

func scanGroupContents(t probe.Target) []probe.Finding {
	data, err := t.Read("/etc/group")
	if err != nil {
		return nil
	}
	readActor, groupReadableByUsers := fileReadActor(t, "/etc/group")
	if !groupReadableByUsers {
		return nil
	}

	var findings []probe.Finding
	for _, rawLine := range strings.Split(data, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue // NIS compat entry
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		groupName := strings.TrimSpace(fields[0])
		pw := fields[1]
		if _, err := strconv.Atoi(fields[2]); err != nil || groupName == "" {
			continue
		}
		if isSafeGroupPasswdField(pw) {
			continue
		}

		// 4. Password hash stored directly in /etc/group.
		sev := probe.SevMedium
		if probe.AdminGroups[groupName] || highRiskGroups[groupName] {
			sev = probe.SevHigh
		}
		findings = append(findings, probe.Finding{
			Path:     "/etc/group",
			Evidence: "stores a password hash directly in /etc/group for group '" + groupName + "'",
			Actor:    readActor,
			Gains:    "group " + groupName + " (after cracking group hash offline)",
			Effect:   "crack group password hash from /etc/group and join group '" + groupName + "' via newgrp",
			Command:  "grpconv   # move the hash out of world-readable /etc/group into /etc/gshadow, then rotate it",
			Confirm:  "awk -F: '$2!=\"\" && $2!=\"x\" && $2!~/^[!*]/' /etc/group   # group line carrying a password hash",
			Exploit:  "awk -F: '$1==\"" + groupName + "\"' /etc/group > /tmp/grp && john /tmp/grp   # crack it offline, then: newgrp " + groupName,
			Sev:      sev,
		})
	}
	return findings
}

func isLockedPasswdField(pw string) bool {
	return strings.HasPrefix(pw, "!") || strings.HasPrefix(pw, "*")
}

func isSafePasswdField(pw string) bool {
	return pw == "x" || isLockedPasswdField(pw)
}

func isSafeGroupPasswdField(pw string) bool {
	return pw == "" || pw == "x" || isLockedPasswdField(pw)
}

func shadowLockedAccounts(t probe.Target) map[string]bool {
	data, err := t.Read("/etc/shadow")
	if err != nil {
		return nil
	}
	locked := map[string]bool{}
	for _, rawLine := range strings.Split(data, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			continue
		}
		if isLockedPasswdField(fields[1]) {
			locked[fields[0]] = true
		}
	}
	return locked
}

func fileReadActor(t probe.Target, filePath string) (string, bool) {
	perm, ok, _ := t.StatFile(filePath)
	if !ok {
		return "", false
	}
	var a probe.Audience
	if perm.Mode&0o004 != 0 {
		a.World = true
	} else {
		a.Group = readerGroup(t, perm)
	}
	if !a.World && a.Group == "" && perm.UID != 0 && perm.Owner != "" && perm.Owner != "root" {
		a.Owner = perm.Owner
	}
	r, ok := t.Reach(perm.Path, a, "root")
	if !ok {
		return "", false
	}
	return r.Scope, true
}

// readerGroup is the owning group of perm when its read bit hands the file to
// someone who is not already root: not the root group (gid 0), and a group that
// either has an unprivileged member or cannot be resolved from the local files.
// A gid absent from /etc/group is KEPT (rendered "gid N"): it is typically an
// LDAP/SSSD group whose members the local files cannot list, and dropping it hid
// a 0640 root:<LDAP group> /etc/shadow (VM-verified 2026-12-31 on AlmaLinux 9.6:
// both an LDAP user and a local user with the LDAP group as a supplementary group
// read root's hash). "" means no group reader.
func readerGroup(t probe.Target, perm probe.Permission) string {
	if perm.Mode&0o040 == 0 || perm.GID == 0 {
		return ""
	}
	g := perm.GroupNameOrDefault()
	if confers, known := t.GroupConfersAccess(g, "root"); !known || confers {
		return g
	}
	return ""
}

// hashReaderGroup is readerGroup for a password-hash store, minus the dedicated
// "shadow" group, whose membership T-14 reports.
func hashReaderGroup(t probe.Target, perm probe.Permission) string {
	if g := readerGroup(t, perm); g != "shadow" {
		return g
	}
	return ""
}

// unresolvedGroupNote explains a reader group the local files cannot resolve, so
// the auditor knows to check its membership with getent.
func unresolvedGroupNote(t probe.Target, group string) string {
	if group == "" {
		return ""
	}
	if _, ok := t.GroupByName(group); ok {
		return ""
	}
	return "; the group is not in /etc/group (directory service such as LDAP/SSSD) - list its members with: getent group " + strings.TrimPrefix(group, "gid ")
}
