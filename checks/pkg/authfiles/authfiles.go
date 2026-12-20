// Package authfiles implements check T-09.
//
// Documentation: docs/T-09-writable-account-databases.md
package authfiles

import (
	"linumerator/checks/probe"
)

// database is one account file, what writing it buys, and whether world
// readable counts as a finding. The hash stores leak crackable material; an
// exposed /etc/passwd is normal and is only a problem once it can be written.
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

// Check reports account databases that a non-root audience can modify, and
// hash stores exposed to every local user.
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
			finding.Command = db.writeCmd
			findings = append(findings, finding)
			continue
		}

		// root:root 0644 /etc/shadow hands every hash to local attackers.
		if db.readMatters && perm.Mode&0o004 != 0 {
			findings = append(findings, probe.Finding{
				Path:     perm.Path,
				Evidence: "is readable by anyone (" + perm.ModeString() + " " + perm.OwnerString() + ")",
				Actor:    "any user on the system",
				Gains:    "root (after cracking a hash offline)",
				Effect:   "collect every password hash on the host for offline cracking",
				Command:  "cp " + perm.Path + " /tmp/h; john /tmp/h   # or hashcat -m 1800",
			})
		}
	}

	return probe.Verdict(t.Report(findings))
}
