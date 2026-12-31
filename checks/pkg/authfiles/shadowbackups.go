package authfiles

import (
	"path"
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

// Item F: readable password-hash backups OUTSIDE /etc. The fixed hashBackups list
// catches /etc/shadow-, /etc/shadow.bak and friends; it does not catch an
// administrator's ad-hoc copy under /var/backups, /backup or /root (HTB Sunday:
// /backup/shadow.backup). We do NOT match on a backup-like name (LESSONS-LEARNED
// §6): a file is reported only when its CONTENT parses as shadow lines carrying real
// crypt hashes for accounts that exist on this host, and a non-root account can read
// it. That content gate keeps the false-positive rate at zero while catching a copy
// under any name.

// shadowBackupDirs are the directories scanned (shallow) for stray hash copies.
// /etc is deliberately excluded - its copies are covered by hashBackups.
var shadowBackupDirs = []string{"/var/backups", "/backup", "/backups", "/root", "/tmp", "/var/tmp"}

const (
	maxShadowBackupBytes = 1 << 20 // skip files larger than 1 MiB (shadow copies are tiny)
	maxShadowBackupDepth = 2
)

// reCryptHash matches a modern crypt() hash field: $id$[params$]salt$hash for the
// MD5/bcrypt/SHA/yescrypt schemes. A 13-char DES hash is intentionally NOT matched
// on its own (too short to tell from random text); a real DES shadow line still has
// the trailing aging fields, which reShadowLine requires.
var reCryptHash = regexp.MustCompile(`^\$(1|2[abxy]|5|6|7|y|gy)\$[^:]{3,}`)

// scanShadowBackups walks shadowBackupDirs and reports any readable file whose
// content is a shadow database (real crypt hashes for existing accounts).
func scanShadowBackups(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	seen := map[string]bool{}
	for _, dir := range shadowBackupDirs {
		walkShadowBackups(t, dir, 0, seen, &findings)
	}
	return findings
}

func walkShadowBackups(t probe.Target, dir string, depth int, seen map[string]bool, findings *[]probe.Finding) {
	if depth > maxShadowBackupDepth {
		return
	}
	for _, e := range t.Entries(dir) {
		full := path.Join(dir, e.Name())
		if e.IsDir() {
			walkShadowBackups(t, full, depth+1, seen, findings)
			continue
		}
		perm, ok, err := t.StatFile(full)
		if !ok || err != nil || perm.Size == 0 || perm.Size > maxShadowBackupBytes {
			continue
		}
		if seen[full] {
			continue
		}
		data, err := t.Read(full)
		if err != nil {
			continue
		}
		accounts, hasRoot, isShadow := parseShadowHashes(t, data)
		if !isShadow {
			continue
		}
		if f, exposed := shadowBackupExposure(t, perm, accounts, hasRoot); exposed {
			seen[full] = true
			*findings = append(*findings, f)
		}
	}
}

// parseShadowHashes reports whether data is a shadow database and, if so, which
// existing accounts carry a real crypt hash and whether root is among them. It
// requires at least one line "existing-account:$crypt$...:...-with-aging-fields" so
// that an arbitrary "name:$word$..." string cannot pass.
func parseShadowHashes(t probe.Target, data string) (accounts []string, hasRoot, isShadow bool) {
	for _, raw := range strings.Split(data, "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := strings.Split(line, ":")
		// A shadow record has at least the 8 colon-separated aging fields; requiring
		// them keeps "user:$hash" fragments (e.g. .htpasswd) from matching.
		if len(fields) < 8 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		if name == "" || !reCryptHash.MatchString(fields[1]) {
			continue
		}
		if _, exists := t.AccountByName(name); !exists {
			continue // hashes for accounts not on this host are not "usable as they are"
		}
		isShadow = true
		accounts = append(accounts, name)
		if name == "root" {
			hasRoot = true
		}
	}
	return accounts, hasRoot, isShadow
}

// shadowBackupExposure reports whether a non-root account can reach and read perm,
// building the finding. Mirrors hashReadExposure's audience logic.
func shadowBackupExposure(t probe.Target, perm probe.Permission, accounts []string, hasRoot bool) (probe.Finding, bool) {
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
	evidence := "is a shadow-format hash backup readable by " + r.Scope + " (" + perm.ModeString() + " " + perm.OwnerString() + ")"
	if a.World && r.Limit == "" {
		evidence = "is a shadow-format hash backup readable by anyone (" + perm.ModeString() + " " + perm.OwnerString() + ")"
	}
	if r.Limit != "" {
		evidence += "; " + r.Limit
	}
	evidence += unresolvedGroupNote(t, a.Group)
	gains := "the accounts whose hashes it holds (" + strings.Join(dedupeStrings(accounts), ", ") + "), after cracking offline"
	if hasRoot {
		gains = "root (after cracking root's hash offline)"
	}
	return probe.Finding{
		Path:     perm.Path,
		Evidence: evidence,
		Actor:    r.Scope,
		Gains:    gains,
		Effect:   "collect password hashes from an out-of-/etc shadow backup for offline cracking",
		Command:  "remove the readable backup, or restrict it (chmod 0600, chown root:root), then rotate affected passwords",
		Exploit:  "cp " + perm.Path + " /tmp/h; john /tmp/h   # or hashcat -m 1800",
	}, true
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
