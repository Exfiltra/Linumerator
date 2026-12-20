// Package credexposure implements check T-18: exposed credentials in shell/REPL
// histories, SSH keys and authorized_keys, credential stores (/etc/fstab,
// .netrc, .pgpass, .my.cnf, .git-credentials, cloud/container configs), and
// world-readable service/app configs (systemd Environment=, .env, tfstate).
//
// Documentation: docs/T-18-exposed-credentials.md
//
// Design rules:
//
//  1. Matched secrets are shown in CLEAR TEXT in Finding.Evidence. This is an
//     offensive scanner: the finding carries the real password, token or key
//     material so an operator can use or verify it. The generated
//     linumerator-report-*.log therefore contains live credentials and must be
//     treated as sensitive output (store, transmit and dispose of it accordingly;
//     do not paste it into a public ticket unredacted).
//  2. Readability honours ancestor directory traversal: a 0644 file inside a
//     0700 home directory cannot be opened by other users, so it is never
//     misreported as world-readable.
//  3. Expected 0600 SSH private keys and credential stores are quiet; only
//     shell/REPL histories report a MEDIUM defender-hygiene finding when 0600
//     files still hold inline CLI passwords or tokens on disk.
package credexposure

import (
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

const (
	maxHistoryBytes = 1 << 20 // 1 MiB cap per history / state file
	maxConfigBytes  = 256 << 10
	maxKeyBytes     = 64 << 10
)

// Check reports exposed credentials, unprotected SSH keys, writable
// authorized_keys, and cleartext secrets in shell histories and config stores.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	homes := discoverHomes(t)

	var findings []probe.Finding
	findings = append(findings, scanHistories(t, homes)...)
	findings = append(findings, scanSSH(t, homes)...)
	findings = append(findings, scanStores(t, homes)...)
	findings = append(findings, scanAppConfigs(t)...)

	return probe.Verdict(t.Report(findings))
}

// accountHome pairs an account name with its home directory on the target.
type accountHome struct {
	user string
	dir  string
}

// discoverHomes collects distinct home directories from /etc/passwd plus /root
// and any /home/* directories present on disk (handling accounts omitted from a
// minimal passwd or leftover home directories).
func discoverHomes(t probe.Target) []accountHome {
	seen := map[string]bool{}
	var out []accountHome

	add := func(user, dir string) {
		dir = path.Clean("/" + strings.TrimSpace(dir))
		if dir == "/" || dir == "/nonexistent" || dir == "/dev/null" || seen[dir] {
			return
		}
		if perm, err := t.Stat(dir); err != nil || !perm.IsDir {
			return
		}
		if user == "" {
			if perm, err := t.Stat(dir); err == nil && perm.Owner != "" {
				user = perm.Owner
			} else {
				user = "root"
			}
		}
		seen[dir] = true
		out = append(out, accountHome{user: user, dir: dir})
	}

	for _, a := range t.Accounts() {
		if a.Home != "" {
			add(a.Name, a.Home)
		}
	}
	add("root", "/root")
	for _, entry := range t.Entries("/home") {
		if entry.IsDir() {
			name := entry.Name()
			user := ""
			if _, ok := t.AccountByName(name); ok {
				user = name
			}
			add(user, path.Join("/home", name))
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].dir < out[j].dir })
	return out
}

// readBounded reads at most limit bytes from a regular file on the target.
func readBounded(t probe.Target, absolute string, limit int64) (string, probe.Permission, bool) {
	perm, ok, err := t.StatFile(absolute)
	if !ok || err != nil {
		return "", perm, false
	}
	f, err := os.Open(t.Path(absolute))
	if err != nil {
		return "", perm, false
	}
	defer f.Close()

	buf, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return "", perm, false
	}
	return string(buf), perm, true
}

// readersOtherThan reports whether an audience other than owner (and root) can
// traverse to and read perm. A 0644 file inside a 0700 home directory returns
// ok=false because non-owners cannot traverse the parent directory.
func readersOtherThan(t probe.Target, perm probe.Permission, owner string) (string, bool) {
	if owner == "" {
		owner = perm.Owner
	}
	worldFile := perm.Mode&0o004 != 0
	groupFile := perm.Mode&0o040 != 0 && perm.Group != "root" && perm.Group != owner
	if groupFile {
		// A group-readable file exposes nothing if the group has no member who is
		// not already root (e.g. the empty ssh_keys group that owns RHEL host keys,
		// or an admin group). A group absent from the local files may come from a
		// directory service, so it is kept (known=false) rather than suppressed.
		if confers, known := t.GroupConfersAccess(perm.Group, owner); known && !confers {
			groupFile = false
		}
	}

	if !worldFile && !groupFile {
		return "", false
	}

	worldTraverse, groupTraverse := canTraverseAncestors(t, perm.Path, perm.Group, owner)
	worldReads := worldFile && worldTraverse
	groupReads := groupFile && groupTraverse

	switch {
	case worldReads:
		return "any user on the system", true
	case groupReads:
		return "members of group " + perm.GroupNameOrDefault(), true
	default:
		return "", false
	}
}

// canTraverseAncestors checks execute bits on every existing ancestor directory
// of filePath, returning whether arbitrary local users (world) and/or members
// of targetGroup can reach the file.
func canTraverseAncestors(t probe.Target, filePath, targetGroup, owner string) (worldOK, groupOK bool) {
	worldOK, groupOK = true, true

	dir := path.Dir(path.Clean("/" + filePath))
	for {
		perm, err := t.Stat(dir)
		if err == nil && perm.IsDir {
			wExec := perm.Mode&0o001 != 0
			gExec := wExec || (targetGroup != "" && perm.Group == targetGroup && perm.Mode&0o010 != 0)
			// If a directory is owned by someone other than root and owner, that
			// owner controls traversal too, but standard 0700 owner:owner blocks others.
			if !wExec {
				worldOK = false
			}
			if !gExec {
				groupOK = false
			}
		}
		if dir == "/" || dir == "." {
			break
		}
		parent := path.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return worldOK, groupOK
}

// isPlaceholder rejects empty values, variable references, systemd specifiers,
// booleans, and common documentation/template placeholders so sample configs do
// not trigger false positives.
func isPlaceholder(raw string) bool {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, `"'`)
	v = strings.TrimSpace(v)
	if len(v) < 2 {
		return true
	}
	if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "%") ||
		(strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">")) ||
		(strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}")) {
		return true
	}
	if strings.Trim(v, "*xX._-") == "" {
		return true
	}
	low := strings.ToLower(v)
	switch low {
	case "true", "false", "yes", "no", "none", "null", "nil", "empty",
		"changeme", "change_me", "password", "passwd", "secret", "token",
		"example", "placeholder", "redacted", "todo", "fixme", "default":
		return true
	}
	for _, prefix := range []string{"your_", "your-", "replace_", "insert_", "enter_", "dummy", "sample", "example"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}
