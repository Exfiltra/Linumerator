package credexposure

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

var skipSSHNames = map[string]bool{
	"authorized_keys":  true,
	"authorized_keys2": true,
	"known_hosts":      true,
	"known_hosts.old":  true,
	"config":           true,
	"environment":      true,
	"rc":               true,
}

func scanSSH(t probe.Target, homes []accountHome) []probe.Finding {
	var findings []probe.Finding

	// 1. Per-account ~/.ssh writability, authorized_keys writability, and exposed private keys.
	for _, h := range homes {
		sshDir := path.Join(h.dir, ".ssh")
		if dirPerm, err := t.Stat(sshDir); err == nil && dirPerm.IsDir {
			owner := h.user
			if owner == "" {
				owner = dirPerm.Owner
			}
			if owner == "" {
				owner = "root"
			}
			if finding, writable := t.WritableFor(dirPerm, owner, "plant an authorized_keys file and log in via SSH as "+owner); writable {
				finding.Command = fmt.Sprintf("chmod 700 %s && chown %s:%s %s", sshDir, owner, owner, sshDir)
				finding.Exploit = fmt.Sprintf("cat ~/.ssh/id_ed25519.pub >> %s/authorized_keys && ssh %s@localhost   # log in as %s", sshDir, owner, owner)
				findings = append(findings, finding)
			}

			for _, ak := range []string{"authorized_keys", "authorized_keys2"} {
				akPath := path.Join(sshDir, ak)
				if akPerm, ok, _ := t.StatFile(akPath); ok {
					if finding, writable := t.WritableFor(akPerm, owner, "append an attacker SSH public key and log in as "+owner); writable {
						finding.Command = fmt.Sprintf("chmod 600 %s && chown %s:%s %s", akPath, owner, owner, akPath)
						finding.Exploit = fmt.Sprintf("echo '<your-ssh-pub-key>' >> %s && ssh %s@localhost   # log in as %s", akPath, owner, owner)
						findings = append(findings, finding)
					}
				}
			}

			for _, entry := range t.Entries(sshDir) {
				if entry.IsDir() {
					continue
				}
				name := entry.Name()
				if skipSSHNames[name] || strings.HasSuffix(name, ".pub") || strings.HasSuffix(name, ".cert") {
					continue
				}
				if f, ok := inspectPrivateKey(t, path.Join(sshDir, name), owner); ok {
					findings = append(findings, f)
				}
			}
		}
	}

	// 2. Host & service SSH keys in /etc/ssh (0600 root:root host keys stay clean;
	//    only keys readable by non-root are reported) and misplaced keys in /opt, /srv.
	for _, entry := range t.Entries("/etc/ssh") {
		name := entry.Name()
		if entry.IsDir() || strings.HasSuffix(name, ".pub") {
			continue
		}
		// A host key (ssh_host_*_key) is the server's identity, not a login key:
		// route it to a distinct finding (impersonation/MITM, not "gains root").
		if isHostKeyName(name) {
			if f, ok := inspectHostKey(t, path.Join("/etc/ssh", name)); ok {
				findings = append(findings, f)
			}
			continue
		}
		if f, ok := inspectPrivateKey(t, path.Join("/etc/ssh", name), "root"); ok {
			findings = append(findings, f)
		}
	}

	for _, rootDir := range []string{"/opt", "/srv"} {
		walkBoundedKeys(t, rootDir, 0, 3, &findings)
	}

	// 3. Dangerous /etc/ssh/sshd_config PermitEmptyPasswords yes.
	findings = append(findings, scanSSHDConfig(t)...)

	return findings
}

func walkBoundedKeys(t probe.Target, dir string, depth, maxDepth int, findings *[]probe.Finding) {
	if depth > maxDepth {
		return
	}
	for _, entry := range t.Entries(dir) {
		full := path.Join(dir, entry.Name())
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".ssh" {
				continue
			}
			walkBoundedKeys(t, full, depth+1, maxDepth, findings)
			continue
		}
		low := strings.ToLower(entry.Name())
		if strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".key") ||
			strings.HasPrefix(low, "id_rsa") || strings.HasPrefix(low, "id_ed25519") ||
			strings.HasPrefix(low, "id_ecdsa") || strings.HasPrefix(low, "id_dsa") {
			if strings.HasSuffix(low, ".pub") {
				continue
			}
			if f, ok := inspectPrivateKey(t, full, ""); ok {
				*findings = append(*findings, f)
			}
		}
	}
}

// isHostKeyName reports whether a file in /etc/ssh is an SSH host key
// (ssh_host_rsa_key, ssh_host_ed25519_key, …) rather than a user/login key.
func isHostKeyName(name string) bool {
	return strings.HasPrefix(name, "ssh_host_") && strings.HasSuffix(name, "_key")
}

// inspectHostKey reports an /etc/ssh host key readable by a non-root audience. A
// host key is the server's own identity, presented to clients to prove the server;
// it is not in any authorized_keys, so it CANNOT be used to log in (VM-proven:
// ssh -i hostkey root@localhost -> "Permission denied (publickey)"). Its exposure
// enables server impersonation / man-in-the-middle, so this is a separate finding
// from a login private key: no "gains root", no "ssh -i … root@localhost" command.
// Empty-group ownership (the stock RHEL ssh_keys group) is already suppressed by
// readersOtherThan, so a finding here means a real non-root reader.
func inspectHostKey(t probe.Target, keyPath string) (probe.Finding, bool) {
	content, perm, ok := readBounded(t, keyPath, maxKeyBytes)
	if !ok {
		return probe.Finding{}, false
	}
	if isKey, _ := classifyPrivateKey(content); !isKey {
		return probe.Finding{}, false
	}
	readers, exposed := readersOtherThan(t, perm, "root")
	if !exposed {
		return probe.Finding{}, false
	}
	return probe.Finding{
		Path:     keyPath,
		Evidence: fmt.Sprintf("private SSH host key is readable by %s (%s %s)", readers, perm.ModeString(), perm.OwnerString()),
		Actor:    readers,
		Gains:    "the server's SSH host identity (not a login)",
		Effect:   "copy the private host key to impersonate this server and machine-in-the-middle its SSH clients; it is not a login key and cannot authenticate to this host",
		Command:  fmt.Sprintf("chmod 600 %s; chown root:root %s   # then regenerate the host key (ssh-keygen -A) and redistribute its public key", keyPath, keyPath),
		Sev:      probe.SevHigh,
	}, true
}

// inspectPrivateKey reports an exposed private key. knownOwner is the account the
// key provably belongs to — the home user for a ~/.ssh key, or "root" for a
// non-host-key private key in /etc/ssh (host keys, ssh_host_*_key, go to
// inspectHostKey instead). When knownOwner is "" the key is a "stray" key found under
// /opt or /srv: we do NOT know which account it authenticates as (it may be a
// deploy, backup or service key, not the file owner's login key), so the finding
// must not claim a specific identity or root. Instead it ships a verification
// command that enumerates every login-capable local user and tries the key against
// each, so the operator confirms what it actually unlocks.
func inspectPrivateKey(t probe.Target, keyPath, knownOwner string) (probe.Finding, bool) {
	content, perm, ok := readBounded(t, keyPath, maxKeyBytes)
	if !ok {
		return probe.Finding{}, false
	}
	isKey, encrypted := classifyPrivateKey(content)
	if !isKey {
		return probe.Finding{}, false
	}
	stray := knownOwner == ""

	owner := knownOwner
	if owner == "" {
		owner = perm.Owner
	}
	if owner == "" {
		owner = "root"
	}

	readers, exposed := readersOtherThan(t, perm, owner)
	if !exposed {
		return probe.Finding{}, false
	}

	if encrypted {
		gains := owner + " (after cracking key passphrase offline)"
		if stray {
			gains = "whatever account trusts this key (after cracking its passphrase offline)"
		}
		return probe.Finding{
			Path:     keyPath,
			Evidence: fmt.Sprintf("passphrase-encrypted private key is readable by %s (%s %s)", readers, perm.ModeString(), perm.OwnerString()),
			Actor:    readers,
			Gains:    gains,
			Effect:   "copy encrypted SSH/TLS private key and crack its passphrase offline",
			Command:  fmt.Sprintf("chmod 600 %s; chown root:root %s   # restrict the key and rotate it", keyPath, keyPath),
			Exploit:  fmt.Sprintf("ssh2john %s > /tmp/k.hash && john /tmp/k.hash   # recover the passphrase offline, then: ssh -i %s <user>@localhost id", keyPath, keyPath),
			Sev:      probe.SevMedium,
		}, true
	}

	// Stray key: unknown login identity — enumerate local users and verify.
	if stray {
		return probe.Finding{
			Path:     keyPath,
			Evidence: fmt.Sprintf("unencrypted private key is readable by %s (%s %s); the account it authenticates as is unknown", readers, perm.ModeString(), perm.OwnerString()),
			Actor:    readers,
			Gains:    "any local account whose authorized_keys trusts this key",
			Effect:   "steal the unencrypted key and authenticate as whatever account trusts it",
			Command:  fmt.Sprintf("chmod 600 %s   # restrict the key, identify which account it belongs to, and rotate it", keyPath),
			Exploit:  fmt.Sprintf(sshKeyUserProbe, keyPath),
			Sev:      probe.SevHigh,
		}, true
	}

	// Known owner (home ~/.ssh key, or a non-host-key private key in /etc/ssh): targeted.
	sev := probe.SevHigh
	if owner == "root" {
		sev = probe.SevCritical
	}
	return probe.Finding{
		Path:     keyPath,
		Evidence: fmt.Sprintf("unencrypted private key is readable by %s (%s %s)", readers, perm.ModeString(), perm.OwnerString()),
		Actor:    readers,
		Gains:    owner,
		Effect:   "authenticate directly using the exposed unencrypted private key",
		Command:  fmt.Sprintf("chmod 600 %s   # restrict the key and rotate it", keyPath),
		Exploit:  fmt.Sprintf("cp %s /tmp/k && chmod 600 /tmp/k && ssh -i /tmp/k %s@localhost id   # logs in as %s with the exposed key", keyPath, owner, owner),
		Sev:      sev,
	}, true
}

// sshKeyUserProbe is a verification one-liner (%s = key path) that copies the key,
// enumerates every login-capable local user from /etc/passwd, and tries the key
// against each over SSH, printing the accounts it successfully authenticates as.
const sshKeyUserProbe = `cp %s /tmp/k && chmod 600 /tmp/k; for u in $(awk -F: '$7!~/(nologin|false|sync|halt|shutdown)$/{print $1}' /etc/passwd); do ssh -i /tmp/k -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 "$u@localhost" id 2>/dev/null && echo "[+] key authenticates as $u"; done   # enumerate local users and test which account this key unlocks`

// classifyPrivateKey detects PEM and OpenSSH private keys and reports whether
// the key body is passphrase-encrypted.
func classifyPrivateKey(content string) (isPrivateKey bool, encrypted bool) {
	if !strings.Contains(content, "PRIVATE KEY-----") {
		return false, false
	}
	if strings.Contains(content, "-----BEGIN ENCRYPTED PRIVATE KEY-----") ||
		strings.Contains(content, "Proc-Type: 4,ENCRYPTED") {
		return true, true
	}
	if strings.Contains(content, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		return true, isOpenSSHKeyEncrypted(content)
	}
	for _, hdr := range []string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN DSA PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----",
	} {
		if strings.Contains(content, hdr) {
			return true, false
		}
	}
	return false, false
}

// isOpenSSHKeyEncrypted inspects the binary header of an OpenSSH private key:
// "openssh-key-v1\x00" followed by a uint32-prefixed ciphername ("none" when
// unencrypted, e.g. "aes256-ctr" or "aes256-gcm@openssh.com" when encrypted).
func isOpenSSHKeyEncrypted(content string) bool {
	const begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
	const end = "-----END OPENSSH PRIVATE KEY-----"
	i := strings.Index(content, begin)
	if i == -1 {
		return false
	}
	body := content[i+len(begin):]
	if j := strings.Index(body, end); j != -1 {
		body = body[:j]
	}
	var b64 strings.Builder
	for _, r := range body {
		if r != '\n' && r != '\r' && r != ' ' && r != '\t' {
			b64.WriteRune(r)
		}
	}
	chunk := b64.String()
	if len(chunk) > 256 {
		chunk = chunk[:256]
	}
	// Align to 4-byte base64 boundary.
	chunk = chunk[:len(chunk)-(len(chunk)%4)]
	raw, err := base64.StdEncoding.DecodeString(chunk)
	if err != nil || len(raw) < 20 {
		return false
	}
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return false
	}
	rest := raw[len(magic):]
	if len(rest) < 4 {
		return false
	}
	n := int(binary.BigEndian.Uint32(rest[:4]))
	if n <= 0 || 4+n > len(rest) {
		return false
	}
	cipher := string(rest[4 : 4+n])
	return cipher != "none"
}

func scanSSHDConfig(t probe.Target) []probe.Finding {
	// sshd reads the config as a single stream, with each `Include` expanded in
	// place; a drop-in under sshd_config.d is read ONLY if an Include pulls it in.
	// Older sshd (< 7.3, e.g. OpenSSH 7.2 on Ubuntu 16.04) has no Include and never
	// reads the directory, so reading it unconditionally would flag a file sshd
	// ignores. Build the file list exactly as sshd would, honouring Include.
	paths := sshdConfigFiles(t)

	// In OpenSSH the first occurrence of a keyword wins, across the whole flattened
	// config. Walk the files in that order and act on the first active
	// PermitEmptyPasswords: report it only when it is "yes" - a later "yes" after an
	// earlier "no" is ignored by sshd, so it is not a finding.
	for _, p := range paths {
		content, _, ok := readBounded(t, p, maxConfigBytes)
		if !ok {
			continue
		}
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.EqualFold(fields[0], "PermitEmptyPasswords") {
				continue
			}
			if !strings.EqualFold(fields[1], "yes") {
				return nil // the first (winning) setting is not "yes"
			}
			// #11: this is a configuration (hardening) finding, not a confirmed
			// hole. It is exploitable only if some login-capable account also has an
			// empty password hash - which a low-privilege scan cannot read
			// (/etc/shadow) and must not claim. So: Medium, worded with the
			// dependency explicit; no account enumeration, no shadow check.
			return []probe.Finding{{
				Path:     p,
				Evidence: "sets 'PermitEmptyPasswords yes'",
				Actor:    "remote or local SSH client",
				Gains:    "login to any account that also has an empty password hash (if one exists)",
				Effect:   "permit passwordless SSH login; exploitable only where a login-capable account has an empty password - a hardening weakness, not a confirmed login",
				Command:  fmt.Sprintf("sed -i 's/^[[:space:]]*PermitEmptyPasswords.*/PermitEmptyPasswords no/I' %s && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }   # defender fix", p),
				Confirm:  fmt.Sprintf("grep -nEi '^[[:space:]]*PermitEmptyPasswords[[:space:]]+yes' %s", p),
				Sev:      probe.SevMedium,
			}}
		}
	}
	return nil
}

// sshdConfigFiles returns the sshd_config files sshd actually reads, in order,
// starting from /etc/ssh/sshd_config and expanding each active `Include` directive
// at its position. A drop-in is included only when an Include references it.
func sshdConfigFiles(t probe.Target) []string {
	return expandSSHDConfig(t, "/etc/ssh/sshd_config", map[string]bool{}, 0)
}

func expandSSHDConfig(t probe.Target, p string, seen map[string]bool, depth int) []string {
	if depth > 16 || seen[p] { // guard against Include cycles
		return nil
	}
	seen[p] = true
	content, _, ok := readBounded(t, p, maxConfigBytes)
	if !ok {
		return nil
	}
	var out []string
	selfEmitted := false
	emitSelf := func() {
		if !selfEmitted {
			out = append(out, p)
			selfEmitted = true
		}
	}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Include") {
			for _, pat := range fields[1:] {
				for _, m := range sshdGlob(t, pat) {
					out = append(out, expandSSHDConfig(t, m, seen, depth+1)...)
				}
			}
			continue
		}
		emitSelf() // first real directive fixes this file's position in the stream
	}
	emitSelf()
	return out
}

// sshdGlob resolves an Include pattern (relative patterns are taken against
// /etc/ssh, as sshd does) and returns the matching regular files in lexical order.
func sshdGlob(t probe.Target, pattern string) []string {
	if !strings.HasPrefix(pattern, "/") {
		pattern = path.Join("/etc/ssh", pattern)
	}
	dir, base := path.Split(pattern)
	dir = strings.TrimSuffix(dir, "/")
	var out []string
	for _, e := range t.Entries(dir) {
		if e.IsDir() {
			continue
		}
		if ok, _ := path.Match(base, e.Name()); ok {
			out = append(out, path.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}
