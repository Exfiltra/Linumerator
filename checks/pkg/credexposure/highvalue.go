package credexposure

import (
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// High-value credential artifacts that are usable as they are once read (gap
// item G-9). Readable artifacts are reported only when an account OTHER than the
// owner can actually read them (probe.Reach through readersOtherThan), so the
// default-safe 0600 layouts stay quiet and only a loosened or over-shared
// artifact fires. Trust files (.rhosts, hosts.equiv) are content findings whose
// severity depends on whether an r-services daemon is actually listening.

// scanHighValue collects the G-9 findings.
func scanHighValue(t probe.Target, homes []accountHome) []probe.Finding {
	var findings []probe.Finding
	findings = append(findings, scanKerberos(t)...)
	findings = append(findings, scanRhosts(t, homes)...)
	findings = append(findings, scanMountCreds(t)...)
	findings = append(findings, scanTTYAudit(t)...)
	findings = append(findings, scanMail(t)...)
	return findings
}

// hasPrefixBytes reports whether content starts with the given byte sequence.
func hasPrefixBytes(content string, b ...byte) bool {
	return len(content) >= len(b) && content[:len(b)] == string(b)
}

// ownerName names a file's owner, by uid when the account is not in the local files.
func ownerName(perm probe.Permission) string {
	if perm.Owner != "" {
		return perm.Owner
	}
	return "uid " + strconv.Itoa(perm.UID)
}

// scanKerberos reports readable Kerberos keytabs and FILE credential caches. A
// keytab holds long-term keys (impersonate its principals indefinitely; the host
// keytab also lets an attacker forge service tickets to this host); a ccache holds
// a live TGT (impersonate the cache's principal until it expires). Both are
// network (Kerberos) identities, not local root, so they are HIGH, not CRITICAL.
// KEYRING: and KCM: caches are not files and are not inspected.
func scanKerberos(t probe.Target) []probe.Finding {
	var findings []probe.Finding

	keytabs := []string{"/etc/krb5.keytab"}
	for _, e := range t.Entries("/etc") {
		if strings.HasSuffix(e.Name(), ".keytab") && e.Name() != "krb5.keytab" {
			keytabs = append(keytabs, path.Join("/etc", e.Name()))
		}
	}
	for _, kt := range keytabs {
		content, perm, ok := readBounded(t, kt, maxKeyBytes)
		if !ok {
			continue
		}
		// Keytab file format versions: 0x0501 and 0x0502. Anything else is not a
		// keytab, so a stray .keytab-named file is not misreported.
		if !hasPrefixBytes(content, 0x05, 0x02) && !hasPrefixBytes(content, 0x05, 0x01) {
			continue
		}
		readers, exposed := readersOtherThan(t, perm, ownerName(perm))
		if !exposed {
			continue
		}
		findings = append(findings, probe.Finding{
			Path:     kt,
			Evidence: fmt.Sprintf("Kerberos keytab is readable by %s (%s %s)", readers, perm.ModeString(), perm.OwnerString()),
			Actor:    readers,
			Gains:    "the Kerberos principals whose keys are in the keytab",
			Effect:   "extract long-term Kerberos keys and authenticate as the keytab's principals (a host keytab also allows forging service tickets to this host)",
			Command:  "restrict " + kt + " to 0600 (owner-only) and rotate the exposed keys",
			Exploit:  "klist -k " + kt + "   # lists the principals; then kinit -k -t " + kt + " <principal> authenticates as one with no password",
			Sev:      probe.SevHigh,
		})
	}

	// FILE credential caches: /tmp/krb5cc_<uid>[_rand] and /run/user/<uid>/krb5cc*.
	ccDirs := []string{"/tmp"}
	for _, e := range t.Entries("/run/user") {
		if e.IsDir() {
			ccDirs = append(ccDirs, path.Join("/run/user", e.Name()))
		}
	}
	for _, dir := range ccDirs {
		for _, e := range t.Entries(dir) {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "krb5cc") {
				continue
			}
			cc := path.Join(dir, e.Name())
			content, perm, ok := readBounded(t, cc, maxKeyBytes)
			if !ok {
				continue
			}
			// FILE ccache format versions 1-4: 0x0501..0x0504.
			if len(content) < 2 || content[0] != 0x05 || content[1] < 0x01 || content[1] > 0x04 {
				continue
			}
			owner := ownerName(perm)
			readers, exposed := readersOtherThan(t, perm, owner)
			if !exposed {
				continue
			}
			findings = append(findings, probe.Finding{
				Path:     cc,
				Evidence: fmt.Sprintf("Kerberos credential cache owned by %s is readable by %s (%s %s)", owner, readers, perm.ModeString(), perm.OwnerString()),
				Actor:    readers,
				Gains:    "the Kerberos principal in " + owner + "'s ticket cache",
				Effect:   "reuse another account's live Kerberos TGT without a password, until it expires",
				Command:  "restrict " + cc + " to 0600 and its owner",
				Exploit:  "KRB5CCNAME=FILE:" + cc + " klist   # shows the live TGT; export that KRB5CCNAME to authenticate as the principal with no password",
				Sev:      probe.SevHigh,
			})
		}
	}
	return findings
}

// rservicesListening reports whether rlogind (TCP 513) or rshd (TCP 514) is
// listening, from /proc/net/tcp and /proc/net/tcp6 (state 0A = LISTEN). Without
// one of them, an r-services trust file is never consulted.
func rservicesListening(t probe.Target) bool {
	for _, src := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := t.Read(src)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(data, "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "0A" {
				continue
			}
			i := strings.LastIndex(f[1], ":")
			if i < 0 {
				continue
			}
			port, err := strconv.ParseUint(f[1][i+1:], 16, 16)
			if err == nil && (port == 513 || port == 514) {
				return true
			}
		}
	}
	return false
}

// rhostsWildcard returns the first active line that trusts every host ("+" in the
// host field) or every user from a host ("+" in the user field). "+@netgroup" and
// "-..." (deny) entries are not wildcards.
func rhostsWildcard(content string) string {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if f[0] == "+" || (len(f) > 1 && f[1] == "+") {
			return line
		}
	}
	return ""
}

// scanRhosts reports wildcard trust in /etc/hosts.equiv and ~/.rhosts. glibc's
// ruserok ignores a trust file that is group- or world-writable, or (for
// .rhosts) owned by anyone but the user or root, (for hosts.equiv) by anyone but
// root; such a file is skipped because the daemon would not honour it. hosts.equiv
// never applies to root. The trust is only reachable when rlogind/rshd listens:
// then it is passwordless login as the account (CRITICAL for root, HIGH
// otherwise); with no listener it is an inert setting and reported LOW.
func scanRhosts(t probe.Target, homes []accountHome) []probe.Finding {
	type target struct {
		path   string
		victim string
		owners map[string]bool // accounts ruserok accepts as the file's owner
	}
	targets := []target{{"/etc/hosts.equiv", "any non-root local account", map[string]bool{"root": true}}}
	for _, h := range homes {
		targets = append(targets, target{path.Join(h.dir, ".rhosts"), h.user, map[string]bool{"root": true, h.user: true}})
	}
	listening := rservicesListening(t)

	var findings []probe.Finding
	for _, tg := range targets {
		content, perm, ok := readBounded(t, tg.path, maxConfigBytes)
		if !ok {
			continue
		}
		if perm.Mode&0o022 != 0 || !tg.owners[perm.Owner] {
			continue // ruserok refuses this file, so the trust is never applied
		}
		bad := rhostsWildcard(content)
		if bad == "" {
			continue
		}
		sev := probe.SevLow
		effect := "passwordless rlogin/rsh as " + tg.victim + " from any trusted host - inert while no rlogind/rshd is listening (none is)"
		if listening {
			sev = probe.SevHigh
			if tg.victim == "root" {
				sev = probe.SevCritical
			}
			effect = "passwordless rlogin/rsh as " + tg.victim + " from any host; rlogind/rshd is listening on this host"
		}
		findings = append(findings, probe.Finding{
			Path:     tg.path,
			Evidence: fmt.Sprintf("contains a wildcard trust entry %q (%s %s)", bad, perm.ModeString(), perm.OwnerString()),
			Actor:    "any remote host (r-services)",
			Gains:    tg.victim,
			Effect:   effect,
			Command:  "remove the '+' wildcard from " + tg.path + " (or delete the file); disable rlogin/rsh",
			Exploit:  "rlogin -l " + tg.victim + " <this-host>   # from any host: passwordless login as " + tg.victim + " via the '+' trust (or: rsh <this-host> -l " + tg.victim + " id)",
			Sev:      sev,
		})
	}
	return findings
}

// scanMountCreds reports a password embedded in mount options. /proc/mounts is
// readable by every local user. /etc/mtab is checked only when it is a real file
// (on current systems it is a symlink to /proc/self/mounts, i.e. the same table),
// with its readers computed from its mode. Note: current kernels omit the CIFS
// password from the displayed options, so this mostly catches userspace-written
// mtab copies and filesystems that do display it.
func scanMountCreds(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	seen := map[string]bool{}
	for _, src := range []string{"/proc/mounts", "/etc/mtab"} {
		if src == "/etc/mtab" && t.IsSymlink(src) {
			continue
		}
		content, perm, ok := readBounded(t, src, maxConfigBytes)
		if !ok {
			continue
		}
		readers := "any user on the system"
		if src != "/proc/mounts" {
			r, exposed := readersOtherThan(t, perm, "root")
			if !exposed {
				continue
			}
			readers = r
		}
		for _, raw := range strings.Split(content, "\n") {
			fields := strings.Fields(raw)
			if len(fields) < 4 {
				continue
			}
			m := reFstabPass.FindStringSubmatch(fields[3])
			if m == nil || isPlaceholder(m[1]) || seen[fields[0]+"\x00"+m[1]] {
				continue
			}
			seen[fields[0]+"\x00"+m[1]] = true
			findings = append(findings, probe.Finding{
				Path:     src,
				Evidence: fmt.Sprintf("exposes mount option password=%s for %s, readable by %s", m[1], fields[0], readers),
				Actor:    readers,
				Gains:    "network share / AD account credentials (" + fields[0] + ")",
				Effect:   "read the cleartext share password from the mount table",
				Command:  "remount with credentials=/etc/cifs-creds (0600 root:root) instead of password= in the mount options, and rotate it",
				Confirm:  fmt.Sprintf("grep -niE 'password=' %s", probe.ShellQuote(src)),
				Exploit:  fmt.Sprintf("grep -niE 'password=' %s   # prints the cleartext share credential for %s", probe.ShellQuote(src), fields[0]),
				Sev:      probe.SevHigh,
			})
		}
	}
	return findings
}

// ttyAuditMode inspects the active pam_tty_audit lines in /etc/pam.d. enabled is
// true when some active line enables auditing for someone; logPasswd is true when
// such a line also has log_passwd, without which echo-off input (passwords typed
// at prompts) is NOT recorded (kernel tty_audit_add_data drops canonical echo-off
// input unless AUDIT_TTY_LOG_PASSWD is set). Comments and disable-only lines
// enable nothing. pam_tty_audit applies the LAST enable=/disable= directive that
// matches the user, so an enable= list followed by disable=* enables nobody.
func ttyAuditMode(t probe.Target) (enabled, logPasswd bool) {
	for _, e := range t.Entries("/etc/pam.d") {
		if e.IsDir() {
			continue
		}
		c, err := t.Read(path.Join("/etc/pam.d", e.Name()))
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(c, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "pam_tty_audit") {
				continue
			}
			if !lineEnablesAudit(strings.Fields(line)) {
				continue // disable= only, no list, or every enable overridden by disable=*
			}
			enabled = true
			if strings.Contains(line, "log_passwd") {
				logPasswd = true
			}
		}
	}
	return enabled, logPasswd
}

// lineEnablesAudit reports whether a pam_tty_audit argument list enables auditing
// for at least some user: an enable= directive that no later disable=* overrides.
func lineEnablesAudit(fields []string) bool {
	lastDisableAll, lastEnable := -1, -1
	for i, f := range fields {
		switch {
		case f == "disable=*":
			lastDisableAll = i
		case strings.HasPrefix(f, "enable=") && len(f) > len("enable="):
			lastEnable = i
		}
	}
	return lastEnable > lastDisableAll
}

// scanTTYAudit reports a readable audit log while pam_tty_audit is enabled: the
// log then holds the audited users' TTY keystrokes, and with log_passwd also the
// passwords they type at prompts.
func scanTTYAudit(t probe.Target) []probe.Finding {
	enabled, logPasswd := ttyAuditMode(t)
	if !enabled {
		return nil
	}
	const logPath = "/var/log/audit/audit.log"
	perm, ok, err := t.StatFile(logPath)
	if !ok || err != nil {
		return nil
	}
	readers, exposed := readersOtherThan(t, perm, "root")
	if !exposed {
		return nil
	}
	sev := probe.SevMedium
	gains := "TTY keystrokes of audited users (commands as typed; not echo-off password input)"
	effect := "read audited users' recorded TTY keystrokes from the audit log"
	exploit := "aureport --tty   # replays audited users' typed commands from the audit log (not echo-off password input)"
	if logPasswd {
		sev = probe.SevHigh
		gains = "TTY keystrokes of audited users, including passwords typed at prompts (log_passwd)"
		effect = "read recorded TTY keystrokes - including passwords typed at su/sudo prompts - from the audit log"
		exploit = "aureport --tty   # replays captured TTY input, including passwords typed at su/sudo prompts (log_passwd)"
	}
	return []probe.Finding{{
		Path:     logPath,
		Evidence: fmt.Sprintf("is readable by %s (%s %s) while pam_tty_audit is enabled", readers, perm.ModeString(), perm.OwnerString()),
		Actor:    readers,
		Gains:    gains,
		Effect:   effect,
		Command:  "restrict the log (auditd.conf log_group = root; 0600) and review pam_tty_audit scope",
		Exploit:  exploit,
		Sev:      sev,
	}}
}

// groupHasLoginMember reports whether group has a member, other than owner, that
// can log in (Account.CanLogIn). Service accounts with a nologin/false shell are
// not counted: on stock Ubuntu and RHEL-family systems the mail account's primary
// GID is mail, which would otherwise make every 0660 owner:mail spool look
// readable by another user. A group missing from the local files may come from a
// directory service, so it counts as having a member (keep the finding). An
// account missing from the local passwd file is counted, for the same reason.
func groupHasLoginMember(t probe.Target, group, owner string) bool {
	if group == "" {
		return true
	}
	if _, ok := t.GroupByName(group); !ok {
		return true
	}
	for _, name := range t.GroupMembers(group) {
		if name == owner {
			continue
		}
		a, ok := t.AccountByName(name)
		if !ok || a.CanLogIn() {
			return true
		}
	}
	return false
}

// scanMail reports a user's mail spool readable by a different account. Mail often
// carries password-reset links, temporary credentials and tokens. /var/mail and
// /var/spool/mail are usually one directory through a symlink, so spool
// directories are deduplicated by their resolved path.
func scanMail(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	seenDir := map[string]bool{}
	for _, dir := range []string{"/var/mail", "/var/spool/mail"} {
		real, err := filepath.EvalSymlinks(t.Path(dir))
		if err != nil || seenDir[real] {
			continue
		}
		seenDir[real] = true
		for _, e := range t.Entries(dir) {
			if e.IsDir() {
				continue
			}
			spool := path.Join(dir, e.Name())
			perm, ok, err := t.StatFile(spool)
			if !ok || err != nil || perm.Size == 0 {
				continue // empty spools expose nothing
			}
			owner := perm.Owner
			if owner == "" {
				owner = e.Name()
			}
			if perm.Mode&0o004 == 0 && !groupHasLoginMember(t, perm.Group, owner) {
				// The stock layout is owner:mail 0660, and the group's only other
				// member is the mail service account (primary GID mail, nologin
				// shell), which no attacker logs in as. Not an exposure.
				continue
			}
			readers, exposed := readersOtherThan(t, perm, owner)
			if !exposed {
				continue
			}
			findings = append(findings, probe.Finding{
				Path:     spool,
				Evidence: fmt.Sprintf("%s's mail spool is readable by %s (%s %s)", owner, readers, perm.ModeString(), perm.OwnerString()),
				Actor:    readers,
				Gains:    owner + "'s mail (reset links, tokens, credentials)",
				Effect:   "read another user's mail for password-reset links and credentials",
				Command:  "chmod 0600 " + spool + "   # the stock layout is owner:mail 0660, safe only while group mail has no other login account",
				Exploit:  "cat " + probe.ShellQuote(spool) + "   # reads " + owner + "'s mail for password-reset links and tokens",
				Sev:      probe.SevMedium,
			})
		}
	}
	return findings
}
