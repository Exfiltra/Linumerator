package credexposure

import (
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

// This file adds the web/CMS/application and service-daemon credential files that
// walkAppSecrets (stores.go) did not cover: it previously recognised only .env*,
// terraform.tfstate* and .git/config. Every finding here follows the same T-17
// model as .env: a file is reported only when it holds a non-empty credential in a
// recognised key AND an account other than its owner/service can actually read it
// (readersOtherThan -> probe.Reach, so a 0600/0640-to-service layout stays quiet).
//
// Cleartext passwords are reported HIGH (the service's own DB/API secret, directly
// usable and frequently reused for an OS account - that reuse is the real escalation
// but cannot be confirmed by the scanner, so it is not claimed). Password *hashes*
// (.htpasswd, Bludit, CuteNews) are reported MEDIUM: they are not directly usable and
// must be cracked, and they are application hashes, not the OS shadow store.

var (
	rePHPDefine  = regexp.MustCompile(`(?i)define\s*\(\s*['"]([A-Za-z0-9_]+)['"]\s*,\s*['"]([^'"]*)['"]`)
	rePHPAssign  = regexp.MustCompile(`\$([A-Za-z0-9_]+)\s*=\s*['"]([^'"]*)['"]`)
	rePHPArrow   = regexp.MustCompile(`['"]([A-Za-z0-9_]+)['"]\s*=>\s*['"]([^'"]*)['"]`)
	reRubyKey    = regexp.MustCompile(`([A-Za-z0-9_]+)['"]?\s*\]?\s*=\s*['"]([^'"]*)['"]`)
	reColonKV    = regexp.MustCompile(`['"]?([A-Za-z0-9_.\-]+)['"]?\s*:\s*(.+)$`)
	reEqualsKV   = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z0-9_.\-]+)\s*=\s*(.+)$`)
	reJSONKV     = regexp.MustCompile(`"([A-Za-z0-9_]+)"\s*:\s*"([^"]*)"`)
	rePyDictKV   = regexp.MustCompile(`['"]([A-Za-z0-9_]+)['"]\s*:\s*['"]([^'"]*)['"]`)
	rePyAssign   = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['"]([^'"]*)['"]`)
	reXMLPass    = regexp.MustCompile(`(?is)<password>\s*([^<]*?)\s*</password>`)
	reNpmToken   = regexp.MustCompile(`(?im)^\s*(?:[^=\s]*:)?(_authToken|_auth|_password)\s*=\s*(.+)$`)
	reComposeEnv = regexp.MustCompile(`^\s*-\s*([A-Za-z0-9_]+)\s*=\s*(.+)$`)
	// Hash shapes: Apache/htpasswd (apr1/bcrypt/MD5crypt/SHA/SSHA/DES), Bludit SHA-1.
	reHtpasswd = regexp.MustCompile(`^([^:\s]+):(\$(?:apr1|1|5|6|2[aby])\$[^\s:]+|\{S?SHA\}[A-Za-z0-9+/=]+|[./0-9A-Za-z]{13})$`)
	reHexHash  = regexp.MustCompile(`\b([a-f0-9]{40}|[a-f0-9]{64})\b`)
)

// credResult is one secret recovered from an application config file.
type credResult struct {
	key      string
	value    string // cleartext secret, or the hash when isHash
	isHash   bool
	hashKind string
}

var (
	nonSecretKeyPrefixes = []string{
		"forgot_", "reset_", "change_", "confirm_",
		"min_", "max_", "allow_", "enable_", "require_",
	}
	nonSecretKeySuffixes = []string{
		"_reset", "_forgot", "_recovery",
		"_validator", "_validators", "_hasher", "_hashers",
		"_label", "_text", "_msg", "_message", "_hint", "_prompt", "_placeholder",
		"_route", "_uri", "_endpoint", "_page", "_view", "_template",
		"_regex", "_pattern", "_policy", "_age", "_history", "_count", "_attempts",
	}
)

// isPasswordKey reports whether a config key names a password/secret. It rejects
// non-secret UI, route, policy and validator keys before extending the
// systemd/.env isSecretVarName with the short password key names that web and
// framework configs use ($password, pass, db_pass, ...).
func isPasswordKey(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	for _, p := range nonSecretKeyPrefixes {
		if strings.HasPrefix(l, p) {
			return false
		}
	}
	for _, s := range nonSecretKeySuffixes {
		if strings.HasSuffix(l, s) {
			return false
		}
	}
	if isSecretVarName(name) {
		return true
	}
	switch l {
	case "pass", "passwd", "pwd", "passphrase", "dbpass", "db_pass", "dbpasswd", "secret":
		return true
	}
	return strings.HasSuffix(l, "password") || strings.HasSuffix(l, "_passwd") ||
		strings.HasSuffix(l, "_pass") || strings.HasSuffix(l, "_pwd")
}

// cleanVal strips surrounding quotes, trailing inline comments and whitespace from
// a recovered value (properties/YAML/shell carry these).
func cleanVal(v string) string {
	v = strings.TrimSpace(v)
	// strip a trailing inline comment (" # ..." or " ; ...") on unquoted values
	if !strings.HasPrefix(v, `"`) && !strings.HasPrefix(v, `'`) {
		for _, c := range []string{" #", "\t#", " ;", "\t;"} {
			if i := strings.Index(v, c); i >= 0 {
				v = v[:i]
			}
		}
	}
	v = strings.TrimSpace(v)
	v = strings.Trim(v, `"'`)
	return strings.TrimSpace(v)
}

// firstKVSecret scans content line by line with the given key/value regex and
// returns the first password-keyed, non-placeholder pair.
func firstKVSecret(content string, re *regexp.Regexp) (credResult, bool) {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		val := cleanVal(m[2])
		if isPasswordPair(m[1], val) {
			return credResult{key: m[1], value: val}, true
		}
	}
	return credResult{}, false
}

// firstAllSecret scans the WHOLE content (not line-bounded) with a regex that may
// match several pairs, returning the first password-keyed, non-placeholder one.
// Used for PHP define()/array forms that can share a line.
func firstAllSecret(content string, res ...*regexp.Regexp) (credResult, bool) {
	for _, re := range res {
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			val := cleanVal(m[2])
			if isPasswordPair(m[1], val) {
				return credResult{key: m[1], value: val}, true
			}
		}
	}
	return credResult{}, false
}

// isRecognisedAppConfig reports whether (basename, parent) matches one of the
// application config filenames or layouts handled by detectAppConfig. Checking
// this before reading avoids opening unrelated files during the webroot walk.
// Both arguments must already be lowercased.
func isRecognisedAppConfig(low, parent string) bool {
	switch {
	case low == "wp-config.php" || low == "configuration.php" || low == "config.php" ||
		low == "settings.php" || strings.HasSuffix(low, ".inc.php"):
		return true
	case low == "settings.py":
		return true
	case low == "gitlab.rb":
		return true
	case low == "database.yml" || low == "database.yaml" ||
		low == "application.yml" || low == "application.yaml":
		return true
	case low == "application.properties":
		return true
	case low == "config.json":
		return true
	case low == ".htpasswd":
		return true
	case low == "users.php" && strings.Contains(parent, "databases"):
		return true
	case low == "lines" && strings.Contains(parent, "users"):
		return true
	case strings.HasPrefix(low, "docker-compose") && (strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml")):
		return true
	case low == "entrypoint.sh" || low == "docker-entrypoint.sh":
		return true
	}
	return false
}

// detectAppConfig returns the secret for a recognised application config file, or
// ok=false. parent is the directory the file sits in (for CMS layouts that are
// identified by their path, e.g. Bludit bl-content/databases/users.php).
func detectAppConfig(low, parent, content string) (credResult, bool) {
	switch {
	case low == "wp-config.php" || low == "configuration.php" || low == "config.php" ||
		low == "settings.php" || strings.HasSuffix(low, ".inc.php"):
		return firstAllSecret(content, rePHPDefine, rePHPAssign, rePHPArrow)
	case low == "settings.py":
		// Django DATABASES {'PASSWORD': '...'} and top-level KEY = '...'.
		return firstAllSecret(content, rePyDictKV, rePyAssign)
	case low == "gitlab.rb":
		return firstAllSecret(content, reRubyKey)
	case low == "database.yml" || low == "database.yaml" ||
		low == "application.yml" || low == "application.yaml":
		return firstKVSecret(content, reColonKV)
	case low == "application.properties":
		return firstKVSecret(content, reEqualsKV)
	case low == "config.json":
		return firstAllSecret(content, reJSONKV)
	case low == ".htpasswd":
		return detectHtpasswd(content)
	case low == "users.php" && strings.Contains(parent, "databases"):
		return detectBludit(content)
	case low == "lines" && strings.Contains(parent, "users"):
		return detectCuteNews(content)
	case strings.HasPrefix(low, "docker-compose") && (strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml")):
		return detectCompose(content)
	case low == "entrypoint.sh" || low == "docker-entrypoint.sh":
		return firstKVSecret(content, reEqualsKV)
	}
	return credResult{}, false
}

// detectHtpasswd returns the first user:hash line whose hash is a recognised
// Apache crypt/MD5/bcrypt/SHA form. The hash is crackable, so it is a hash finding.
func detectHtpasswd(content string) (credResult, bool) {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := reHtpasswd.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		kind := "crypt"
		switch {
		case strings.HasPrefix(m[2], "$apr1$"):
			kind = "Apache MD5 (apr1)"
		case strings.HasPrefix(m[2], "$2"):
			kind = "bcrypt"
		case strings.HasPrefix(m[2], "$6$"):
			kind = "SHA-512 crypt"
		case strings.HasPrefix(m[2], "$5$"):
			kind = "SHA-256 crypt"
		case strings.HasPrefix(m[2], "$1$"):
			kind = "MD5 crypt"
		case strings.HasPrefix(m[2], "{"):
			kind = "SHA"
		}
		return credResult{key: m[1], value: m[1] + ":" + m[2], isHash: true, hashKind: kind}, true
	}
	return credResult{}, false
}

// detectBludit returns the SHA-1 password hash from a Bludit users.php flat-file DB
// (JSON embedded after a "<?php die(); ?>" guard: {"admin":{"password":"<sha1>", ...}}).
func detectBludit(content string) (credResult, bool) {
	// Require the Bludit "password"+"salt" JSON shape to avoid matching arbitrary PHP.
	if !strings.Contains(content, `"password"`) || !strings.Contains(content, `"salt"`) {
		return credResult{}, false
	}
	for _, m := range reJSONKV.FindAllStringSubmatch(content, -1) {
		if strings.EqualFold(m[1], "password") && reHexHash.MatchString(m[2]) {
			return credResult{key: "password", value: m[2], isHash: true, hashKind: "SHA-1 + salt"}, true
		}
	}
	return credResult{}, false
}

// detectCuteNews returns a hash from a CuteNews cdata/users/lines flat-file DB: each
// line is base64 of a PHP-serialised user array carrying an SHA-256 password hash.
func detectCuteNews(content string) (credResult, bool) {
	for _, tok := range strings.Fields(content) {
		if len(tok) < 16 {
			continue
		}
		dec, err := base64.StdEncoding.DecodeString(tok)
		if err != nil {
			continue
		}
		if m := reHexHash.FindStringSubmatch(string(dec)); m != nil {
			return credResult{key: "password", value: m[1], isHash: true, hashKind: "SHA-256"}, true
		}
	}
	return credResult{}, false
}

// detectCompose returns a *_PASSWORD style secret from a docker-compose file,
// covering both the "KEY: value" mapping and the "- KEY=value" list form of the
// environment: block.
func detectCompose(content string) (credResult, bool) {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := reComposeEnv.FindStringSubmatch(line); m != nil {
			val := cleanVal(m[2])
			if isPasswordPair(m[1], val) {
				return credResult{key: m[1], value: val}, true
			}
			continue
		}
		if m := reColonKV.FindStringSubmatch(line); m != nil {
			val := cleanVal(m[2])
			if isPasswordPair(m[1], val) {
				return credResult{key: m[1], value: val}, true
			}
		}
	}
	return credResult{}, false
}

// inspectAppConfig reports a recognised application config file when a non-owner can
// read it and it holds a usable credential.
func inspectAppConfig(t probe.Target, filePath, parent string, findings *[]probe.Finding) {
	low := strings.ToLower(path.Base(filePath))
	lowParent := strings.ToLower(parent)
	if !isRecognisedAppConfig(low, lowParent) {
		return
	}
	content, perm, ok := readBounded(t, filePath, maxConfigBytes)
	if !ok {
		return
	}
	res, found := detectAppConfig(low, lowParent, content)
	if !found {
		return
	}
	owner := perm.Owner
	if owner == "" {
		owner = "root"
	}
	readers, exposed := readersOtherThan(t, perm, owner)
	if !exposed {
		return
	}

	if res.isHash {
		*findings = append(*findings, probe.Finding{
			Path:     filePath,
			Evidence: fmt.Sprintf("is readable by %s (%s %s) and exposes a crackable %s password hash for '%s'", readers, perm.ModeString(), perm.OwnerString(), res.hashKind, res.key),
			Actor:    readers,
			Gains:    "the '" + res.key + "' application account (after cracking the hash offline)",
			Effect:   "read an application password hash from a flat-file user database and crack it offline",
			Command:  fmt.Sprintf("chmod 640 %s (owner the service account) and rotate the credential", filePath),
			Exploit:  fmt.Sprintf("grep -nE %s %s   # read the %s hash, then crack it offline with john/hashcat", probe.ShellQuote(res.key), probe.ShellQuote(filePath), res.hashKind),
			Sev:      probe.SevMedium,
		})
		return
	}
	*findings = append(*findings, probe.Finding{
		Path:     filePath,
		Evidence: fmt.Sprintf("is readable by %s (%s %s) and exposes %s=%s", readers, perm.ModeString(), perm.OwnerString(), res.key, res.value),
		Actor:    readers,
		Gains:    "the application/database credentials in this config (" + res.key + ")",
		Effect:   "read a cleartext database/service password from a world-readable application config",
		Command:  fmt.Sprintf("chmod 640 %s (owner the service account) and rotate %s", filePath, res.key),
		Exploit:  fmt.Sprintf("grep -nE %s %s   # prints the cleartext %s", probe.ShellQuote(res.key), probe.ShellQuote(filePath), res.key),
		Sev:      probe.SevHigh,
	})
}

var (
	reGemKey = regexp.MustCompile(`(?im)^\s*:?(\w*(?:api_key|token|password)\w*)\s*:\s*(\S+)`)
	reBundle = regexp.MustCompile(`(?im)^\s*BUNDLE_\S+\s*:\s*["']?([^"'\s]+:[^"'\s]+)["']?`)
)

// detectNpmrc returns the npm auth token/password from ~/.npmrc.
func detectNpmrc(c string) (string, bool) {
	m := reNpmToken.FindStringSubmatch(c)
	if m == nil {
		return "", false
	}
	v := cleanVal(m[2])
	if isPlaceholder(v) {
		return "", false
	}
	return m[1] + " = " + v, true
}

// detectPypirc returns the cleartext upload password from ~/.pypirc.
func detectPypirc(c string) (string, bool) {
	m := reIniPass.FindStringSubmatch(c)
	if m == nil || isPlaceholder(m[1]) {
		return "", false
	}
	return "password = " + m[1], true
}

// detectGemCredentials returns the RubyGems API key from ~/.gem/credentials.
func detectGemCredentials(c string) (string, bool) {
	m := reGemKey.FindStringSubmatch(c)
	if m == nil {
		return "", false
	}
	v := cleanVal(m[2])
	if isPlaceholder(v) {
		return "", false
	}
	return m[1] + ": " + v, true
}

// detectBundleConfig returns the inline "user:password" credential from
// ~/.bundle/config (BUNDLE_<HOST>: "user:pass").
func detectBundleConfig(c string) (string, bool) {
	m := reBundle.FindStringSubmatch(c)
	if m == nil {
		return "", false
	}
	v := cleanVal(m[1])
	if isPlaceholder(v) {
		return "", false
	}
	return v, true
}

// detectMavenSettings returns the cleartext <password> from ~/.m2/settings.xml. A
// Maven-encrypted password is written as {base64} and is rejected by isPlaceholder.
func detectMavenSettings(c string) (string, bool) {
	for _, m := range reXMLPass.FindAllStringSubmatch(c, -1) {
		v := cleanVal(m[1])
		if !isPlaceholder(v) {
			return "<password>" + v + "</password>", true
		}
	}
	return "", false
}

// detectGradleProps returns a password-keyed value from ~/.gradle/gradle.properties.
func detectGradleProps(c string) (string, bool) {
	res, ok := firstKVSecret(c, reEqualsKV)
	if !ok {
		return "", false
	}
	return res.key + " = " + res.value, true
}

// serviceConfigSpec is a fixed-path daemon config whose named key holds a cleartext
// password. These default to a root-only mode; they are reported only when they have
// been loosened so a non-root account can read them.
type serviceConfigSpec struct {
	path  string
	keys  []string
	label string
	re    *regexp.Regexp // key/value line regex (equals- or colon-separated)
}

var serviceConfigs = []serviceConfigSpec{
	{"/etc/zabbix/zabbix_server.conf", []string{"DBPassword"}, "Zabbix server database password", reEqualsKV},
	{"/etc/amportal.conf", []string{"AMPDBPASS", "AMPMGRPASS"}, "FreePBX/Asterisk portal password", reEqualsKV},
	{"/etc/asterisk/manager.conf", []string{"secret"}, "Asterisk Manager Interface secret", reEqualsKV},
	{"/etc/zm/zm.conf", []string{"ZM_DB_PASS"}, "ZoneMinder database password", reEqualsKV},
}

// scanServiceConfigs reports the service/appliance configs in serviceConfigs when a
// non-root account can read them and the named key holds a non-placeholder value.
func scanServiceConfigs(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	for _, spec := range serviceConfigs {
		content, perm, ok := readBounded(t, spec.path, maxConfigBytes)
		if !ok {
			continue
		}
		readers, exposed := readersOtherThan(t, perm, "root")
		if !exposed {
			continue
		}
		key, val, found := matchServiceKey(content, spec)
		if !found {
			continue
		}
		findings = append(findings, probe.Finding{
			Path:     spec.path,
			Evidence: fmt.Sprintf("is readable by %s (%s %s) and sets %s=%s", readers, perm.ModeString(), perm.OwnerString(), key, val),
			Actor:    readers,
			Gains:    spec.label + " (" + key + ")",
			Effect:   "read a cleartext service/database password from a world-readable daemon config",
			Command:  fmt.Sprintf("chmod 600 %s (owner root) and rotate %s", spec.path, key),
			Exploit:  fmt.Sprintf("grep -nE %s %s   # prints the cleartext %s", probe.ShellQuote(key), probe.ShellQuote(spec.path), key),
			Sev:      probe.SevHigh,
		})
	}
	return findings
}

func matchServiceKey(content string, spec serviceConfigSpec) (string, string, bool) {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		m := spec.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, k := range spec.keys {
			if strings.EqualFold(m[1], k) {
				val := cleanVal(m[2])
				if !isPlaceholder(val) {
					return k, val, true
				}
			}
		}
	}
	return "", "", false
}
