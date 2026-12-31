package credexposure

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

var (
	reFstabPass     = regexp.MustCompile(`(?:^|,)(?:password|passwd)=([^,\s]+)`)
	reNetrcPass     = regexp.MustCompile(`(?i)\bpassword\s+([^\s]+)`)
	reIniPass       = regexp.MustCompile(`(?im)^\s*(?:password|pass)\s*=\s*['"]?([^'"\s#;]+)['"]?`)
	reAWSSecret     = regexp.MustCompile(`(?im)^\s*aws_secret_access_key\s*=\s*['"]?([^'"\s#;]+)['"]?`)
	reGitCredURL    = regexp.MustCompile(`https?://([^/\s:@]+):([^/\s@]+)@([^\s/]+)`)
	reDockerAuthB64 = regexp.MustCompile(`"auth"\s*:\s*"([A-Za-z0-9+/=]{8,})"`)
	reKubeSecret    = regexp.MustCompile(`(?m)^\s*(token|client-key-data|password)\s*:\s*['"]?([^'"\s#]+)['"]?`)
	reEnvAssignment = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$`)
	reTFStateSecret = regexp.MustCompile(`"(?:password|db_password|master_password|secret_key|aws_secret_access_key|private_key|api_key|auth_token|client_secret)"\s*:\s*"([^"]+)"`)
)

// userStoreSpec defines a credential store inside a user's home directory that
// must be mode 0600 (not readable by other local users). detect returns a snippet
// containing the recovered secret in CLEAR TEXT (this is an offensive scanner).
type userStoreSpec struct {
	relPath string
	label   string
	detect  func(content string) (detail string, ok bool)
}

var userStores = []userStoreSpec{
	{
		relPath: ".netrc",
		label:   ".netrc cleartext login password",
		detect: func(c string) (string, bool) {
			m := reNetrcPass.FindStringSubmatch(c)
			if m != nil && !isPlaceholder(m[1]) {
				return "password " + m[1], true
			}
			return "", false
		},
	},
	{
		relPath: ".pgpass",
		label:   "PostgreSQL .pgpass password",
		detect:  detectPgpass,
	},
	{
		relPath: ".pgpass.bak",
		label:   "PostgreSQL .pgpass backup password",
		detect:  detectPgpass,
	},
	{
		relPath: ".my.cnf",
		label:   "MySQL client .my.cnf password",
		detect: func(c string) (string, bool) {
			m := reIniPass.FindStringSubmatch(c)
			if m != nil && !isPlaceholder(m[1]) {
				return "password = " + m[1], true
			}
			return "", false
		},
	},
	{
		relPath: ".git-credentials",
		label:   "Git credential store token/password",
		detect: func(c string) (string, bool) {
			m := reGitCredURL.FindStringSubmatch(c)
			if m != nil && !isPlaceholder(m[2]) {
				return "https://" + m[1] + ":" + m[2] + "@" + m[3], true
			}
			return "", false
		},
	},
	{
		relPath: ".aws/credentials",
		label:   "AWS secret access key",
		detect: func(c string) (string, bool) {
			m := reAWSSecret.FindStringSubmatch(c)
			if m != nil && !isPlaceholder(m[1]) {
				return "aws_secret_access_key = " + m[1], true
			}
			return "", false
		},
	},
	{
		relPath: ".kube/config",
		label:   "Kubernetes kubeconfig credential",
		detect: func(c string) (string, bool) {
			m := reKubeSecret.FindStringSubmatch(c)
			if m != nil && !isPlaceholder(m[2]) {
				return m[1] + ": " + m[2], true
			}
			return "", false
		},
	},
	{
		relPath: ".docker/config.json",
		label:   "Docker registry Base64 auth token",
		detect: func(c string) (string, bool) {
			// Ignore configs that use external credsStore/credHelpers with empty auths.
			m := reDockerAuthB64.FindStringSubmatch(c)
			if m != nil && !isPlaceholder(m[1]) {
				return `"auth": "` + m[1] + `"`, true
			}
			return "", false
		},
	},
	// Developer / build / package credential files. Like the stores above, each is
	// expected to be private to its owner and is reported only when another local
	// account can read it (readersOtherThan). These hold directly-usable registry
	// tokens or repository passwords.
	{relPath: ".npmrc", label: "npm registry auth token", detect: detectNpmrc},
	{relPath: ".pypirc", label: "PyPI upload password", detect: detectPypirc},
	{relPath: ".gem/credentials", label: "RubyGems API key", detect: detectGemCredentials},
	{relPath: ".bundle/config", label: "Bundler inline repository credential", detect: detectBundleConfig},
	{relPath: ".m2/settings.xml", label: "Maven server password", detect: detectMavenSettings},
	{relPath: ".gradle/gradle.properties", label: "Gradle property credential", detect: detectGradleProps},
}

func detectPgpass(content string) (string, bool) {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// hostname:port:database:username:password
		parts := strings.SplitN(line, ":", 5)
		if len(parts) == 5 && !isPlaceholder(parts[4]) {
			return fmt.Sprintf("%s:%s:%s:%s:%s", parts[0], parts[1], parts[2], parts[3], parts[4]), true
		}
	}
	return "", false
}

func scanStores(t probe.Target, homes []accountHome) []probe.Finding {
	var findings []probe.Finding

	// 1. /etc/fstab CIFS/SMB/network mount inline password=...
	if content, perm, ok := readBounded(t, "/etc/fstab", maxConfigBytes); ok {
		if readers, exposed := readersOtherThan(t, perm, "root"); exposed {
			for idx, raw := range strings.Split(content, "\n") {
				line := strings.TrimSpace(raw)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) < 4 {
					continue
				}
				if m := reFstabPass.FindStringSubmatch(fields[3]); m != nil && !isPlaceholder(m[1]) {
					findings = append(findings, probe.Finding{
						Path:     "/etc/fstab",
						Evidence: fmt.Sprintf("is readable by %s (%s %s) and line %d embeds mount option password=%s for %s", readers, perm.ModeString(), perm.OwnerString(), idx+1, m[1], fields[0]),
						Actor:    readers,
						Gains:    "network share / AD account credentials (" + fields[0] + ")",
						Effect:   "read cleartext SMB/CIFS mount password directly from /etc/fstab",
						Command:  "move username/password to a 0600 root:root file and reference credentials=/etc/samba/creds in /etc/fstab, then rotate it",
						Exploit:  "grep -niE 'username|password|domain' /etc/fstab   # prints the cleartext share credential, usable against " + fields[0],
						Sev:      probe.SevHigh,
					})
					break
				}
			}
		}
	}

	// 2. /etc/mysql/debian.cnf readable by non-root.
	if content, perm, ok := readBounded(t, "/etc/mysql/debian.cnf", maxConfigBytes); ok {
		if readers, exposed := readersOtherThan(t, perm, "root"); exposed {
			if m := reIniPass.FindStringSubmatch(content); m != nil && !isPlaceholder(m[1]) {
				findings = append(findings, probe.Finding{
					Path:     "/etc/mysql/debian.cnf",
					Evidence: fmt.Sprintf("is readable by %s (%s %s) with debian-sys-maint password = %s", readers, perm.ModeString(), perm.OwnerString(), m[1]),
					Actor:    readers,
					Gains:    "MySQL database admin (debian-sys-maint)",
					Effect:   "authenticate as local MySQL administrative user",
					Command:  "chown root:root /etc/mysql/debian.cnf && chmod 600 /etc/mysql/debian.cnf, then rotate the password",
					Exploit:  "mysql --defaults-file=/etc/mysql/debian.cnf -e 'SELECT current_user()'   # logs in as the debian-sys-maint admin; full database control, and FILE/UDF code execution",
					Sev:      probe.SevHigh,
				})
			}
		}
	}

	// 3. Per-user credential stores readable by other local users.
	for _, h := range homes {
		for _, spec := range userStores {
			full := path.Join(h.dir, spec.relPath)
			content, perm, ok := readBounded(t, full, maxConfigBytes)
			if !ok {
				continue
			}
			owner := h.user
			if owner == "" {
				owner = perm.Owner
			}
			if owner == "" {
				owner = "root"
			}
			readers, exposed := readersOtherThan(t, perm, owner)
			if !exposed {
				continue
			}
			detail, hasSecret := spec.detect(content)
			if !hasSecret {
				continue
			}
			sev := probe.SevHigh
			if owner == "root" {
				sev = probe.SevCritical
			}
			findings = append(findings, probe.Finding{
				Path:     full,
				Evidence: fmt.Sprintf("is readable by %s (%s %s) and contains %s (%s)", readers, perm.ModeString(), perm.OwnerString(), spec.label, detail),
				Actor:    readers,
				Gains:    owner + " (" + spec.label + ")",
				Effect:   "steal cleartext credentials from an over-permissive credential store",
				Command:  fmt.Sprintf("chmod 600 %s && chown %s:%s %s, then rotate the exposed credential", full, owner, owner, full),
				Exploit:  fmt.Sprintf("cat %s   # dumps the cleartext %s", probe.ShellQuote(full), spec.label),
				Sev:      sev,
			})
		}
	}

	return findings
}

func scanAppConfigs(t probe.Target) []probe.Finding {
	var findings []probe.Finding

	// 1. Systemd unit files & drop-ins with inline Environment= secrets (world-readable 0644 by default).
	unitDirs := []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	for _, dir := range unitDirs {
		for _, e := range t.Entries(dir) {
			full := path.Join(dir, e.Name())
			if e.IsDir() && strings.HasSuffix(e.Name(), ".service.d") {
				for _, sub := range t.Entries(full) {
					if !sub.IsDir() && strings.HasSuffix(sub.Name(), ".conf") {
						if f, ok := inspectSystemdEnvSecret(t, path.Join(full, sub.Name())); ok {
							findings = append(findings, f)
						}
					}
				}
				continue
			}
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".service") {
				if f, ok := inspectSystemdEnvSecret(t, full); ok {
					findings = append(findings, f)
				}
			}
		}
	}

	// 2. Over-permissive .env, .git/config, terraform.tfstate, and web/CMS/app config
	//    files in the usual webroots. Home public_html/public_www are included because
	//    user-served webroots (Traverxec) hold the same credential-bearing configs.
	roots := []string{"/opt", "/srv", "/var/www", "/usr/share/nginx"}
	for _, e := range t.Entries("/home") {
		if e.IsDir() {
			roots = append(roots,
				path.Join("/home", e.Name(), "public_html"),
				path.Join("/home", e.Name(), "public_www"))
		}
	}
	for _, dir := range roots {
		walkAppSecrets(t, dir, 0, maxWebWalkDepth, &findings)
	}

	return findings
}

// maxWebWalkDepth bounds the webroot walk. CMS layouts place credential files a few
// levels down (e.g. Bludit bl-content/databases/users.php), so it is deeper than the
// old depth-3 .env scan, while node_modules/vendor/.venv are still skipped.
const maxWebWalkDepth = 6

func inspectSystemdEnvSecret(t probe.Target, unitPath string) (probe.Finding, bool) {
	content, perm, ok := readBounded(t, unitPath, maxConfigBytes)
	if !ok {
		return probe.Finding{}, false
	}
	readers, exposed := readersOtherThan(t, perm, "root")
	if !exposed {
		return probe.Finding{}, false
	}

	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if !strings.HasPrefix(line, "Environment=") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "Environment="))
		for _, pair := range splitSystemdEnvAssignments(rest) {
			eq := strings.IndexByte(pair, '=')
			if eq <= 0 {
				continue
			}
			key := strings.TrimSpace(pair[:eq])
			val := strings.TrimSpace(pair[eq+1:])
			if isSecretPair(key, val) {
				return probe.Finding{
					Path:     unitPath,
					Evidence: fmt.Sprintf("is readable by %s (%s %s) and embeds inline Environment=%s=%s", readers, perm.ModeString(), perm.OwnerString(), key, val),
					Actor:    readers,
					Gains:    "service secret (" + key + ")",
					Effect:   "read inline service secret from a world-readable systemd unit via 'systemctl cat'",
					Command:  fmt.Sprintf("move %s into a 0600 EnvironmentFile=/etc/default/<svc> (or systemd LoadCredential=) and remove inline Environment= from %s, then rotate it", key, unitPath),
					Exploit:  fmt.Sprintf("grep -nE '^Environment=' %s   # prints the inline %s secret", probe.ShellQuote(unitPath), key),
					Sev:      probe.SevHigh,
				}, true
			}
		}
	}
	return probe.Finding{}, false
}

// splitSystemdEnvAssignments splits systemd Environment="A=1" "B=2" or A=1 B=2 clauses.
func splitSystemdEnvAssignments(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isSecretVarName(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	// Avoid false positives on feature toggles like PASSWORD_AUTH, TOKEN_TTL, SECRET_LEN.
	for _, safeSuffix := range []string{"_FILE", "_PATH", "_DIR", "_URL", "_HOST", "_PORT", "_USER", "_USERNAME", "_NAME", "_ENABLED", "_DISABLED", "_TTL", "_TIMEOUT", "_EXPIRY", "_LEN", "_LENGTH", "_ALGO", "_HEADER"} {
		if strings.HasSuffix(u, safeSuffix) {
			return false
		}
	}
	for _, kw := range []string{"PASSWD", "PASSWORD", "DB_PASS", "MYSQL_PWD", "PGPASSWORD", "SSHPASS", "SECRET", "API_KEY", "APIKEY", "PRIVATE_KEY", "ACCESS_KEY", "AUTH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "VAULT_TOKEN", "SLACK_TOKEN"} {
		if strings.Contains(u, kw) {
			return true
		}
	}
	return strings.HasSuffix(u, "_TOKEN")
}

func walkAppSecrets(t probe.Target, dir string, depth, maxDepth int, findings *[]probe.Finding) {
	if depth > maxDepth {
		return
	}
	for _, e := range t.Entries(dir) {
		full := path.Join(dir, e.Name())
		name := e.Name()
		if e.IsDir() {
			if name == "node_modules" || name == "vendor" || name == ".venv" || name == "venv" {
				continue
			}
			if name == ".git" {
				inspectGitConfig(t, path.Join(full, "config"), findings)
				continue
			}
			walkAppSecrets(t, full, depth+1, maxDepth, findings)
			continue
		}

		low := strings.ToLower(name)
		switch {
		case isDotEnvFile(low):
			inspectDotEnv(t, full, findings)
		case low == "terraform.tfstate" || low == "terraform.tfstate.backup":
			inspectTFState(t, full, findings)
		default:
			inspectAppConfig(t, full, path.Base(dir), findings)
		}
	}
}

func isDotEnvFile(low string) bool {
	if low == ".env" {
		return true
	}
	if !strings.HasPrefix(low, ".env.") {
		return false
	}
	for _, tmpl := range []string{".example", ".sample", ".template", ".dist", ".defaults", ".schema"} {
		if strings.HasSuffix(low, tmpl) {
			return false
		}
	}
	return true
}

func inspectDotEnv(t probe.Target, filePath string, findings *[]probe.Finding) {
	content, perm, ok := readBounded(t, filePath, maxConfigBytes)
	if !ok {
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

	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := reEnvAssignment.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := m[1]
		val := strings.TrimSpace(m[2])
		if idx := strings.Index(val, " #"); idx != -1 {
			val = val[:idx]
		}
		if isSecretPair(key, val) {
			*findings = append(*findings, probe.Finding{
				Path:     filePath,
				Evidence: fmt.Sprintf("is readable by %s (%s %s) and exposes %s=%s", readers, perm.ModeString(), perm.OwnerString(), key, val),
				Actor:    readers,
				Gains:    "application secret (" + key + ")",
				Effect:   "read database/API credentials from an over-permissive .env file",
				Command:  fmt.Sprintf("chmod 600 %s to restrict the .env to its service owner, then rotate %s", filePath, key),
				Exploit:  fmt.Sprintf("cat %s   # prints %s and any other secrets in the .env", probe.ShellQuote(filePath), key),
				Sev:      probe.SevHigh,
			})
			return
		}
	}
}

func inspectTFState(t probe.Target, filePath string, findings *[]probe.Finding) {
	content, perm, ok := readBounded(t, filePath, maxHistoryBytes)
	if !ok {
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
	m := reTFStateSecret.FindStringSubmatch(content)
	if m == nil || isPlaceholder(m[1]) {
		return
	}
	*findings = append(*findings, probe.Finding{
		Path:     filePath,
		Evidence: fmt.Sprintf("is readable by %s (%s %s) and contains plaintext infrastructure secret %s", readers, perm.ModeString(), perm.OwnerString(), m[1]),
		Actor:    readers,
		Gains:    "cloud / database infrastructure credentials",
		Effect:   "extract plaintext cloud and database credentials from local Terraform state",
		Command:  fmt.Sprintf("move %s to an encrypted remote backend (restrict it 0600 meanwhile) and rotate the secrets", filePath),
		Exploit:  fmt.Sprintf("grep -iaoE '(password|secret|access_key|token)\"?[: ]+\"?[^\",]+' %s   # prints the plaintext cloud/database secrets", probe.ShellQuote(filePath)),
		Sev:      probe.SevHigh,
	})
}

func inspectGitConfig(t probe.Target, cfgPath string, findings *[]probe.Finding) {
	content, perm, ok := readBounded(t, cfgPath, maxConfigBytes)
	if !ok {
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
	m := reGitCredURL.FindStringSubmatch(content)
	if m == nil || isPlaceholder(m[2]) {
		return
	}
	*findings = append(*findings, probe.Finding{
		Path:     cfgPath,
		Evidence: fmt.Sprintf("is readable by %s (%s %s) and embeds remote URL https://%s:%s@%s", readers, perm.ModeString(), perm.OwnerString(), m[1], m[2], m[3]),
		Actor:    readers,
		Gains:    "Git repository access token (" + m[1] + "@" + m[3] + ")",
		Effect:   "steal embedded Git personal access token or password from repository config",
		Command:  fmt.Sprintf("remove the credential from %s (use a credential helper), restrict it 0600, and revoke the token", cfgPath),
		Exploit:  fmt.Sprintf("git -C %s ls-remote origin   # authenticates to %s with the embedded token", probe.ShellQuote(path.Dir(path.Dir(cfgPath))), m[3]),
		Sev:      probe.SevHigh,
	})
}
