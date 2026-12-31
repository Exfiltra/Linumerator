package credexposure

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

// historyFiles lists the interactive shell and database/REPL history files
// inspected inside each discovered home directory.
var historyFiles = []string{
	".bash_history",
	".zsh_history",
	".ash_history",
	".sh_history",
	".ksh_history",
	".mysql_history",
	".psql_history",
	".rediscli_history",
	".python_history",
}

// historyRule matches one high-confidence credential pattern inside a command
// or REPL history line and renders a snippet that includes the recovered secret
// in CLEAR TEXT. This is an offensive scanner: the finding shows the real value so
// an operator can use or verify it. The generated report therefore contains live
// credentials and must be handled as sensitive (see the package doc comment).
type historyRule struct {
	kind   string
	re     *regexp.Regexp
	valIdx int // submatch index holding the secret value to validate against isPlaceholder (0 = pre-validated token format)
	render func(m []string) string
}

var historyRules = []historyRule{
	{
		// echo 'S3cr3t!' | sudo -S ...
		kind:   "sudo password piped via stdin",
		re:     regexp.MustCompile(`(?i)\b(?:echo|printf)\s+['"]?([^'"|\s]+)['"]?\s*\|\s*sudo\b[^\n]*\s-S\b`),
		valIdx: 1,
		render: func(m []string) string { return "echo " + m[1] + " | sudo -S" },
	},
	{
		// sshpass -p Secret ssh ...
		kind:   "sshpass inline password",
		re:     regexp.MustCompile(`\bsshpass\s+-p\s*['"]?([^'"\s]+)['"]?`),
		valIdx: 1,
		render: func(m []string) string { return "sshpass -p " + m[1] },
	},
	{
		// mysql -u root -pSecret (note: bare "-p" or "-p -h" has no inline secret and does not match)
		kind:   "MySQL CLI inline password",
		re:     regexp.MustCompile(`\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^\n]*?\s(?:-p([^\s'"-]+)|--password(?:=|\s+)['"]?([^'"\s]+)['"]?)`),
		valIdx: -1, // custom check: group 1 or group 2
		render: func(m []string) string { return "mysql ... -p" + firstNonEmpty(m[1], m[2]) },
	},
	{
		// curl -u user:secret / wget --password=secret
		kind:   "HTTP/CLI basic-auth password",
		re:     regexp.MustCompile(`\b(?:curl|wget)\b[^\n]*?\s(?:(?:-u|--user)\s+['"]?([^:'"\s]+):([^'"\s]+)['"]?|--(?:http-|ftp-)?password(?:=|\s+)['"]?([^'"\s]+)['"]?)`),
		valIdx: -2, // group 2 or group 3
		render: func(m []string) string {
			if m[1] != "" {
				return "curl -u " + m[1] + ":" + m[2]
			}
			return "wget --password=" + m[3]
		},
	},
	{
		// URI with embedded user:password@host (postgres://, https://, redis://, etc.)
		kind:   "URL embedded credential",
		re:     regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@'"]+):([^/\s@'"]+)@([^\s'"]+)`),
		valIdx: 3,
		render: func(m []string) string { return m[1] + m[2] + ":" + m[3] + "@" + m[4] },
	},
	{
		// redis-cli -a secret / ldapsearch -w secret / smbclient -U user%secret / openssl -pass pass:secret
		kind:   "CLI tool inline password",
		re:     regexp.MustCompile(`(?:\bredis-cli\b[^\n]*?\s-a\s+['"]?([^'"\s]+)['"]?|\bldap(?:search|modify|add|whoami)\b[^\n]*?\s-w\s+['"]?([^'"\s]+)['"]?|\bsmbclient\b[^\n]*?\s-U\s+['"]?[^%'"\s]+%([^'"\s]+)['"]?|\bopenssl\b[^\n]*?\s-pass\s+pass:([^\s'"]+))`),
		valIdx: -3, // first non-empty of 1..4
		render: func(m []string) string {
			return strings.Fields(m[0])[0] + " ... " + firstNonEmpty(m[1], m[2], m[3], m[4])
		},
	},
	{
		// export PGPASSWORD=... / AWS_SECRET_ACCESS_KEY=... / GITHUB_TOKEN=...
		kind:   "secret environment variable",
		re:     regexp.MustCompile(`\b(?:export\s+)?(PGPASSWORD|MYSQL_PWD|SSHPASS|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|VAULT_TOKEN|SLACK_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET_KEY|DB_PASS|DB_PASSWORD|REDIS_PASSWORD|SECRET_KEY|API_KEY|AUTH_TOKEN|PRIVATE_KEY)=['"]?([^'"\s;#]+)['"]?`),
		valIdx: 2,
		render: func(m []string) string { return m[1] + "=" + m[2] },
	},
	{
		// SQL history: IDENTIFIED BY 'secret' / WITH PASSWORD 'secret'
		kind:   "SQL user password statement",
		re:     regexp.MustCompile(`(?i)\b(?:IDENTIFIED\s+BY|WITH\s+(?:ENCRYPTED\s+)?PASSWORD|PASSWORD\s*=)\s*['"]([^'"]+)['"]`),
		valIdx: 1,
		render: func(m []string) string { return "IDENTIFIED BY '" + m[1] + "'" },
	},
	{
		// Well-known live API token formats
		kind:   "API / cloud access token",
		re:     regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,})\b`),
		valIdx: 0,
		render: func(m []string) string { return m[1] },
	},
}

// firstNonEmpty returns the first non-empty string of its arguments.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func scanHistories(t probe.Target, homes []accountHome) []probe.Finding {
	var findings []probe.Finding

	for _, h := range homes {
		for _, base := range historyFiles {
			p := path.Join(h.dir, base)
			content, perm, ok := readBounded(t, p, maxHistoryBytes)
			if !ok || strings.TrimSpace(content) == "" {
				continue
			}

			matches := findHistorySecrets(content)
			if len(matches) == 0 {
				continue
			}

			owner := h.user
			if owner == "" {
				owner = perm.Owner
			}
			if owner == "" {
				owner = "root"
			}
			readers, exposedToOthers := readersOtherThan(t, perm, owner)

			first := matches[0]
			summary := fmt.Sprintf("line %d leaks %s (%s)", first.line, first.kind, first.detail)
			if len(matches) > 1 {
				summary = fmt.Sprintf("%s (+%d more secret line(s))", summary, len(matches)-1)
			}

			if exposedToOthers {
				sev := probe.SevHigh
				gains := owner + " (and target service credentials)"
				if owner == "root" || first.kind == "sudo password piped via stdin" {
					sev = probe.SevCritical
					if owner == "root" {
						gains = "root"
					}
				}
				findings = append(findings, probe.Finding{
					Path:     p,
					Evidence: fmt.Sprintf("is readable by %s (%s %s) and %s", readers, perm.ModeString(), perm.OwnerString(), summary),
					Actor:    readers,
					Gains:    gains,
					Effect:   "harvest cleartext credentials from another account's command history",
					Command:  fmt.Sprintf("chmod 600 %s, purge the line, set HISTCONTROL=ignorespace, and rotate the credential", p),
					Exploit:  fmt.Sprintf("sed -n '%dp' %s   # prints the cleartext credential from the history line", first.line, probe.ShellQuote(p)),
					Sev:      sev,
				})
			} else {
				// Mode 0600 (or inside a 0700 home): still a defender-hygiene risk
				// because any web/service/SSH foothold as this user turns into
				// credential theft or lateral movement.
				findings = append(findings, probe.Finding{
					Path:     p,
					Evidence: fmt.Sprintf("stores cleartext credentials on disk (%s %s): %s", perm.ModeString(), perm.OwnerString(), summary),
					Actor:    "any foothold running as " + owner,
					Gains:    "exposed credentials (" + first.kind + ")",
					Effect:   "recover cleartext passwords or API tokens left in shell/REPL history",
					Command:  fmt.Sprintf("purge the line from %s, set HISTCONTROL=ignorespace, and rotate the credential", p),
					Exploit:  fmt.Sprintf("sed -n '%dp' %s   # prints the cleartext credential from the history line", first.line, probe.ShellQuote(p)),
					Sev:      probe.SevMedium,
				})
			}
		}
	}

	return findings
}

type historyHit struct {
	line   int
	kind   string
	detail string // the matched snippet, with the secret in clear text
}

func findHistorySecrets(content string) []historyHit {
	var hits []historyHit
	seenKinds := map[string]bool{}

	for idx, rawLine := range strings.Split(content, "\n") {
		line := stripZshPrefix(strings.TrimSpace(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Unescape mysql_history space escapes (\040) so regexes match cleanly.
		normalized := strings.ReplaceAll(line, `\040`, " ")

		for _, rule := range historyRules {
			m := rule.re.FindStringSubmatch(normalized)
			if m == nil {
				continue
			}
			val := extractRuleValue(rule.valIdx, m)
			if rule.valIdx != 0 && isPlaceholder(val) {
				continue
			}
			// mysql -p-h or mysql -p--host is a flag, not a password.
			if rule.valIdx == -1 && strings.HasPrefix(val, "-") {
				continue
			}
			if !seenKinds[rule.kind] {
				seenKinds[rule.kind] = true
				hits = append(hits, historyHit{
					line:   idx + 1,
					kind:   rule.kind,
					detail: rule.render(m),
				})
			}
			break
		}
	}
	return hits
}

func stripZshPrefix(line string) string {
	// Zsh extended_history format: ": 1702680000:0;actual command"
	if strings.HasPrefix(line, ": ") {
		if semi := strings.IndexByte(line, ';'); semi != -1 && semi < 32 {
			return strings.TrimSpace(line[semi+1:])
		}
	}
	return line
}

func extractRuleValue(valIdx int, m []string) string {
	switch valIdx {
	case 0:
		return ""
	case -1:
		if m[1] != "" {
			return m[1]
		}
		return m[2]
	case -2:
		if m[2] != "" {
			return m[2]
		}
		return m[3]
	case -3:
		for i := 1; i < len(m); i++ {
			if m[i] != "" {
				return m[i]
			}
		}
		return ""
	default:
		if valIdx < len(m) {
			return m[valIdx]
		}
		return ""
	}
}
