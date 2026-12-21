// Package pathdirs implements check T-16: writable directories and unsafe
// relative entries on the system command search path.
//
// A root shell, a cron job or a systemd service usually runs bare command names
// ("tar", "ip", a helper script) that the shell resolves against $PATH. Two
// misconfigurations turn that resolution into arbitrary command execution as root:
//
//  1. A writable directory on the default system search path or on any PATH
//     configured under /etc (environment, shell startup files, login.defs,
//     sudoers secure_path, system crontabs, systemd DefaultEnvironment): an
//     unprivileged writer can plant or replace a binary under a name root runs.
//  2. A '.' entry, an empty ':' segment (which POSIX resolves as the current
//     working directory), or a relative directory (e.g. "bin", "./bin") in an
//     /etc PATH definition: an attacker who can write a directory root happens
//     to stand in (such as /tmp) can plant a trojan command there.
package pathdirs

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// searchPath is the default system command search path. A writable directory here
// is a root-code-execution primitive. ~/bin and user paths are out of scope: those
// are the user's own.
var searchPath = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

// shellStartupFiles are the system-wide Bourne/Bash/Zsh startup scripts in /etc
// that configure PATH for interactive or non-interactive shells, including root's.
var shellStartupFiles = []string{
	"/etc/profile",
	"/etc/bash.bashrc",
	"/etc/bashrc",
	"/etc/zsh/zshenv",
	"/etc/zshenv",
}

const effect = "plant or replace a binary that a root cron job, service or admin shell then runs -> run any command as root"

// pathDef is one PATH value extracted from an /etc configuration file.
type pathDef struct {
	source string
	value  string
}

// Check reports writable directories and unsafe relative entries on the system
// command search path and in /etc PATH definitions.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding
	seen := map[string]bool{}

	for _, dir := range searchPath {
		perm, err := t.Stat(dir)
		seen[dir] = true
		if err != nil || !perm.IsDir {
			continue // absent or not a directory: nothing to plant into
		}

		f, ok := t.Writable(perm, effect)
		if !ok {
			continue // only root (or nobody) can write it: safe
		}
		seen[perm.Path] = true

		// State the outcome explicitly: code execution as root.
		f.Capabilities = []probe.Capability{{
			Kind:    "command",
			Command: "cp /tmp/payload " + dir + "/<name-root-runs>   # executed as root when a root process invokes <name-root-runs>",
		}}
		findings = append(findings, f)
	}

	for _, def := range etcPathDefs(t) {
		findings = append(findings, analyzePathDef(t, def, seen)...)
	}

	findings = probe.Dedupe(findings)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(findings))
}

// analyzePathDef inspects one PATH value extracted from def.source, reporting
// relative/empty/'.' entries against the config file itself and writable absolute
// directories (not already covered by searchPath or an earlier file) against the
// directory.
func analyzePathDef(t probe.Target, def pathDef, seen map[string]bool) []probe.Finding {
	if def.value == "" {
		return nil
	}
	val := unwrapParamDefaults(def.value)
	if val == "" {
		return nil
	}

	var findings []probe.Finding
	for _, seg := range splitPathSegments(val) {
		switch {
		case seg == "":
			findings = append(findings, dotOrRelativeFinding(
				def.source,
				"defines PATH with an empty ':' entry (searches current working directory)",
			))
		case isDynamicSegment(seg):
			// Shell variable ($PATH, ${PATH}, $HOME/bin, $JAVA_HOME/bin), command
			// substitution ($(...), `...`), or tilde expansion (~/bin): not a
			// literal relative directory.
			continue
		case seg == ".":
			findings = append(findings, dotOrRelativeFinding(
				def.source,
				"defines PATH containing '.' (current working directory)",
			))
		case !strings.HasPrefix(seg, "/"):
			findings = append(findings, dotOrRelativeFinding(
				def.source,
				fmt.Sprintf("defines PATH containing relative entry %q", seg),
			))
		default:
			if strings.ContainsAny(seg, "$`") {
				continue // unexpanded variable inside an absolute path, e.g. /opt/$ARCH/bin
			}
			dir := path.Clean(seg)
			if seen[dir] {
				continue
			}
			seen[dir] = true

			perm, err := t.Stat(dir)
			if err != nil || !perm.IsDir {
				continue
			}
			f, ok := t.Writable(perm, effect)
			if !ok {
				continue
			}
			seen[perm.Path] = true
			f.Evidence += " (on PATH in " + def.source + ")"
			f.Capabilities = []probe.Capability{{
				Kind:    "command",
				Command: "cp /tmp/payload " + path.Join(dir, "<name-root-runs>") + "   # executed as root when a root process invokes <name-root-runs>",
			}}
			findings = append(findings, f)
		}
	}
	return findings
}

// isDynamicSegment reports whether a PATH segment begins with a shell variable,
// command substitution, or tilde expansion, or is a non-absolute expression
// carrying an unexpanded '$' or backtick.
func isDynamicSegment(seg string) bool {
	if strings.HasPrefix(seg, "$") || strings.HasPrefix(seg, "~") || strings.HasPrefix(seg, "`") {
		return true
	}
	if !strings.HasPrefix(seg, "/") && strings.ContainsAny(seg, "$`") {
		return true
	}
	return false
}

// dotOrRelativeFinding builds the finding for a '.', empty ':', or relative
// directory configured in cfgPath.
func dotOrRelativeFinding(cfgPath, evidence string) probe.Finding {
	return probe.Finding{
		Path:     cfgPath,
		Evidence: evidence,
		Actor:    "any user who owns or can write a directory where root runs a command",
		Gains:    "root",
		Effect:   "place a trojan binary in a working directory (such as /tmp) and have root execute it when invoking a command",
		Capabilities: []probe.Capability{{
			Kind:    "command",
			Command: "printf '#!/bin/sh\\nid\\n' > /tmp/<cmd> && chmod +x /tmp/<cmd>   # executed as root if root runs <cmd> while in /tmp (fix: remove '.' / relative entries from " + cfgPath + ")",
		}},
	}
}

// etcPathDefs collects PATH values configured across system files in /etc.
func etcPathDefs(t probe.Target) []pathDef {
	var defs []pathDef
	add := func(source string, vals []string) {
		for _, v := range vals {
			defs = append(defs, pathDef{source: source, value: v})
		}
	}

	// 1. /etc/environment
	if body, ok := readRegular(t, "/etc/environment"); ok {
		add("/etc/environment", parseEnvironmentFile(body))
	}

	// 2. /etc/profile, /etc/profile.d/*.sh, and bash/zsh system startup files
	if body, ok := readRegular(t, "/etc/profile"); ok {
		add("/etc/profile", parseShellFile(body))
	}
	for _, entry := range t.Entries("/etc/profile.d") {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sh") {
			continue
		}
		file := path.Join("/etc/profile.d", entry.Name())
		if body, ok := readRegular(t, file); ok {
			add(file, parseShellFile(body))
		}
	}
	for _, file := range shellStartupFiles[1:] {
		if body, ok := readRegular(t, file); ok {
			add(file, parseShellFile(body))
		}
	}

	// 3. /etc/login.defs (ENV_PATH, ENV_SUPATH)
	if body, ok := readRegular(t, "/etc/login.defs"); ok {
		add("/etc/login.defs", parseLoginDefs(body))
	}

	// 4. /etc/sudoers and non-ignored files in /etc/sudoers.d/*
	if body, ok := readRegular(t, "/etc/sudoers"); ok {
		add("/etc/sudoers", parseSudoersFile(body))
	}
	for _, entry := range t.Entries("/etc/sudoers.d") {
		if entry.IsDir() || sudoSkipsName(entry.Name()) {
			continue
		}
		file := path.Join("/etc/sudoers.d", entry.Name())
		if body, ok := readRegular(t, file); ok {
			add(file, parseSudoersFile(body))
		}
	}

	// 5. /etc/crontab and non-ignored files in /etc/cron.d/*
	if body, ok := readRegular(t, "/etc/crontab"); ok {
		add("/etc/crontab", parseCrontabFile(body))
	}
	for _, entry := range t.Entries("/etc/cron.d") {
		if entry.IsDir() || cronSkipsName(t, entry.Name()) {
			continue
		}
		file := path.Join("/etc/cron.d", entry.Name())
		if body, ok := readRegular(t, file); ok {
			add(file, parseCrontabFile(body))
		}
	}

	// 6. /etc/systemd/system.conf and /etc/systemd/system.conf.d/*.conf
	if body, ok := readRegular(t, "/etc/systemd/system.conf"); ok {
		add("/etc/systemd/system.conf", parseSystemdConf(body))
	}
	for _, entry := range t.Entries("/etc/systemd/system.conf.d") {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".conf") {
			continue
		}
		file := path.Join("/etc/systemd/system.conf.d", name)
		if body, ok := readRegular(t, file); ok {
			add(file, parseSystemdConf(body))
		}
	}

	return defs
}

func readRegular(t probe.Target, file string) (string, bool) {
	if _, ok, _ := t.StatFile(file); !ok {
		return "", false
	}
	body, err := t.Read(file)
	if err != nil {
		return "", false
	}
	return body, true
}

// sudoSkipsName matches sudo's #includedir rule (sudoers(5)): file names that
// contain a '.' or end with '~' are ignored.
func sudoSkipsName(name string) bool {
	return name == "" || strings.Contains(name, ".") || strings.HasSuffix(name, "~")
}

// cronSkipsName mirrors T-07's /etc/cron.d filename filter: leading '.', '#', or
// trailing '~' are skipped everywhere; Debian-family cron strictly requires
// [A-Za-z0-9_-]+, whereas cronie skips RPM backup suffixes.
func cronSkipsName(t probe.Target, name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "#") || strings.HasSuffix(name, "~") {
		return true
	}
	if t.Exists("/etc/debian_version") {
		for _, r := range name {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			default:
				return true
			}
		}
		return false
	}
	for _, suffix := range []string{".rpmsave", ".rpmorig", ".rpmnew"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// parseEnvironmentFile extracts PATH= values from /etc/environment (pam_env /
// systemd format, with optional leading "export ").
func parseEnvironmentFile(body string) []string {
	var out []string
	for _, raw := range splitNormalizedLines(body) {
		line := strings.TrimSpace(stripHashComment(raw, false))
		if line == "" {
			continue
		}
		if rest, ok := trimKeyword(line, "export"); ok {
			line = rest
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 || strings.TrimSpace(line[:eq]) != "PATH" {
			continue
		}
		val := stripMatchingQuotes(strings.TrimSpace(line[eq+1:]))
		out = append(out, val)
	}
	return out
}

// parseShellFile extracts PATH values assigned in a Bourne/Bash/Zsh startup file,
// covering PATH=..., PATH+=..., export/declare/typeset PATH=..., and the Arch/Alpine
// append_path and RHEL/Fedora pathmunge helpers.
func parseShellFile(body string) []string {
	var out []string
	for _, raw := range joinContinuations(body) {
		line := strings.TrimSpace(stripHashComment(raw, true))
		if line == "" {
			continue
		}
		for _, stmt := range splitShellStatements(line) {
			stmt = trimShellClauseKeywords(stmt)
			if stmt == "" {
				continue
			}
			words := shellWords(stmt)
			if len(words) == 0 {
				continue
			}

			switch words[0] {
			case "append_path":
				if len(words) == 2 && !isFuncDefToken(words[1]) && words[1] != "" {
					out = append(out, words[1])
				}
			case "pathmunge":
				if (len(words) == 2 || (len(words) == 3 && (words[2] == "after" || words[2] == "before"))) &&
					!isFuncDefToken(words[1]) && words[1] != "" {
					out = append(out, words[1])
				}
			case "export", "declare", "typeset":
				for _, w := range words[1:] {
					if strings.HasPrefix(w, "-") {
						continue
					}
					if v, ok := extractPathVarAssign(w); ok {
						out = append(out, v)
					}
				}
			default:
				for _, w := range words {
					if !isShellVarAssign(w) {
						break
					}
					if v, ok := extractPathVarAssign(w); ok {
						out = append(out, v)
					}
				}
			}
		}
	}
	return out
}

func isFuncDefToken(tok string) bool {
	return strings.HasPrefix(tok, "(") || strings.HasPrefix(tok, "{")
}

// trimShellClauseKeywords removes leading keywords ("then", "else", "do") that can
// precede a command directly without a ';' separator.
func trimShellClauseKeywords(stmt string) string {
	stmt = strings.TrimSpace(stmt)
	for _, kw := range []string{"then", "else", "do"} {
		if rest, ok := trimKeyword(stmt, kw); ok {
			stmt = rest
		}
	}
	return stmt
}

func trimKeyword(s, kw string) (string, bool) {
	if !strings.HasPrefix(s, kw) || len(s) <= len(kw) {
		return "", false
	}
	next := s[len(kw)]
	if next != ' ' && next != '\t' {
		return "", false
	}
	return strings.TrimSpace(s[len(kw):]), true
}

func isShellVarAssign(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	name := strings.TrimSuffix(w[:eq], "+")
	return isShellIdent(name)
}

func isShellIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

func extractPathVarAssign(w string) (string, bool) {
	if strings.HasPrefix(w, "PATH=") {
		return w[len("PATH="):], true
	}
	if strings.HasPrefix(w, "PATH+=") {
		rhs := w[len("PATH+="):]
		// In PATH+=":/opt/bin", the leading ':' separates the appended directory
		// from the prior $PATH rather than introducing an empty cwd segment.
		if strings.HasPrefix(rhs, ":") && len(rhs) > 1 {
			rhs = rhs[1:]
		}
		return rhs, true
	}
	return "", false
}

// parseLoginDefs extracts ENV_PATH and ENV_SUPATH from /etc/login.defs, handling
// both "ENV_SUPATH PATH=/sbin:/bin:..." and "ENV_SUPATH /sbin:/bin:...".
func parseLoginDefs(body string) []string {
	var out []string
	for _, raw := range splitNormalizedLines(body) {
		line := strings.TrimSpace(stripHashComment(raw, false))
		if line == "" {
			continue
		}
		idx := strings.IndexAny(line, " \t")
		if idx <= 0 {
			continue
		}
		key := line[:idx]
		if key != "ENV_PATH" && key != "ENV_SUPATH" {
			continue
		}
		val := stripMatchingQuotes(strings.TrimSpace(line[idx+1:]))
		if strings.HasPrefix(val, "PATH=") {
			val = stripMatchingQuotes(strings.TrimSpace(strings.TrimPrefix(val, "PATH=")))
		}
		out = append(out, val)
	}
	return out
}

// parseSudoersFile extracts Defaults secure_path values from /etc/sudoers or a
// file in /etc/sudoers.d, supporting host/user-scoped Defaults, comma-separated
// option lists, spaces around '=' and '+='.
func parseSudoersFile(body string) []string {
	var out []string
	for _, raw := range joinContinuations(body) {
		line := strings.TrimSpace(stripHashComment(raw, false))
		if !strings.HasPrefix(line, "Defaults") {
			continue
		}
		if len(line) == len("Defaults") {
			continue
		}
		delim := line[len("Defaults")]
		if delim != ' ' && delim != '\t' && delim != ':' && delim != '@' && delim != '!' && delim != '>' {
			continue
		}
		ws := strings.IndexAny(line, " \t")
		if ws < 0 {
			continue
		}
		for _, opt := range splitUnquoted(line[ws+1:], ',') {
			opt = strings.TrimSpace(opt)
			if !strings.HasPrefix(opt, "secure_path") {
				continue
			}
			rest := strings.TrimSpace(opt[len("secure_path"):])
			switch {
			case strings.HasPrefix(rest, "+="):
				v := stripMatchingQuotes(strings.TrimSpace(rest[2:]))
				if strings.HasPrefix(v, ":") && len(v) > 1 {
					v = v[1:]
				}
				out = append(out, v)
			case strings.HasPrefix(rest, "="):
				v := stripMatchingQuotes(strings.TrimSpace(rest[1:]))
				out = append(out, v)
			}
		}
	}
	return out
}

// parseCrontabFile extracts PATH= environment assignments from /etc/crontab and
// /etc/cron.d/* files.
func parseCrontabFile(body string) []string {
	var out []string
	for _, raw := range splitNormalizedLines(body) {
		line := strings.TrimSpace(stripHashComment(raw, true))
		if line == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 || strings.TrimSpace(line[:eq]) != "PATH" {
			continue
		}
		val := stripMatchingQuotes(strings.TrimSpace(line[eq+1:]))
		out = append(out, val)
	}
	return out
}

// parseSystemdConf extracts PATH=... assignments from DefaultEnvironment= lines
// in /etc/systemd/system.conf and /etc/systemd/system.conf.d/*.conf.
func parseSystemdConf(body string) []string {
	var out []string
	for _, raw := range joinContinuations(body) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 || strings.TrimSpace(line[:eq]) != "DefaultEnvironment" {
			continue
		}
		for _, tok := range shellWords(strings.TrimSpace(line[eq+1:])) {
			if strings.HasPrefix(tok, "PATH=") {
				out = append(out, stripMatchingQuotes(tok[len("PATH="):]))
			}
		}
	}
	return out
}

func splitNormalizedLines(body string) []string {
	return strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
}

// joinContinuations joins backslash-continued lines (outside single quotes) after
// dropping standalone '#' comment lines.
func joinContinuations(body string) []string {
	rawLines := splitNormalizedLines(body)
	var lines []string
	var buf strings.Builder
	inSingle := false
	continuing := false

	for _, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if !continuing && strings.HasPrefix(trimmed, "#") {
			continue
		}
		escaped := false
		continuedHere := false
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && !inSingle {
				if i == len(raw)-1 {
					buf.WriteString(raw[:i])
					continuing = true
					continuedHere = true
					break
				}
				escaped = true
				continue
			}
			if c == '\'' {
				inSingle = !inSingle
			}
		}
		if continuedHere {
			continue
		}
		if continuing {
			buf.WriteString(raw)
			lines = append(lines, buf.String())
			buf.Reset()
			continuing = false
		} else {
			lines = append(lines, raw)
		}
	}
	if continuing {
		lines = append(lines, buf.String())
	}
	return lines
}

// stripHashComment removes a '#' comment outside single and double quotes. When
// requireWordBoundary is true (POSIX shell rules), '#' only starts a comment at
// the beginning of a line or immediately after whitespace or a command delimiter,
// preserving parameter expansions such as ${PATH##*...}.
func stripHashComment(line string, requireWordBoundary bool) string {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == '#' && !inSingle && !inDouble:
			if !requireWordBoundary || i == 0 || isShellDelimiter(line[i-1]) {
				return line[:i]
			}
		}
	}
	return line
}

func isShellDelimiter(c byte) bool {
	switch c {
	case ' ', '\t', ';', '&', '|', '(', '{':
		return true
	default:
		return false
	}
}

// stripMatchingQuotes removes one pair of matching outer single or double quotes.
func stripMatchingQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// splitUnquoted splits s on sep whenever sep lies outside single and double quotes.
func splitUnquoted(s string, sep byte) []string {
	var out []string
	inSingle, inDouble, escaped := false, false, false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == sep && !inSingle && !inDouble:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// splitShellStatements breaks a shell line into simple commands at top-level
// unquoted ';', '&&', '||', '|', '&' (excluding redirections like 2>&1), '(', ')',
// '{', and '}'.
func splitShellStatements(line string) []string {
	var out []string
	inSingle, inDouble, inBacktick, escaped := false, false, false, false
	braceDepth, parenDepth := 0, 0
	start := 0

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		if c == '`' {
			inBacktick = true
			continue
		}
		if c == '$' && i+1 < len(line) {
			if line[i+1] == '{' {
				braceDepth++
				i++
				continue
			}
			if line[i+1] == '(' {
				parenDepth++
				i++
				continue
			}
		}
		if braceDepth > 0 {
			if c == '{' {
				braceDepth++
			} else if c == '}' {
				braceDepth--
			}
			continue
		}
		if parenDepth > 0 {
			if c == '(' {
				parenDepth++
			} else if c == ')' {
				parenDepth--
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if c == '"' {
			inDouble = true
			continue
		}

		switch c {
		case ';', '(', ')', '{', '}':
			out = append(out, line[start:i])
			start = i + 1
		case '|':
			out = append(out, line[start:i])
			if i+1 < len(line) && line[i+1] == '|' {
				i++
			}
			start = i + 1
		case '&':
			if i > 0 && (line[i-1] == '>' || line[i-1] == '<') {
				continue // redirection like 2>&1
			}
			out = append(out, line[start:i])
			if i+1 < len(line) && line[i+1] == '&' {
				i++
			}
			start = i + 1
		}
	}
	out = append(out, line[start:])
	return out
}

// shellWords splits a simple command or systemd DefaultEnvironment value into
// whitespace-delimited words, stripping quote delimiters while keeping quoted
// substrings, ${...}, $(...), and `...` spans intact within a single word.
func shellWords(s string) []string {
	var words []string
	var cur strings.Builder
	inToken := false
	inSingle, inDouble, inBacktick := false, false, false
	braceDepth, parenDepth := 0, 0

	for i := 0; i < len(s); i++ {
		c := s[i]

		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}

		if c == '\\' {
			inToken = true
			if i+1 < len(s) {
				next := s[i+1]
				if !inDouble || next == '"' || next == '\\' {
					cur.WriteByte(next)
					i++
					continue
				}
			}
			cur.WriteByte(c)
			continue
		}

		if inBacktick {
			cur.WriteByte(c)
			if c == '`' {
				inBacktick = false
			}
			continue
		}

		if !inDouble && braceDepth == 0 && parenDepth == 0 && (c == ' ' || c == '\t') {
			if inToken {
				words = append(words, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}

		inToken = true
		switch {
		case c == '\'' && !inDouble:
			inSingle = true
		case c == '"':
			inDouble = !inDouble
		case c == '`':
			inBacktick = true
			cur.WriteByte(c)
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			braceDepth++
			cur.WriteString("${")
			i++
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			parenDepth++
			cur.WriteString("$(")
			i++
		case braceDepth > 0 && c == '{':
			braceDepth++
			cur.WriteByte(c)
		case braceDepth > 0 && c == '}':
			braceDepth--
			cur.WriteByte(c)
		case parenDepth > 0 && c == '(':
			parenDepth++
			cur.WriteByte(c)
		case parenDepth > 0 && c == ')':
			parenDepth--
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if inToken {
		words = append(words, cur.String())
	}
	return words
}

// unwrapParamDefaults replaces ${VAR:+alt}, ${VAR:-default}, ${VAR:=default} (and
// their colon-less forms) with their inner branch so conditional colon splices
// such as PATH="/opt/bin${PATH:+:${PATH}}" or PATH="${PATH:+$PATH:}$1" split
// cleanly into real path entries and $VAR tokens without producing bogus relative
// fragments like "+".
func unwrapParamDefaults(s string) string {
	for depth := 0; depth < 8; depth++ {
		next, changed := unwrapParamDefaultsOnce(s)
		s = next
		if !changed {
			break
		}
	}
	return s
}

func unwrapParamDefaultsOnce(s string) (string, bool) {
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			end := findClosingBrace(s, i+2)
			if end > 0 {
				inner := s[i+2 : end]
				if repl, ok := paramDefaultBranch(inner); ok {
					b.WriteString(repl)
					changed = true
					i = end + 1
					continue
				}
				b.WriteString(s[i : end+1])
				i = end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), changed
}

func findClosingBrace(s string, start int) int {
	depth := 1
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func paramDefaultBranch(inner string) (string, bool) {
	j := 0
	for j < len(inner) {
		c := inner[j]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if (j == 0 && isAlpha) || (j > 0 && (isAlpha || isDigit)) {
			j++
			continue
		}
		break
	}
	if j == 0 || j >= len(inner) {
		return "", false
	}
	rest := inner[j:]
	if strings.HasPrefix(rest, ":+") || strings.HasPrefix(rest, ":-") || strings.HasPrefix(rest, ":=") {
		return rest[2:], true
	}
	if rest[0] == '+' || rest[0] == '-' || rest[0] == '=' {
		return rest[1:], true
	}
	return "", false
}

// splitPathSegments splits a PATH value on ':' while keeping any ':' inside
// ${...}, $(...), or `...` together with its enclosing shell expansion.
func splitPathSegments(val string) []string {
	var out []string
	braceDepth, parenDepth := 0, 0
	inBacktick := false
	start := 0

	for i := 0; i < len(val); i++ {
		c := val[i]
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		if c == '`' {
			inBacktick = true
			continue
		}
		if c == '$' && i+1 < len(val) {
			if val[i+1] == '{' {
				braceDepth++
				i++
				continue
			}
			if val[i+1] == '(' {
				parenDepth++
				i++
				continue
			}
		}
		if braceDepth > 0 {
			if c == '{' {
				braceDepth++
			} else if c == '}' {
				braceDepth--
			}
			continue
		}
		if parenDepth > 0 {
			if c == '(' {
				parenDepth++
			} else if c == ')' {
				parenDepth--
			}
			continue
		}
		if c == ':' {
			out = append(out, val[start:i])
			start = i + 1
		}
	}
	out = append(out, val[start:])
	return out
}
