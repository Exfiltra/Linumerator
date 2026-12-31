// Package sshdconfig implements check T-20: OpenSSH daemon security
// posture and writable sshd configuration files.
//
// It separates two distinct failure classes:
//   - Direct local root privilege escalation (CRITICAL): /etc/ssh,
//     /etc/ssh/sshd_config, /etc/ssh/sshd_config.d, or any Include-referenced
//     drop-in file or directory is writable or replaceable by a non-root user,
//     allowing an attacker to inject AuthorizedKeysCommand, ForceCommand, or
//     PermitRootLogin and execute arbitrary commands as root.
//   - 'StrictModes no' (MEDIUM), globally or inside a Match block: sshd then
//     accepts authorized_keys in directories other users can write, so another
//     local user can plant a key and log in as the victim. Settings are parsed
//     with sshd semantics: in-place Include expansion, key=value and key value
//     syntax, global first-match-wins, and Match-block scoping.
//
// Remote-login policy (PermitRootLogin, PasswordAuthentication,
// PermitUserEnvironment, X11Forwarding, AllowAgentForwarding) is deliberately
// not reported: none of it gives a local user a path to root.
//
// PermitEmptyPasswords is intentionally omitted here because T-17
// (checks/pkg/credexposure) already audits it; keeping it in T-17 avoids
// double-reporting the same line.
//
// Documentation: docs/T-20-sshd-configuration.md
package sshdconfig

import (
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

const (
	sshdDir             = "/etc/ssh"
	sshdConfigPath      = "/etc/ssh/sshd_config"
	sshdConfigDropInDir = "/etc/ssh/sshd_config.d"

	maxConfigBytes    = 1 << 20 // 1 MiB cap per config / authorized_keys file
	maxIncludeDepth   = 16
	unreadableMsg     = "/etc/ssh/sshd_config is not readable; run as root to audit SSH daemon posture"
	dropInUnreadableF = "%s (included by sshd_config) is not readable; run as root to audit SSH daemon posture"
)

// Check audits /etc/ssh/sshd_config and its active Include drop-ins for
// writable configuration paths and weak SSH daemon security settings.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding
	writableDirs := map[string]bool{}

	// 1. Check /etc/ssh directory writability up front: if /etc/ssh itself is
	// writable by a non-root audience, an attacker can replace sshd_config
	// regardless of sshd_config's own mode bits.
	if dperm, err := t.Stat(sshdDir); err == nil && dperm.IsDir {
		if f, w := t.Writable(dperm, "replace /etc/ssh/sshd_config or plant included configs so sshd executes attacker-controlled commands as root"); w {
			f.Command = "chmod 755 /etc/ssh && chown root:root /etc/ssh"
			f.Exploit = "t=$(mktemp); cp /etc/ssh/sshd_config \"$t\" 2>/dev/null || { [ -d /etc/ssh/sshd_config.d ] && echo 'Include /etc/ssh/sshd_config.d/*.conf' > \"$t\" || true; }; printf '\\nAuthorizedKeysCommand /tmp/pwn\\nAuthorizedKeysCommandUser root\\n' >> \"$t\"; chmod 644 \"$t\"; mv -f \"$t\" /etc/ssh/sshd_config   # /etc/ssh is writable; sshd runs /tmp/pwn as root on next login"
			findings = append(findings, f)
			writableDirs[sshdDir] = true
		}
	}

	// 2. Distinguish absent /etc/ssh/sshd_config (OpenSSH server not installed
	// -> clean false unless /etc/ssh or /etc/ssh/sshd_config.d is writable) from
	// an existing but unreadable /etc/ssh/sshd_config (e.g. 0600 root:root on
	// RHEL when running unprivileged -> probe.Unavailable, never silent false).
	cfgPerm, statErr := t.Stat(sshdConfigPath)
	if os.IsNotExist(statErr) {
		checkDropInDirFallback(t, &findings, writableDirs)
		return probe.Verdict(t.Report(probe.Dedupe(findings)))
	}
	if statErr != nil {
		checkDropInDirFallback(t, &findings, writableDirs)
		checkDropInFilesUnverified(t, &findings, writableDirs)
		if len(findings) > 0 {
			return probe.Verdict(t.Report(probe.Dedupe(findings)))
		}
		return probe.Unavailable(unreadableMsg)
	}

	// 3. /etc/ssh/sshd_config exists: check writability and parent-directory
	// replaceability before attempting to read its contents (Stat works even
	// when a low-privilege user cannot open a 0600 root:root file).
	if cfgPerm.Mode.IsRegular() {
		if f, w := t.Writable(cfgPerm, "inject AuthorizedKeysCommand or ForceCommand into sshd_config to execute commands as root"); w {
			f.Command = "chmod 600 /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config"
			f.Exploit = "printf '\\nAuthorizedKeysCommand /tmp/pwn\\nAuthorizedKeysCommandUser root\\n' >> /etc/ssh/sshd_config   # sshd runs /tmp/pwn as root on each login"
			findings = append(findings, f)
		} else if !writableDirs[path.Dir(sshdConfigPath)] {
			if f, r := t.ReplaceableFor(sshdConfigPath, "root", "replace sshd_config in its writable parent directory to configure AuthorizedKeysCommand and gain root"); r {
				f.Command = "chmod 755 /etc/ssh && chown root:root /etc/ssh   # defender fix"
				findings = append(findings, f)
			}
		}
	}

	// 4. Read and expand /etc/ssh/sshd_config + active Include directives.
	mainContent, readErr := readBoundedText(t, sshdConfigPath)
	if readErr != nil {
		checkDropInDirFallback(t, &findings, writableDirs)
		checkDropInFilesUnverified(t, &findings, writableDirs)
		if len(findings) > 0 {
			return probe.Verdict(t.Report(probe.Dedupe(findings)))
		}
		return probe.Unavailable(unreadableMsg)
	}

	st := &parseState{
		includedDirSet:  map[string]bool{},
		includedFileSet: map[string]bool{},
	}
	st.expandContent(t, sshdConfigPath, mainContent, "", map[string]bool{sshdConfigPath: true}, 0)

	// 5. Check writability of Include-referenced directories, /etc/ssh/sshd_config.d,
	// and every Include-matched drop-in file.
	checkedDirs := map[string]bool{sshdDir: true}
	for _, incDir := range st.includedDirs {
		if checkedDirs[incDir] {
			continue
		}
		checkedDirs[incDir] = true
		effect := fmt.Sprintf("plant or replace an included config in %s setting AuthorizedKeysCommand or PermitRootLogin to execute commands as root", incDir)
		if f, w := t.CanCreateIn(incDir, "root", effect); w {
			f.Command = fmt.Sprintf("chmod 755 %s && chown root:root %s", incDir, incDir)
			f.Exploit = fmt.Sprintf("printf 'AuthorizedKeysCommand /tmp/pwn\\nAuthorizedKeysCommandUser root\\n' > %s/00-pwn.conf   # sshd runs /tmp/pwn as root on the next login", incDir)
			findings = append(findings, f)
			writableDirs[incDir] = true
		}
	}
	if !checkedDirs[sshdConfigDropInDir] {
		checkDropInDirFallback(t, &findings, writableDirs)
	}

	for _, incFile := range st.includedFiles {
		perm, ok, _ := t.StatFile(incFile)
		if !ok {
			continue
		}
		if f, w := t.Writable(perm, "modify included sshd drop-in config to set AuthorizedKeysCommand or ForceCommand and execute commands as root"); w {
			f.Command = fmt.Sprintf("chmod 600 %s && chown root:root %s", incFile, incFile)
			f.Exploit = fmt.Sprintf("printf '\\nAuthorizedKeysCommand /tmp/pwn\\nAuthorizedKeysCommandUser root\\n' >> %s   # sshd runs /tmp/pwn as root on the next login", incFile)
			findings = append(findings, f)
		} else if !writableDirs[path.Dir(incFile)] {
			if f, r := t.ReplaceableFor(incFile, "root", "replace included sshd drop-in config in its writable parent directory to execute commands as root"); r {
				parent := path.Dir(incFile)
				f.Command = fmt.Sprintf("chmod 755 %s && chown root:root %s   # defender fix", parent, parent)
				findings = append(findings, f)
			}
		}
	}

	// 6. Evaluate global and Match-scoped SSHD security directives.
	findings = append(findings, evaluateDirectives(st.directives)...)

	if len(findings) == 0 && st.unreadableInclude != "" {
		return probe.Unavailable(dropInUnreadableF, st.unreadableInclude)
	}

	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// checkDropInFilesUnverified runs when /etc/ssh/sshd_config exists but cannot be
// read (0600 root:root on RHEL, scanned as non-root). The Include list is then
// unknown, but the distribution default ("Include /etc/ssh/sshd_config.d/*.conf",
// shipped by RHEL 9+, Fedora, Debian 12+ and Ubuntu 22.04+) is near-universal, so
// each *.conf drop-in the actor can modify is still reported, and the evidence
// says the Include could not be confirmed. Without this, a world-writable drop-in
// was hidden behind an "unreadable" error.
func checkDropInFilesUnverified(t probe.Target, findings *[]probe.Finding, writableDirs map[string]bool) {
	if writableDirs[sshdConfigDropInDir] {
		return // the writable directory is already reported
	}
	for _, entry := range t.Entries(sshdConfigDropInDir) {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".conf") {
			continue
		}
		file := sshdConfigDropInDir + "/" + name
		perm, ok, _ := t.StatFile(file)
		if !ok {
			continue
		}
		f, w := t.Writable(perm, "modify an sshd drop-in config to set AuthorizedKeysCommand or ForceCommand and execute commands as root")
		if !w {
			continue
		}
		f.Evidence += " (Include of " + sshdConfigDropInDir + "/*.conf not confirmed: " + sshdConfigPath + " is not readable)"
		f.Command = fmt.Sprintf("chmod 600 %s && chown root:root %s", file, file)
		f.Exploit = fmt.Sprintf("printf '\\nAuthorizedKeysCommand /tmp/pwn\\nAuthorizedKeysCommandUser root\\n' >> %s   # sshd runs /tmp/pwn as root on the next login", file)
		*findings = append(*findings, f)
	}
}

// checkDropInDirFallback checks /etc/ssh/sshd_config.d writability even when
// /etc/ssh/sshd_config is absent, unreadable, or does not currently Include it.
func checkDropInDirFallback(t probe.Target, findings *[]probe.Finding, writableDirs map[string]bool) {
	dperm, err := t.Stat(sshdConfigDropInDir)
	if err != nil || !dperm.IsDir {
		return
	}
	if f, w := t.Writable(dperm, "plant a drop-in config in /etc/ssh/sshd_config.d so sshd loads attacker-controlled directives as root"); w {
		f.Command = "chmod 755 /etc/ssh/sshd_config.d && chown root:root /etc/ssh/sshd_config.d   # defender fix"
		*findings = append(*findings, f)
		writableDirs[sshdConfigDropInDir] = true
	}
}

// configDirective represents one parsed non-Include, non-Match directive in the
// flattened OpenSSH configuration stream.
type configDirective struct {
	path      string
	line      int
	keyword   string // lowercased directive name
	firstArg  string // first argument token (original case)
	value     string // space-joined argument tokens
	matchCond string // "" for global scope; otherwise active Match criteria
}

type parseState struct {
	directives        []configDirective
	includedDirs      []string
	includedDirSet    map[string]bool
	includedFiles     []string
	includedFileSet   map[string]bool
	unreadableInclude string
}

func (s *parseState) recordIncludedDir(dir string) {
	if dir == "" || s.includedDirSet[dir] {
		return
	}
	s.includedDirSet[dir] = true
	s.includedDirs = append(s.includedDirs, dir)
}

func (s *parseState) recordIncludedFile(file string) {
	if file == "" || s.includedFileSet[file] {
		return
	}
	s.includedFileSet[file] = true
	s.includedFiles = append(s.includedFiles, file)
}

// expandContent parses content line-by-line, expanding Include directives in
// place just as OpenSSH's servconf.c does.
//
// Match scope handling mirrors sshd:
//   - An Include inside a Match block inherits the caller's currentMatch.
//   - A Match inside an included file scopes the remainder of that included
//     file (and its nested includes), without leaking back into the parent file
//     after Include returns.
//   - "Match all" (including "Match canonical all" / "Match final all") returns
//     to global scope ("").
func (s *parseState) expandContent(t probe.Target, filePath, content, inheritedMatch string, activeStack map[string]bool, depth int) {
	if depth > maxIncludeDepth {
		return
	}
	currentMatch := inheritedMatch
	for idx, raw := range strings.Split(content, "\n") {
		kw, args := splitSSHDTokens(raw)
		if kw == "" || len(args) == 0 {
			continue
		}
		lowKW := strings.ToLower(kw)

		if lowKW == "match" {
			if isMatchAll(args) {
				currentMatch = ""
			} else {
				currentMatch = strings.Join(args, " ")
			}
			continue
		}

		if lowKW == "include" {
			for _, pat := range args {
				dir, matches, listErr := sshdGlob(t, pat)
				s.recordIncludedDir(dir)
				if listErr != nil && s.unreadableInclude == "" {
					s.unreadableInclude = dir
				}
				for _, m := range matches {
					s.recordIncludedFile(m)
					if activeStack[m] || depth+1 > maxIncludeDepth {
						continue
					}
					incContent, err := readBoundedText(t, m)
					if err != nil {
						if s.unreadableInclude == "" {
							s.unreadableInclude = m
						}
						continue
					}
					activeStack[m] = true
					s.expandContent(t, m, incContent, currentMatch, activeStack, depth+1)
					delete(activeStack, m)
				}
			}
			continue
		}

		s.directives = append(s.directives, configDirective{
			path:      filePath,
			line:      idx + 1,
			keyword:   lowKW,
			firstArg:  args[0],
			value:     strings.Join(args, " "),
			matchCond: currentMatch,
		})
	}
}

// isMatchAll reports whether a Match directive resets matching back to the
// global section (e.g. "Match all", "Match final all", "Match canonical all").
func isMatchAll(args []string) bool {
	if len(args) == 0 || !strings.EqualFold(args[len(args)-1], "all") {
		return false
	}
	for _, a := range args[:len(args)-1] {
		if !strings.EqualFold(a, "canonical") && !strings.EqualFold(a, "final") {
			return false
		}
	}
	return true
}

// splitSSHDTokens splits one sshd_config line into its directive keyword and
// arguments, supporting both "Keyword value" and "Keyword=value" (with optional
// whitespace around '='), double-quoted arguments, and '#' comments.
func splitSSHDTokens(raw string) (string, []string) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", nil
	}

	i := 0
	for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '=' {
		i++
	}
	keyword := s[:i]
	if keyword == "" {
		return "", nil
	}

	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i < len(s) && s[i] == '=' {
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}

	var args []string
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] == '#' {
			break
		}
		if s[i] == '"' {
			i++
			var tok strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					i++
				}
				tok.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '"' {
				i++
			}
			args = append(args, tok.String())
			continue
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		args = append(args, s[start:i])
	}
	return keyword, args
}

// sshdGlob resolves an Include pattern (relative patterns resolve against
// /etc/ssh, matching sshd) and returns the target directory, matching
// non-directory entries in lexical order, and any non-ENOENT error encountered
// while listing the directory (e.g. EACCES on a 0700 /etc/ssh/sshd_config.d).
func sshdGlob(t probe.Target, pattern string) (string, []string, error) {
	if !strings.HasPrefix(pattern, "/") {
		pattern = path.Join(sshdDir, pattern)
	} else {
		pattern = path.Clean(pattern)
	}
	dir, base := path.Split(pattern)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "/"
	}
	entries, err := os.ReadDir(t.Path(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return dir, nil, nil
		}
		return dir, nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if ok, _ := path.Match(base, e.Name()); ok {
			cand := path.Join(dir, e.Name())
			perm, statErr := t.Stat(cand)
			if os.IsNotExist(statErr) || (statErr == nil && perm.IsDir) {
				continue
			}
			out = append(out, cand)
		}
	}
	sort.Strings(out)
	return dir, out, nil
}

func readBoundedText(t probe.Target, filePath string) (string, error) {
	perm, err := t.Stat(filePath)
	if err != nil {
		return "", err
	}
	if !perm.Mode.IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", filePath)
	}
	if perm.Size > maxConfigBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", filePath, maxConfigBytes)
	}
	return t.Read(filePath)
}

func evaluateDirectives(directives []configDirective) []probe.Finding {
	var findings []probe.Finding

	// StrictModes (OpenSSH default is "yes"). Global scope is first-match-wins
	// across the flattened stream; each Match block is evaluated on its own
	// first StrictModes line, because it overrides the global value for the
	// connections it matches.
	globalSeen := false
	matchSeen := map[string]bool{}
	for _, d := range directives {
		if d.keyword != "strictmodes" {
			continue
		}
		if d.matchCond == "" {
			if globalSeen {
				continue
			}
			globalSeen = true
			if strings.EqualFold(d.firstArg, "no") {
				findings = append(findings, probe.Finding{
					Path:     d.path,
					Evidence: "sets 'StrictModes no'",
					Effect:   "disable sshd ownership and permission checks on ~/.ssh and authorized_keys, accepting keys stored in group- or world-writable directories",
					Command:  sedDirectiveFix(d.path, "StrictModes", "yes"),
					Confirm:  fmt.Sprintf("grep -nEi '^[[:space:]]*StrictModes' %s", probe.ShellQuote(d.path)),
					Sev:      probe.SevMedium,
				})
			}
			continue
		}
		if matchSeen[d.matchCond] {
			continue
		}
		matchSeen[d.matchCond] = true
		if strings.EqualFold(d.firstArg, "no") {
			findings = append(findings, probe.Finding{
				Path:     d.path,
				Evidence: fmt.Sprintf("sets 'StrictModes no' inside 'Match %s'", d.matchCond),
				Effect:   fmt.Sprintf("disable ~/.ssh and authorized_keys permission checks for connections matching 'Match %s'", d.matchCond),
				Command:  fmt.Sprintf("edit %s (line %d) to set 'StrictModes yes' inside 'Match %s' && sshd -t && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }   # defender fix", d.path, d.line, d.matchCond),
				Confirm:  fmt.Sprintf("grep -nEi '^[[:space:]]*StrictModes' %s", probe.ShellQuote(d.path)),
				Sev:      probe.SevMedium,
			})
		}
	}
	return findings
}

func sedDirectiveFix(filePath, directive, targetVal string) string {
	return fmt.Sprintf("sed -i 's/^[[:space:]]*%s[[:space:]=].*/%s %s/I' %s && sshd -t && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }   # defender fix", directive, directive, targetVal, filePath)
}
