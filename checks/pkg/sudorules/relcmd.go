package sudorules

import (
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

// Previse: a sudo-permitted, readable shell script that invokes a command by a
// relative (unqualified) name. It is hijackable only when the invoker controls
// the PATH the script runs with, which pathRoute (pathenv.go) decides:
//
//   - "kept": no secure_path applies AND the exported PATH survives sudo's
//     environment handling (env_keep still matches PATH under env_reset, or
//     !env_reset without env_delete/env_check). Upstream sudo keeps PATH, so
//     this held on Ubuntu 16.04; RHEL/CentOS stock "Defaults env_keep = ..."
//     replaces the list and drops PATH, so it does not hold there.
//   - "setenv": a SETENV: tag or "Defaults setenv" lets the caller pass PATH on
//     the sudo command line, which skips env_keep AND secure_path.
//
// Otherwise (secure_path in effect and no setenv, or PATH wiped) the relative
// call is safe and nothing is reported.
//
// Unsafe sinks (os.system / eval / pickle / YAML.load and similar) are NOT
// implemented: confirming the input is attacker-controlled needs data-flow
// analysis the scanner cannot do without a high false-positive rate, which
// LESSONS-LEARNED forbids. See docs/T-01 "Not reported".

// shellBuiltins are commands the shell runs itself, so they are not resolved via
// PATH and cannot be hijacked. Only a command NOT on this list (and not a
// function the script defines) is a relative-PATH hijack vector.
var shellBuiltins = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"for": true, "while": true, "until": true, "do": true, "done": true,
	"case": true, "esac": true, "in": true, "function": true, "select": true,
	"return": true, "exit": true, "break": true, "continue": true, "shift": true,
	"echo": true, "printf": true, "read": true, "cd": true, "pwd": true,
	"test": true, "true": true, "false": true, "set": true, "unset": true,
	"export": true, "local": true, "readonly": true, "declare": true, "typeset": true,
	"eval": true, "exec": true, "source": true, "alias": true, "unalias": true,
	"trap": true, "wait": true, "umask": true, "ulimit": true, "let": true,
	"kill": true, "jobs": true, "fg": true, "bg": true, "type": true, "hash": true,
	"command": true, "builtin": true, "enable": true, "getopts": true, "times": true,
	"caller": true, "compgen": true, "complete": true, "mapfile": true, "readarray": true,
	"pushd": true, "popd": true, "dirs": true, "logout": true, "suspend": true,
	"time": true, "coproc": true, "then;": true,
}

// commandPosRe captures a word used as a command: at the start of a (stripped)
// line or just after a command separator (`;`, `|`, `&`, `(`, `&&`, `||`, a
// backtick, or `$(`). A word containing `/` is an absolute/relative path, not a
// bare command, and is skipped by the `[a-zA-Z_][\w.-]*` shape plus the no-slash
// check below.
// commandSepRe splits a line into simple-command segments. Only a genuine
// command separator starts a new command position - `;`, `|`, `&`, `(`, `{`,
// `}`, a backtick or `$(` - NOT redirections (`<`, `>`), `)` (case patterns), or
// plain spaces.
var commandSepRe = regexp.MustCompile(`&&|\|\||\$\(|[;&|(` + "`" + `{}]`)

// assignRe matches a leading shell variable assignment (VAR=... prefix of a
// simple command), which is not itself a command.
var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// commandLeadKeywords are shell keywords that precede a command on the same
// simple-command segment; the real command is the next word. Loop/case headers
// ("for", "case", "select", "in") are handled explicitly in scanShellCommands.
var commandLeadKeywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "while": true,
	"until": true, "do": true, "function": true, "time": true, "!": true, "{": true,
}

// funcDefRe captures a shell function definition name, so a call to a function
// the script defines is not mistaken for an external command.
var funcDefRe = regexp.MustCompile(`(?m)^\s*(?:function\s+)?([a-zA-Z_][a-zA-Z0-9_-]*)\s*\(\s*\)`)

// funcHeaderStartRe matches a leading "name()" function definition header.
var funcHeaderStartRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*\s*\(\s*\)`)

// heredocOpRe matches here-strings (<<<) and heredoc redirections (<<, <<-, <<~)
// with a bare or quoted delimiter. Matches starting with "<<<" are skipped.
var heredocOpRe = regexp.MustCompile(`<<<|<<([-~]?)\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z0-9_.-]+))`)

// redirRe matches shell redirections and their target words (excluding heredocs,
// which stripHeredocs removes first).
var redirRe = regexp.MustCompile(`[0-9]*[<>]&[0-9-]+|(?:&>>?|[0-9]*>>?|[0-9]*<>|<<<|[0-9]*<)\s*(?:'[^']*'|"[^"]*"|[^\s;|&]+)`)

// relativeCommandCaps returns a shell capability when a readable shell script
// permitted via sudo invokes a relative command and the invoker controls the
// PATH it runs with (pathRoute), so the command is hijackable.
func relativeCommandCaps(t probe.Target, policy Policy, user string, cmnd Cmnd, victim string) []probe.Capability {
	route, ok := pathRoute(t, policy, user, cmnd)
	if !ok {
		return nil // the caller does not control PATH: relative calls are safe
	}
	spec := cmnd.Spec
	prog := firstWord(spec)
	if !strings.HasPrefix(prog, "/") {
		return nil
	}
	// Only a readable script sudo runs directly with a /bin/sh or /bin/bash
	// shebang. (A script sudo execs directly must carry a shebang; other
	// interpreters resolve modules, not PATH commands, and `sudo bash x.sh` -
	// where the script is an argument, not the program - is a documented limit.)
	body, err := t.Read(prog)
	if err != nil {
		return nil // unreadable: cannot confirm a relative call
	}
	if sh := shebangInterpreter(t, prog); sh != "sh" && sh != "bash" {
		return nil
	}
	cmd, ok := firstRelativeCommand(body)
	if !ok {
		return nil
	}
	runas := ""
	if victim != "" && victim != "root" && victim != "ALL" {
		runas = "-u " + victim + " "
	}
	plant := "mkdir -p /tmp/val && printf '#!/bin/sh\\n/bin/sh' > /tmp/val/" + cmd +
		" && chmod +x /tmp/val/" + cmd + " && "
	var hijack string
	if route == pathRouteSetenv {
		hijack = plant + "sudo " + runas + "PATH=/tmp/val:$PATH " + spec +
			"   # script runs '" + cmd + "' by relative name and sudo lets the caller set PATH (setenv)"
	} else {
		hijack = plant + "PATH=/tmp/val:$PATH sudo " + runas + spec +
			"   # script runs '" + cmd + "' by relative name; no secure_path applies and sudo keeps the caller's PATH"
	}
	return []probe.Capability{{Kind: "shell", Command: hijack}}
}

// firstRelativeCommand returns the first external command a shell script invokes
// by a bare (relative) name - skipping shell builtins, keywords, functions the
// script defines, variable assignments, heredoc bodies, redirections, and
// for/select/case headers while still scanning $(...) and `...` command
// substitutions - or ok=false if none is found.
func firstRelativeCommand(body string) (string, bool) {
	funcs := map[string]bool{}
	for _, m := range funcDefRe.FindAllStringSubmatch(body, -1) {
		funcs[m[1]] = true
	}
	stripped := stripHeredocs(stripShellComments(body))
	queue := []string{stripped}
	for qi := 0; qi < len(queue); qi++ {
		if cmd, ok := scanShellCommands(queue[qi], funcs, &queue); ok {
			return cmd, true
		}
	}
	return "", false
}

type heredocPending struct {
	delim     string
	stripTabs bool
}

// stripHeredocs removes heredoc bodies and their "<<[-~]DELIM" operators from
// comment-stripped shell text, leaving here-strings ("<<<") untouched.
func stripHeredocs(text string) string {
	lines := strings.Split(text, "\n")
	var out []string
	var pending []heredocPending
	for _, line := range lines {
		if len(pending) > 0 {
			cmp := strings.TrimRight(line, "\r")
			if pending[0].stripTabs {
				cmp = strings.TrimLeft(cmp, "\t")
			}
			if cmp == pending[0].delim {
				pending = pending[1:]
			}
			continue
		}
		var b strings.Builder
		last := 0
		for _, loc := range heredocOpRe.FindAllStringSubmatchIndex(line, -1) {
			start, end := loc[0], loc[1]
			if strings.HasPrefix(line[start:end], "<<<") || (start > 0 && line[start-1] == '<') {
				continue // here-string or part of a longer '<' run
			}
			b.WriteString(line[last:start])
			b.WriteByte(' ')
			last = end
			opMod := ""
			if loc[2] >= 0 {
				opMod = line[loc[2]:loc[3]]
			}
			delim := ""
			for _, grp := range [][2]int{{loc[4], loc[5]}, {loc[6], loc[7]}, {loc[8], loc[9]}} {
				if grp[0] >= 0 {
					delim = line[grp[0]:grp[1]]
					break
				}
			}
			pending = append(pending, heredocPending{
				delim:     delim,
				stripTabs: opMod == "-" || opMod == "~",
			})
		}
		b.WriteString(line[last:])
		out = append(out, b.String())
	}
	return strings.Join(out, "\n")
}

// extractCmdSubsts replaces $(...) and `...` command substitutions (outside
// single quotes) with empty quotes and returns the extracted inner bodies so
// they are still scanned as commands. Arithmetic expansions $((...)) are skipped.
func extractCmdSubsts(s string) (string, []string) {
	var out strings.Builder
	var subs []string
	inSingle := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && !inSingle && i+1 < len(s) {
			out.WriteByte(c)
			out.WriteByte(s[i+1])
			i++
			continue
		}
		if c == '\'' {
			inSingle = !inSingle
			out.WriteByte(c)
			continue
		}
		if !inSingle && c == '$' && i+1 < len(s) && s[i+1] == '(' {
			if i+2 < len(s) && s[i+2] == '(' {
				// Arithmetic expansion $((...)): skip past matching '))'.
				end := findDoubleParenEnd(s, i+3)
				if end > 0 {
					out.WriteString(`""`)
					i = end
					continue
				}
			}
			if end := findMatchingParen(s, i+2); end > 0 {
				subs = append(subs, s[i+2:end])
				out.WriteString(`""`)
				i = end
				continue
			}
		}
		if !inSingle && c == '`' {
			if end := findClosingBacktick(s, i+1); end > 0 {
				subs = append(subs, s[i+1:end])
				out.WriteString(`""`)
				i = end
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String(), subs
}

func findDoubleParenEnd(s string, start int) int {
	depth := 1
	for i := start; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				if i+1 < len(s) && s[i+1] == ')' {
					return i + 1
				}
				return i
			}
		}
	}
	return -1
}

func findMatchingParen(s string, start int) int {
	depth := 1
	inSingle, inDouble := false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if c == '\\' && !inSingle && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findClosingBacktick(s string, start int) int {
	for i := start; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '`' {
			return i
		}
	}
	return -1
}

// indexUnquotedByte returns the index of the first unquoted occurrence of target
// in s, or -1 if none exists.
func indexUnquotedByte(s string, target byte) int {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && !inSingle && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && c == target {
			return i
		}
	}
	return -1
}

// nextShellSep returns the index and text of the earliest unquoted shell command
// separator in s, or (-1, "") if none is present.
func nextShellSep(s string) (int, string) {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && !inSingle && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		switch {
		case strings.HasPrefix(s[i:], ";;&"):
			return i, ";;&"
		case strings.HasPrefix(s[i:], ";;"):
			return i, ";;"
		case strings.HasPrefix(s[i:], ";&"):
			return i, ";&"
		case strings.HasPrefix(s[i:], "&&"):
			return i, "&&"
		case strings.HasPrefix(s[i:], "||"):
			return i, "||"
		case c == ';' || c == '|' || c == '&' || c == '{' || c == '}' || c == '(' || c == '`' || c == ')':
			return i, s[i : i+1]
		}
	}
	return -1, ""
}

// skipCaseHeader consumes the "case <word> in" header from s (after the leading
// "case" keyword has been stripped) and returns the remaining text on the line.
func skipCaseHeader(s string) string {
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			return ""
		}
		if s[i] == ';' {
			return s[i+1:]
		}
		start := i
		inSingle, inDouble := false, false
		for i < len(s) {
			c := s[i]
			if c == '\\' && !inSingle && i+1 < len(s) {
				i += 2
				continue
			}
			if c == '\'' && !inDouble {
				inSingle = !inSingle
				i++
				continue
			}
			if c == '"' && !inSingle {
				inDouble = !inDouble
				i++
				continue
			}
			if !inSingle && !inDouble && (c == ' ' || c == '\t' || c == ';') {
				break
			}
			i++
		}
		tok := s[start:i]
		if tok == "in" {
			return s[i:]
		}
	}
	return ""
}

// stripRedirections removes shell redirection operators and their targets from a
// simple-command segment.
func stripRedirections(seg string) string {
	return redirRe.ReplaceAllString(seg, " ")
}

// firstWordToken splits off the first whitespace-delimited token from s.
func firstWordToken(s string) (word, rest string) {
	s = strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

func scanShellCommands(src string, funcs map[string]bool, queue *[]string) (string, bool) {
	mainText, subs := extractCmdSubsts(src)
	*queue = append(*queue, subs...)

	// caseStack tracks whether each active "case ... esac" block is currently
	// awaiting a pattern label ("pat)").
	var caseStack []bool

	for _, line := range strings.Split(mainText, "\n") {
		rem := line
		for {
			rem = strings.TrimLeft(rem, " \t")
			if rem == "" {
				break
			}
			if len(caseStack) > 0 && caseStack[len(caseStack)-1] {
				tok, afterTok := firstWordToken(rem)
				if tok == "esac" || strings.HasPrefix(rem, "esac;") {
					caseStack = caseStack[:len(caseStack)-1]
					rem = strings.TrimPrefix(rem, "esac")
					continue
				}
				if tok == "in" {
					rem = afterTok
					continue
				}
				// Strip case pattern label (e.g. "start|restart)") before any
				// separator split so '|' inside a pattern is not mistaken for a pipe.
				if pIdx := indexUnquotedByte(rem, ')'); pIdx >= 0 {
					caseStack[len(caseStack)-1] = false
					rem = rem[pIdx+1:]
					continue
				}
				break // multiline pattern without ')' yet
			}

			// Skip a "name()" function definition header before splitting on '('.
			if loc := funcHeaderStartRe.FindStringIndex(rem); loc != nil {
				rem = rem[loc[1]:]
				continue
			}

			var seg, sep string
			if idx, s := nextShellSep(rem); idx >= 0 {
				seg, sep = rem[:idx], s
				rem = rem[idx+len(s):]
			} else {
				seg, rem = rem, ""
			}

			seg = stripRedirections(seg)
			fields := strings.Fields(seg)
			i := 0
			skipSeg := false
			for i < len(fields) {
				tok := fields[i]
				lower := strings.ToLower(tok)
				if assignRe.MatchString(tok) {
					i++
					continue
				}
				if lower == "function" {
					skipSeg = true // skip "function name [()]" header
					break
				}
				if commandLeadKeywords[lower] {
					i++
					continue
				}
				if lower == "for" || lower == "select" {
					skipSeg = true // skip "for/select var [in ...]" header
					break
				}
				if lower == "case" {
					caseStack = append(caseStack, true)
					// Rebuild the rest of the segment + unread remainder to locate "in".
					tail := strings.Join(fields[i+1:], " ")
					if sep != "" {
						tail += sep + rem
					} else {
						tail += rem
					}
					rem = skipCaseHeader(tail)
					skipSeg = true
					break
				}
				if lower == "esac" {
					if len(caseStack) > 0 {
						caseStack = caseStack[:len(caseStack)-1]
					}
					i++
					continue
				}
				break
			}
			if !skipSeg && i < len(fields) {
				word := fields[i]
				if !strings.ContainsAny(word, "/$\"'=") && isCommandWord(word) {
					lower := strings.ToLower(word)
					if !shellBuiltins[lower] && !funcs[word] {
						return word, true
					}
				}
			}
			if (sep == ";;" || sep == ";&" || sep == ";;&") && len(caseStack) > 0 {
				caseStack[len(caseStack)-1] = true
			}
		}
	}
	return "", false
}

// isCommandWord reports whether a token looks like a bare command name (letters,
// digits, _, -, ., +) rather than a redirection, operator or variable.
func isCommandWord(w string) bool {
	if w == "" {
		return false
	}
	for _, r := range w {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.' || r == '+':
		default:
			return false
		}
	}
	// Must start with a letter or underscore to be a command name.
	c := w[0]
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
