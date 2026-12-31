// Package sudorules parses the sudoers policy once and runs the two checks that
// read it: T-01 (a rule that lets a user become root or another user) and T-02
// (LD_PRELOAD kept across sudo). It replaces the old analyzer/sudo packages,
// which missed rules with no run-as list, rules granted to groups, command
// aliases, and panicked when /etc/sudoers.d was absent.
package sudorules

import (
	"net"
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

const (
	mainFile  = "/etc/sudoers"
	dropInDir = "/etc/sudoers.d"
)

// Cmnd is one command a rule grants, after alias expansion.
type Cmnd struct {
	Spec         string // absolute path (maybe with args), or "ALL"
	NoExec       bool   // runs under NOEXEC: sudo blocks it from exec()ing a new process
	Setenv       bool   // runs under SETENV: the caller may set env vars (e.g. LD_PRELOAD) on the command line
	ExecExplicit bool   // carried an explicit EXEC: tag, which re-enables exec even under a global "Defaults noexec"
	NoSetenv     bool   // carried an explicit NOSETENV: tag, which overrides "Defaults setenv" for this command
	NoPasswd     bool   // runs under NOPASSWD: (tags carry forward until a PASSWD: tag resets them)
}

// Rule is one parsed user specification, after alias expansion.
type Rule struct {
	Users     []string // who the rule applies to: "bob", "%devs", "ALL" (negated "!user" removed)
	Host      []string // the host list (ALL, hostname, FQDN, IP, CIDR, +netgroup); empty means unparsed
	RunAs     []string // the run-as list; empty means root (sudo's default)
	RunAsSelf bool     // the run-as parens named a group but no user: runs as the invoker, NOT root
	Cmnds     []Cmnd   // the commands granted (negated "!cmd" denies go in Denied)
	Denied    []string // command specs this rule DENIES ("!cmd"); applied last-match-wins in analyze
	NoPasswd  bool     // the grant needs no password
	Raw       string   // the original line, for the evidence string
}

// Policy is everything the two checks need from the sudoers files.
type Policy struct {
	Rules         []Rule
	PreloadKept   bool            // an unscoped "Defaults env_keep" preserves LD_PRELOAD or LD_LIBRARY_PATH for every user
	PreloadScopes map[string]bool // per-"Defaults:scope" effective keep (global + that scope's lines), keyed by the raw scope token (user, %group, or ALL); overrides PreloadKept for that scope
	// InterpKept / InterpScopes track the code-loading interpreter variables
	// (PYTHONPATH, PERL5LIB, ...) preserved by env_keep, in the same per-var,
	// per-scope form as Preload* above. T-02 reports one of these only when a
	// permitted command actually runs the matching interpreter (envvars.go).
	InterpKept   map[string]bool            // global env_keep: variable name -> kept
	InterpScopes map[string]map[string]bool // "Defaults:scope" -> variable name -> kept, recorded only where it differs from InterpKept
	SetenvKept   bool                       // an unscoped "Defaults setenv" lets every user pass LD_PRELOAD (and any env var) on the sudo command line, even without env_keep
	SetenvScopes map[string]bool            // per-"Defaults:scope" effective setenv, keyed like PreloadScopes; overrides SetenvKept for that scope
	GlobalNoExec bool                       // a global "Defaults noexec" or "Defaults intercept" blocks exec break-outs for every command
	NoExecScopes map[string]bool            // per-"Defaults:scope" effective noexec/intercept, keyed like PreloadScopes; overrides GlobalNoExec for that invoker
	NoExecCmds   map[string]bool            // per-"Defaults!cmd" effective noexec/intercept, keyed by the command spec it scopes
	// SecurePath* record whether "Defaults secure_path=" is in effect. When it is,
	// sudo overrides the caller's PATH, so a relative command inside a sudo-run
	// script cannot be hijacked (VM-verified: secure_path wins even over env_keep
	// += PATH). When unset, sudo uses the caller's PATH, so relative commands in a
	// readable sudo script are hijackable (the Previse case).
	SecurePathSet    bool            // a global "Defaults secure_path=" is present
	SecurePathScopes map[string]bool // per-"Defaults:scope" presence, overriding the global for that invoker
	// PathKept* record whether the caller's exported PATH survives into the
	// command: under env_reset only when env_keep still matches PATH, under
	// !env_reset unless env_delete/env_check matches it. The Defaults are replayed
	// on top of the installed sudo's compiled-in baseline ("sudo -V" as root,
	// else upstream's defaults), see pathenv.go. RHEL/CentOS stock sudoers
	// replaces env_keep with "Defaults env_keep = ..." and so drops PATH.
	PathKept       bool
	PathKeptScopes map[string]bool // per-"Defaults:scope" effective PathKept, recorded only where it differs
	ExemptGroup    string          // effective exempt_group: secure_path does not apply to its members
	Readable       bool            // the policy could be determined (file read, or sudo -l)
	Partial        bool            // only readable drop-ins were parsed: /etc/sudoers was unreadable and sudo -n -l gave nothing
	ViaSudoL       bool            // determined from "sudo -l", not the files (current user only)
	Source         string          // where the rules came from, for the finding path
}

var sudoTags = map[string]bool{
	"NOPASSWD": true, "PASSWD": true, "NOEXEC": true, "EXEC": true,
	"SETENV": true, "NOSETENV": true, "LOG_INPUT": true, "NOLOG_INPUT": true,
	"LOG_OUTPUT": true, "NOLOG_OUTPUT": true, "FOLLOW": true, "NOFOLLOW": true,
	"MAIL": true, "NOMAIL": true, "INTERCEPT": true, "NOINTERCEPT": true,
}

// sudoersHonoured reports whether sudo would load a sudoers file in its current
// state (owned by uid 0, not world-writable, group-writable only by group root).
// A missing file returns true so the normal read path handles its absence.
func sudoersHonoured(t probe.Target, p string) bool {
	perm, ok, _ := t.StatFile(p)
	if !ok {
		return true
	}
	return probe.TrustSudo.Honours(perm)
}

// Parse reads /etc/sudoers and the valid files in /etc/sudoers.d and returns the
// policy. Files whose names sudo ignores (a dot or a trailing ~) are skipped, and
// so are files sudo refuses for bad ownership or mode, so their contents never
// produce a false finding.
func Parse(t probe.Target) Policy {
	var policy Policy
	var content strings.Builder

	mainReadable := false
	// Files already pulled in through an #include/@include or
	// #includedir/@includedir directive (includes.go), so the /etc/sudoers.d pass
	// below does not read one twice.
	seen := map[string]bool{mainFile: true}
	// Only read a sudoers source sudo itself would honour. sudo refuses a file that
	// is world-writable, not owned by root, or group-writable by a non-root group,
	// and ignores its rules entirely (a world-writable /etc/sudoers disables sudo
	// outright). Parsing such a file would report NOPASSWD rules that never take
	// effect. A skipped main file leaves mainReadable false, so the sudo -l fallback
	// runs and the outcome is "error" rather than a fabricated policy.
	if sudoersHonoured(t, mainFile) {
		if main, err := t.Read(mainFile); err == nil {
			mainReadable = true
			content.WriteString(expandIncludes(t, main, mainFile, 0, seen))
			content.WriteString("\n")
		}
	}
	dropInActive := false
	for _, entry := range t.Entries(dropInDir) {
		if entry.IsDir() || ignored(entry.Name()) {
			continue
		}
		fragPath := dropInDir + "/" + entry.Name()
		if seen[fragPath] {
			continue // already read inline through the main file's #includedir
		}
		if !sudoersHonoured(t, fragPath) {
			continue // sudo ignores this drop-in, so its rules are not live
		}
		if frag, err := t.Read(fragPath); err == nil {
			seen[fragPath] = true
			if hasActiveSudoersContent(frag) {
				dropInActive = true
			}
			content.WriteString(expandIncludes(t, frag, fragPath, 1, seen))
			content.WriteString("\n")
		}
	}
	policy.Readable = mainReadable

	// If no sudoers file could be read (the usual case for an unprivileged user,
	// since /etc/sudoers is 0440 root:root), fall back to "sudo -n -l". sudo runs
	// setuid-root, so it reports the current user's effective rules - with groups
	// and aliases already expanded - without us reading the file.
	//
	// -n keeps it from prompting for a password. Under sudo's default listpw=any,
	// the result is all-or-nothing for the current user's OWN rules: if at least one
	// of their rules is NOPASSWD, "sudo -n -l" lists ALL of them, password-gated ones
	// included; if none are NOPASSWD, it prints nothing and exits non-zero, so
	// parseSudoL yields ok=false and the check reports Unavailable. There is no
	// partial result. What a foothold genuinely cannot see this way is OTHER users'
	// rules - those need the sudoers file, i.e. root. (Verified on sudo 1.9.17p2.)
	//
	// The fallback runs whenever /etc/sudoers itself is unreadable, even if some
	// drop-ins could be read: a world-readable /etc/sudoers.d/* fragment is only
	// part of the policy, and treating it as the whole policy hid the user's own
	// rules in the unreadable files (VM-verified on Ubuntu 16.04, 2026-12-21).
	if !mainReadable {
		if out, err := t.Command("sudo", "-n", "-l"); err == nil {
			if rules, preload, interp, setenv, noExec, _, dtext, ok := parseSudoL(out); ok {
				policy.Readable = true
				policy.ViaSudoL = true
				policy.Source = "sudo -l"
				policy.Rules = rules
				policy.PreloadKept = preload
				policy.InterpKept = interp
				policy.SetenvKept = setenv
				policy.GlobalNoExec = noExec
				// sudo -l prints the Defaults already resolved for this user; the
				// compiled-in baseline is only visible to root, so upstream's is
				// assumed when it is not (pathenv.go).
				base := observeBaseline(t)
				policy.SecurePathSet = securePathFrom(dtext, base.SecurePath)
				policy.PathKept = pathKeptIn(dtext, base)
				policy.ExemptGroup = exemptGroupIn(dtext, base.ExemptGroup)
				return policy
			}
		}
		if !dropInActive {
			return policy
		}
		// Neither the main file nor sudo -l: analyse the readable drop-ins, but
		// mark the result partial so a clean outcome is reported as "error".
		policy.Readable = true
		policy.Partial = true
	}

	policy.Source = mainFile
	lines := logicalLines(content.String())

	aliases := collectAliases(lines)
	var globalDefaults strings.Builder
	scopedDefaults := map[string]*strings.Builder{}    // "Defaults:scope" text, per user scope token
	cmdScopedDefaults := map[string]*strings.Builder{} // "Defaults!cmd" text, per command spec
	for _, line := range lines {
		if strings.HasPrefix(line, "Defaults") {
			// Only unscoped "Defaults" apply to every user. Scoped forms
			// (Defaults:user, Defaults!cmd, Defaults@host, Defaults>runas) bind to a
			// specific user, command, host or run-as target, so an env_keep or
			// noexec there must not be read as a global setting - doing so flagged a
			// per-user env_keep as if it preserved LD_PRELOAD for everyone.
			if isGlobalDefaults(line) {
				globalDefaults.WriteString(line + " ")
			} else if users, rest, ok := defaultsUserScope(line); ok {
				// "Defaults:user" (and "Defaults:%group", "Defaults:ALL") binds to
				// the user RUNNING sudo. An env_keep here really does preserve
				// LD_PRELOAD - for that user only - so it is a genuine escalation
				// path for that user's own rules, which the global-only reading
				// dropped entirely.
				for _, u := range users {
					if scopedDefaults[u] == nil {
						scopedDefaults[u] = &strings.Builder{}
					}
					scopedDefaults[u].WriteString(rest + " ")
				}
			} else if cmds, rest, ok := defaultsCmdScope(line, aliases); ok {
				// "Defaults!cmd ..." binds to a command. A noexec/intercept here
				// blocks exec break-outs for that command only - needed so a GTFOBins
				// grant with a per-command noexec is not reported as exec-capable.
				for _, c := range cmds {
					if cmdScopedDefaults[c] == nil {
						cmdScopedDefaults[c] = &strings.Builder{}
					}
					cmdScopedDefaults[c].WriteString(rest + " ")
				}
			}
			continue
		}
		if isAliasDef(line) {
			continue
		}
		policy.Rules = append(policy.Rules, parseUserSpec(line, aliases)...)
	}
	resolveUIDTokens(t, policy.Rules)
	// Evaluate the global Defaults together, in order, so a later "env_keep -=" or
	// "env_keep =" can undo an earlier "env_keep +=".
	defaults := globalDefaults.String()
	policy.PreloadKept = preloadKeptIn(defaults)
	policy.InterpKept = envKeptSet(defaults, interpEnvVarNames)
	policy.SetenvKept = defaultsFlagOn(defaults, "setenv")
	policy.GlobalNoExec = noExecIn(defaults)
	// PATH handling is replayed on top of the installed sudo's compiled-in
	// baseline (env_reset, env_keep, a --with-secure-path build), with any setting
	// a root-scoped Defaults could have leaked into "sudo -V" reset to upstream.
	base := observeBaseline(t).sanitizedFor(rootScopedText(t, scopedDefaults))
	policy.SecurePathSet = securePathFrom(defaults, base.SecurePath)
	policy.PathKept = pathKeptIn(defaults, base)
	policy.ExemptGroup = exemptGroupIn(defaults, base.ExemptGroup)

	// A scoped user sees the global Defaults first, then their own scoped lines, so
	// the effective keep is both evaluated together in that order (a scoped
	// "env_keep -=" can undo a global "+=", and vice versa). Record only scopes
	// whose effective value differs from the global default, so PreloadScopes stays
	// small and an absent key means "same as global".
	for scope, b := range scopedDefaults {
		scoped := defaults + b.String()
		if effective := preloadKeptIn(scoped); effective != policy.PreloadKept {
			if policy.PreloadScopes == nil {
				policy.PreloadScopes = map[string]bool{}
			}
			policy.PreloadScopes[scope] = effective
		}
		if effective := defaultsFlagOn(scoped, "setenv"); effective != policy.SetenvKept {
			if policy.SetenvScopes == nil {
				policy.SetenvScopes = map[string]bool{}
			}
			policy.SetenvScopes[scope] = effective
		}
		if effective := noExecIn(scoped); effective != policy.GlobalNoExec {
			if policy.NoExecScopes == nil {
				policy.NoExecScopes = map[string]bool{}
			}
			policy.NoExecScopes[scope] = effective
		}
		if effective := pathKeptIn(scoped, base); effective != policy.PathKept {
			if policy.PathKeptScopes == nil {
				policy.PathKeptScopes = map[string]bool{}
			}
			policy.PathKeptScopes[scope] = effective
		}
		if effective := securePathFrom(scoped, base.SecurePath); effective != policy.SecurePathSet {
			if policy.SecurePathScopes == nil {
				policy.SecurePathScopes = map[string]bool{}
			}
			policy.SecurePathScopes[scope] = effective
		}
		// Per-scope interpreter env_keep: record only variables whose kept state
		// differs from the global value for this scope.
		scopedInterp := envKeptSet(scoped, interpEnvVarNames)
		for _, v := range interpEnvVarNames {
			if scopedInterp[v] != policy.InterpKept[v] {
				if policy.InterpScopes == nil {
					policy.InterpScopes = map[string]map[string]bool{}
				}
				if policy.InterpScopes[scope] == nil {
					policy.InterpScopes[scope] = map[string]bool{}
				}
				policy.InterpScopes[scope][v] = scopedInterp[v]
			}
		}
	}
	// Per-command "Defaults!cmd noexec": the command sees the global Defaults first,
	// then its own scoped line. Record only where the effective value differs.
	for cmd, b := range cmdScopedDefaults {
		if effective := noExecIn(defaults + b.String()); effective != policy.GlobalNoExec {
			if policy.NoExecCmds == nil {
				policy.NoExecCmds = map[string]bool{}
			}
			policy.NoExecCmds[cmd] = effective
		}
	}

	// Drop rules that provably do not apply to THIS host (a grant scoped to another
	// host, IP or network). Anything the scanner cannot resolve (netgroups, aliases,
	// an undeterminable local identity) is kept, so a rule that does apply is never
	// silently hidden.
	kept := policy.Rules[:0]
	for _, r := range policy.Rules {
		if hostApplies(t, r.Host) {
			kept = append(kept, r)
		}
	}
	policy.Rules = kept
	return policy
}

// noExecIn reports whether noexec or intercept is effectively enabled in Defaults text.
func noExecIn(text string) bool {
	return defaultsFlagOn(text, "noexec") || defaultsFlagOn(text, "intercept")
}

// parseSudoL parses the output of "sudo -l" into rules for the current user. The
// relevant part looks like:
//
//	Matching Defaults entries for alice on host:
//	    env_reset, env_keep+=LD_PRELOAD, ...
//
//	User alice may run the following commands on host:
//	    (root) NOPASSWD: /usr/bin/find
//	    (ALL : ALL) ALL
//
// ok is false when the output is not a recognisable listing (e.g. "sudo: a
// password is required"), so the caller can keep reporting an Error.
func parseSudoL(output string) (rules []Rule, preloadKept bool, interpKept map[string]bool, setenvKept, globalNoExec, securePathSet bool, defaultsText string, ok bool) {
	user := "the current user"
	inCmds, inDefaults := false, false
	var defaults strings.Builder

	for _, raw := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\t", " "))
		switch {
		case strings.HasPrefix(trimmed, "Matching Defaults entries"):
			inDefaults, inCmds = true, false
			continue
		case strings.Contains(trimmed, "may run the following commands"):
			inDefaults, inCmds, ok = false, true, true
			if f := strings.Fields(trimmed); len(f) >= 2 && f[0] == "User" {
				user = f[1]
			}
			continue
		}
		switch {
		case inDefaults:
			if trimmed == "" {
				inDefaults = false
				continue
			}
			defaults.WriteString(trimmed + " ")
		case inCmds && trimmed != "":
			rules = append(rules, parseSudoLRule(trimmed, user)...)
		}
	}
	// "sudo -l" prints the Defaults already resolved for the current user, so the
	// whole block is effective for them: a noexec/intercept here applies to every
	// command they may run.
	d := defaults.String()
	preloadKept = preloadKeptIn(d)
	interpKept = envKeptSet(d, interpEnvVarNames)
	setenvKept = defaultsFlagOn(d, "setenv")
	globalNoExec = defaultsFlagOn(d, "noexec") || defaultsFlagOn(d, "intercept")
	securePathSet = securePathIn(d)
	return rules, preloadKept, interpKept, setenvKept, globalNoExec, securePathSet, d, ok
}

// parseSudoLRule parses one "(runas) [TAG:] command" line from "sudo -l".
func parseSudoLRule(line, user string) []Rule {
	var runas []string
	runAsSelf := false
	rest := line
	if strings.HasPrefix(line, "(") {
		if c := strings.IndexByte(line, ')'); c > 0 {
			inside := line[1:c]
			hadGroup := false
			if colon := strings.IndexByte(inside, ':'); colon >= 0 {
				inside = inside[:colon] // drop the ":group" half of "(user : group)"
				hadGroup = true
			}
			for _, u := range strings.Split(inside, ",") {
				if u = strings.TrimSpace(u); u != "" {
					runas = append(runas, u)
				}
			}
			if hadGroup && len(runas) == 0 {
				runAsSelf = true // "(:group)": runs as the invoker, not root
			}
			rest = strings.TrimSpace(line[c+1:])
		}
	}
	cmnds, denied, noPasswd := parseCmndSpec(rest, map[string][]string{})
	if len(cmnds) == 0 && len(denied) == 0 {
		return nil
	}
	return []Rule{{Users: []string{user}, RunAs: runas, RunAsSelf: runAsSelf, Cmnds: cmnds, Denied: denied, NoPasswd: noPasswd, Raw: line}}
}

// ignored is sudo's rule for /etc/sudoers.d file names.
func ignored(name string) bool {
	return strings.HasSuffix(name, "~") || strings.Contains(name, ".")
}

// hasActiveSudoersContent reports whether a sudoers file contains at least one
// non-empty, non-comment line. Comments-only files such as /etc/sudoers.d/README
// expose no sudoers policy even when readable by non-root users.
func hasActiveSudoersContent(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" && !isCommentLine(trimmed) {
			return true
		}
	}
	return false
}

// logicalLines strips comments, blank lines and (already expanded) include
// directives, and joins backslash continuations. A line that starts with a
// "#uid" user token ("#1004 ALL=...") is a user specification, not a comment.
func logicalLines(content string) []string {
	var lines []string
	var pending string
	for _, raw := range strings.Split(content, "\n") {
		line := strings.ReplaceAll(raw, "\t", " ")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || isCommentLine(trimmed) || isIncludeLine(trimmed) {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			pending += strings.TrimSuffix(trimmed, "\\") + " "
			continue
		}
		if pending != "" {
			line = pending + trimmed
			pending = ""
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	return lines
}

// loaderVars are the environment variables that turn "a command runnable via
// sudo" into "arbitrary code as the target": preserving either across sudo lets
// an attacker inject a library into the sudo'd program.
var loaderVars = []string{"LD_PRELOAD", "LD_LIBRARY_PATH"}

// envKeepRe captures each "env_keep <op> <list>" clause: the operator (=, +=, -=)
// and the variable list (quoted, or a single bare token as "sudo -l" prints it).
var envKeepRe = regexp.MustCompile(`env_keep\s*(\+=|-=|=)\s*("[^"]*"|[^\s,]+)`)

// securePathRe matches "secure_path=" assignments and "!secure_path" negations
// in Defaults text so securePathIn can evaluate them in order.
var securePathRe = regexp.MustCompile(`(?:\bsecure_path\s*=|!secure_path\b)`)

// securePathIn reports whether Defaults text leaves secure_path enabled. It is
// order-sensitive so a later "!secure_path" (e.g. a scoped Defaults:user
// override after a global Defaults secure_path=...) turns it back off.
func securePathIn(text string) bool {
	set := false
	for _, m := range securePathRe.FindAllString(text, -1) {
		set = !strings.HasPrefix(m, "!")
	}
	return set
}

// preloadKeptIn reports whether the Defaults text leaves LD_PRELOAD or
// LD_LIBRARY_PATH in the environment across sudo. It is operator-aware and
// order-sensitive: "env_keep -= LD_PRELOAD" REMOVES the variable (a hardening
// step), so it must not be read as keeping it, and a later clause overrides an
// earlier one for the same variable.
func preloadKeptIn(text string) bool {
	kept := map[string]bool{}
	for _, m := range envKeepRe.FindAllStringSubmatch(text, -1) {
		op := m[1]
		list := strings.Fields(strings.Trim(m[2], `"`))
		if op == "=" {
			// Plain "env_keep = LIST" REPLACES the whole keep list: a loader
			// variable kept by an earlier "+=" but absent from this list is cleared.
			for _, want := range loaderVars {
				kept[want] = false
			}
		}
		for _, v := range list {
			for _, want := range loaderVars {
				if v == want {
					kept[want] = op != "-=" // "=" or "+=" keeps it; "-=" removes it
				}
			}
		}
	}
	return kept["LD_PRELOAD"] || kept["LD_LIBRARY_PATH"]
}

// isGlobalDefaults reports whether a "Defaults" line is unscoped, i.e. applies to
// every user. The scoped forms are "Defaults:user", "Defaults!cmd",
// "Defaults@host" and "Defaults>runas"; an unscoped line is "Defaults" followed
// by whitespace (or nothing).
func isGlobalDefaults(line string) bool {
	rest := strings.TrimPrefix(line, "Defaults")
	return rest == "" || rest[0] == ' ' || rest[0] == '\t'
}

// defaultsUserScope parses a per-user scoped "Defaults:user ..." line. The scope
// binds to the user(s) running sudo, so it is the only scoped form that can make
// LD_PRELOAD survive into a command. It returns the scope tokens (a
// comma-separated list of users, %groups, or ALL) and the rest of the line (the
// settings). Host (@), run-as (>) and command (!) scopes return ok=false: they do
// not change which invoking user keeps the environment.
func defaultsUserScope(line string) (users []string, rest string, ok bool) {
	const prefix = "Defaults:"
	if !strings.HasPrefix(line, prefix) {
		return nil, "", false
	}
	after := line[len(prefix):]
	sp := strings.IndexAny(after, " \t")
	if sp < 0 {
		return nil, "", false
	}
	for _, u := range strings.Split(after[:sp], ",") {
		if u = strings.TrimSpace(u); u != "" {
			users = append(users, u)
		}
	}
	return users, strings.TrimSpace(after[sp:]), len(users) > 0
}

// defaultsCmdScope parses a per-command scoped "Defaults!cmdspec ..." line,
// returning the command specs it binds to (alias-expanded) and the settings text.
func defaultsCmdScope(line string, aliases map[string][]string) (cmds []string, rest string, ok bool) {
	const prefix = "Defaults!"
	if !strings.HasPrefix(line, prefix) {
		return nil, "", false
	}
	after := line[len(prefix):]
	sp := strings.IndexAny(after, " \t")
	if sp < 0 {
		return nil, "", false
	}
	for _, c := range resolveList(splitTopLevel(after[:sp], ','), aliases) {
		if c = strings.TrimSpace(c); c != "" {
			cmds = append(cmds, c)
		}
	}
	return cmds, strings.TrimSpace(after[sp:]), len(cmds) > 0
}

// hostApplies reports whether a rule with the given host list applies to this host.
// It matches ALL, the short hostname, the FQDN, local IP addresses, and CIDR
// networks covering a local address. Netgroups (+group) and names it cannot resolve
// are treated as a match - the scanner must not hide a rule it cannot disprove. A
// rule is rejected only when every host token is a concrete name/IP/CIDR that is
// resolvable and does not match this host. If the local identity cannot be
// determined at all, every rule is kept.
func hostApplies(t probe.Target, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	names, resolvable := localNames(t)
	ips := localIPs(t)
	if !resolvable && len(ips) == 0 {
		return true // cannot determine our identity: do not hide anything
	}
	for _, tok := range tokens {
		tok = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tok), "!"))
		switch {
		case tok == "":
			continue
		case tok == "ALL" || strings.HasPrefix(tok, "+"):
			return true // ALL, or a netgroup we cannot resolve
		case names[strings.ToLower(tok)]:
			return true
		case net.ParseIP(tok) != nil:
			if ipIn(net.ParseIP(tok), ips) {
				return true
			}
		default:
			if _, cidr, err := net.ParseCIDR(tok); err == nil {
				if cidrCoversAny(cidr, ips) {
					return true
				}
				continue
			}
			// A bare hostname that is not one of ours: as far as we can tell this
			// rule is for another host, so this token does not apply. Keep scanning.
		}
	}
	return false
}

// localNames returns this host's names (short, FQDN, aliases) lowercased, and
// whether a real name could be determined (beyond the localhost fallbacks).
func localNames(t probe.Target) (map[string]bool, bool) {
	names := map[string]bool{"localhost": true, "localhost.localdomain": true}
	resolvable := false
	add := func(s string) {
		for _, f := range strings.Fields(s) {
			if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
				names[f] = true
				resolvable = true
			}
		}
	}
	if s, err := t.Read("/etc/hostname"); err == nil {
		add(s)
	}
	for _, args := range [][]string{{}, {"-f"}, {"-A"}} {
		if out, err := t.Command("hostname", args...); err == nil {
			add(out)
		}
	}
	return names, resolvable
}

// localIPs returns this host's IP addresses, read from "hostname -I".
func localIPs(t probe.Target) []net.IP {
	var ips []net.IP
	if out, err := t.Command("hostname", "-I"); err == nil {
		for _, f := range strings.Fields(out) {
			if ip := net.ParseIP(f); ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

func ipIn(ip net.IP, ips []net.IP) bool {
	for _, local := range ips {
		if local.Equal(ip) {
			return true
		}
	}
	return false
}

func cidrCoversAny(cidr *net.IPNet, ips []net.IP) bool {
	for _, ip := range ips {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// defaultsFlagOn reports whether a boolean "Defaults" flag (e.g. noexec,
// intercept) is enabled in the given Defaults text. The flag may appear among
// comma-separated settings, and a "!flag" turns it off; the last occurrence wins.
func defaultsFlagOn(text, flag string) bool {
	on := false
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ','
	}) {
		switch tok {
		case flag:
			on = true
		case "!" + flag:
			on = false
		}
	}
	return on
}

var aliasKinds = []string{"User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias"}

func isAliasDef(line string) bool {
	for _, kind := range aliasKinds {
		if strings.HasPrefix(line, kind+" ") || strings.HasPrefix(line, kind+"\t") {
			return true
		}
	}
	return false
}

// collectAliases maps every alias name to its fully expanded member list.
func collectAliases(lines []string) map[string][]string {
	raw := map[string]string{}
	for _, line := range lines {
		if !isAliasDef(line) {
			continue
		}
		// "User_Alias ADMINS = alice, bob"
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		head := strings.Fields(line[:eq])
		if len(head) != 2 {
			continue
		}
		raw[head[1]] = strings.TrimSpace(line[eq+1:])
	}

	expanded := map[string][]string{}
	for name := range raw {
		expanded[name] = expandAlias(name, raw, map[string]bool{})
	}
	return expanded
}

// expandAlias resolves an alias name to concrete members, following nested
// aliases and guarding against cycles.
func expandAlias(name string, raw map[string]string, seen map[string]bool) []string {
	body, ok := raw[name]
	if !ok || seen[name] {
		return nil
	}
	seen[name] = true

	var out []string
	for _, token := range splitTopLevel(body, ',') {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if _, nested := raw[token]; nested {
			out = append(out, expandAlias(token, raw, seen)...)
		} else {
			out = append(out, token)
		}
	}
	return out
}

// resolveList expands any alias names inside a comma-separated list to their
// members, leaving concrete names untouched.
func resolveList(items []string, aliases map[string][]string) []string {
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if members, ok := aliases[item]; ok {
			out = append(out, members...)
		} else if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// parseUserSpec parses one "USERLIST HOST=(RUNAS) TAGS: CMNDS" line into rules.
func parseUserSpec(line string, aliases map[string][]string) []Rule {
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return nil
	}

	left := strings.Fields(line[:eq])
	if len(left) < 2 {
		return nil // need at least a user list and a host
	}
	// The last whitespace-separated field before "=" is the host list; everything
	// before it is the user list. Both are comma-lists (host aliases expanded).
	users := dropNegated(resolveList(splitTopLevel(strings.Join(left[:len(left)-1], " "), ','), aliases))
	host := resolveList(splitTopLevel(left[len(left)-1], ','), aliases)

	right := strings.TrimSpace(line[eq+1:])
	runas := []string(nil)
	runAsSelf := false
	if strings.HasPrefix(right, "(") {
		if close := strings.IndexByte(right, ')'); close > 0 {
			runasField := right[1:close]
			// keep only the run-as user list (before an optional ":group")
			if colon := strings.IndexByte(runasField, ':'); colon >= 0 {
				runasField = runasField[:colon]
			}
			runas = resolveList(splitTopLevel(runasField, ','), aliases)
			if len(runas) == 0 {
				// "(:group)" (or "( : group)"): the run-as USER is the invoker, only
				// the group changes - this is NOT a change of run-as user to root.
				runAsSelf = true
			}
			right = strings.TrimSpace(right[close+1:])
		}
	}

	// The remainder is the command spec. We do NOT split it on ':' to separate
	// multiple "host=cmnd" specs: the tag syntax (NOPASSWD:, SETENV:, ...) also
	// uses a colon, and splitting there produced bogus "NOPASSWD" commands.
	// Multiple host specs on one line are rare; parseCmndSpec handles the tags.
	cmnds, denied, noPasswd := parseCmndSpec(right, aliases)
	if len(cmnds) == 0 && len(denied) == 0 {
		return nil
	}
	return []Rule{{
		Users:     users,
		Host:      host,
		RunAs:     runas,
		RunAsSelf: runAsSelf,
		Cmnds:     cmnds,
		Denied:    denied,
		NoPasswd:  noPasswd,
		Raw:       strings.TrimSpace(line),
	}}
}

// dropNegated removes "!user" tokens from a user list: a negated user is excluded
// from the grant, so it must not be reported as an actor (the old code kept the
// literal "!bob" as a name).
func dropNegated(users []string) []string {
	var out []string
	for _, u := range users {
		if strings.HasPrefix(strings.TrimSpace(u), "!") {
			continue
		}
		out = append(out, u)
	}
	return out
}

// parseCmndSpec reads the command portion after "=", pulling off tags such as
// NOPASSWD: and NOEXEC: and expanding Cmnd_Alias names. Tags carry forward to the
// commands that follow them (sudoers semantics), so NOEXEC: is tracked as a
// running state and recorded per command. Negated specs ("!cmd") are denials, not
// grants, and are dropped so a denied command is never reported as runnable.
func parseCmndSpec(spec string, aliases map[string][]string) (cmnds []Cmnd, denied []string, noPasswd bool) {
	noExec := false
	cmdNoPasswd := false
	intercept := false
	setenv := false
	noSetenv := false
	execExplicit := false
	for _, part := range splitTopLevel(spec, ',') {
		part = strings.TrimSpace(part)
		// strip leading tags and inline (runas) overrides. Tags may be concatenated
		// with no space between them ("SETENV:NOPASSWD: /usr/bin/id"), so peel one
		// leading "TAG:" at a time rather than splitting on the first space.
		for {
			if strings.HasPrefix(part, "(") {
				if close := strings.IndexByte(part, ')'); close >= 0 {
					part = strings.TrimSpace(part[close+1:])
					continue
				}
			}
			colon := strings.IndexByte(part, ':')
			if colon < 0 {
				break
			}
			head := strings.ToUpper(strings.TrimSpace(part[:colon]))
			// A tag token has no whitespace before its colon (otherwise the colon
			// belongs to a command path or argument, not a tag).
			if head == "" || strings.ContainsAny(head, " \t") || !sudoTags[head] {
				break
			}
			switch head {
			case "NOPASSWD":
				noPasswd = true
				cmdNoPasswd = true
			case "PASSWD":
				cmdNoPasswd = false
			case "NOEXEC":
				noExec = true
				execExplicit = false
			case "EXEC":
				noExec = false
				execExplicit = true // re-enables exec even under a global noexec
			case "INTERCEPT":
				intercept = true
			case "NOINTERCEPT":
				intercept = false
			case "SETENV":
				setenv, noSetenv = true, false
			case "NOSETENV":
				setenv, noSetenv = false, true
			}
			part = strings.TrimSpace(part[colon+1:])
		}
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "!") {
			// A deny. Record its spec (alias-expanded) so analyze can apply
			// last-match-wins: a later matching "!cmd" cancels an earlier grant.
			spec := strings.TrimSpace(strings.TrimPrefix(part, "!"))
			if members, ok := aliases[strings.Fields(spec)[0]]; ok {
				for _, m := range members {
					denied = append(denied, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m), "!")))
				}
			} else {
				denied = append(denied, spec)
			}
			continue
		}
		// NOEXEC blocks the command from exec()ing; INTERCEPT re-validates any
		// command it spawns against the policy, which denies an unlisted shell.
		// Either defeats the exec-based break-outs, so we record them together.
		blocked := noExec || intercept
		if members, ok := aliases[strings.Fields(part)[0]]; ok {
			for _, m := range members {
				if strings.HasPrefix(strings.TrimSpace(m), "!") {
					denied = append(denied, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m), "!")))
					continue
				}
				cmnds = append(cmnds, Cmnd{Spec: m, NoExec: blocked, Setenv: setenv, ExecExplicit: execExplicit, NoSetenv: noSetenv, NoPasswd: cmdNoPasswd})
			}
		} else {
			cmnds = append(cmnds, Cmnd{Spec: part, NoExec: blocked, Setenv: setenv, ExecExplicit: execExplicit, NoSetenv: noSetenv, NoPasswd: cmdNoPasswd})
		}
	}
	return cmnds, denied, noPasswd
}

// splitTopLevel splits on sep but not inside parentheses, so "(a, b), c" with
// sep ',' yields "(a, b)" and "c".
func splitTopLevel(s string, sep byte) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
