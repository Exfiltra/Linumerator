package sudorules

import (
	"regexp"
	"strings"

	"linumerator/checks/probe"
)

// This file decides whether the caller's PATH reaches a command run through sudo,
// which is what makes a relative command inside a sudo-run script hijackable
// (relcmd.go, the Previse case). sudo's behaviour (sudoers(5) "Command
// environment", sudo(8), plugins/sudoers/env.c) is:
//
//   - With env_reset (the default), PATH survives only when it matches the
//     env_keep list. Upstream sudo compiles PATH into env_keep, but a distro
//     sudoers that REPLACES the list with "Defaults env_keep = ..." (RHEL/CentOS
//     stock) drops it, and PATH falls back to sudo's default value. This is why
//     Phase 3 hijacked on Ubuntu 16.04 but not on CentOS Stream 10.
//   - With !env_reset, PATH survives unless env_delete or env_check matches it
//     (env_check rejects any value containing '/', and every PATH has one).
//   - When secure_path is set, it overwrites PATH for every invoker not in
//     exempt_group, even if env_keep preserved it.
//   - With setenv (a "Defaults setenv", a SETENV: tag, or an ALL grant), variables
//     given on the command line skip env_keep/env_delete/env_check AND the
//     secure_path check: "sudo PATH=/x cmd" sets PATH even when secure_path is set
//     (verified live on sudo 1.9.15p5: printenv printed the caller's value).
//
// Lists accept '*' wildcards, plus an optional "=value" part that must also
// match.
//
// The starting values (env_reset on or off, the env_keep, env_delete and
// env_check lists, a --with-secure-path build) are read from "sudo -V", which
// never authenticates, prompts or runs a command, but prints these settings only
// when run as root. Run as root it prints the EFFECTIVE values: the compiled-in
// defaults with the global sudoers Defaults already applied (VM-verified on sudo
// 1.8.16 and 1.9.17p2: CentOS's "env_keep = ..." list and both secure_path
// values appear in it). Replaying the global Defaults on top again is harmless,
// because every list and flag operation is idempotent. When the values are not
// visible (non-root, or sudo missing), upstream's defaults are assumed: env_reset
// on, PATH in env_keep, no compiled secure_path.

// SudoBaseline is the policy state sudoers Defaults are applied on top of.
type SudoBaseline struct {
	Observed    bool     // the values came from "sudo -V" (run as root), not upstream assumptions
	EnvReset    bool     // env_reset in effect before sudoers Defaults
	SecurePath  bool     // a secure_path value in effect before sudoers Defaults (e.g. --with-secure-path)
	Keep        []string // env_keep entries
	Delete      []string // env_delete entries
	Check       []string // env_check entries
	ExemptGroup string   // exempt_group value
}

// upstreamBaseline is sudo's stock compiled-in behaviour: env_reset is on, PATH
// is in the built-in env_keep table (initial_keepenv_table in env.c), and no
// secure_path is compiled in.
func upstreamBaseline() SudoBaseline {
	return SudoBaseline{EnvReset: true, Keep: []string{"PATH"}}
}

// observeBaseline reads the installed sudo's settings from "sudo -V". It falls
// back to upstreamBaseline when they are not printed (non-root, or sudo missing).
func observeBaseline(t probe.Target) SudoBaseline {
	out, err := t.Command("sudo", "-V")
	if err != nil {
		return upstreamBaseline()
	}
	if b, ok := parseSudoV(out); ok {
		return b
	}
	return upstreamBaseline()
}

// parseSudoV parses root's "sudo -V" output. ok is false when the output carries
// no policy settings (the version-only listing a non-root caller gets). A list
// header is printed only for a non-empty list, so a missing "Environment
// variables to preserve:" header means env_keep is empty.
func parseSudoV(out string) (SudoBaseline, bool) {
	var b SudoBaseline
	section := ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if section != "" && trimmed != "" && (strings.HasPrefix(line, "\t") || strings.HasPrefix(line, " ")) {
			switch section {
			case "keep":
				b.Keep = append(b.Keep, trimmed)
			case "delete":
				b.Delete = append(b.Delete, trimmed)
			case "check":
				b.Check = append(b.Check, trimmed)
			}
			continue
		}
		section = ""
		switch {
		case strings.HasPrefix(trimmed, "Sudoers path:"):
			b.Observed = true
		case trimmed == "Reset the environment to a default set of variables":
			b.EnvReset, b.Observed = true, true
		case strings.HasPrefix(trimmed, "Value to override user's $PATH with:"):
			b.SecurePath, b.Observed = true, true
		case strings.HasPrefix(trimmed, "Users in this group are exempt from password and PATH requirements:"):
			b.ExemptGroup = strings.TrimSpace(trimmed[strings.LastIndexByte(trimmed, ':')+1:])
			b.Observed = true
		case trimmed == "Environment variables to preserve:":
			section, b.Observed = "keep", true
		case trimmed == "Environment variables to remove:":
			section, b.Observed = "delete", true
		case trimmed == "Environment variables to check for safety:",
			trimmed == "Environment variables to check for sanity:": // sudo < 1.9 wording (1.8.16)
			section, b.Observed = "check", true
		}
	}
	return b, b.Observed
}

// sanitizedFor undoes Defaults that sudo -V may have picked up from scopes that
// apply to root (Defaults:root, Defaults:ALL, a %group root belongs to). When
// sudo -V is run as root those can leak into its output, so any setting such a
// scope touches is not trusted as the compiled-in baseline and the upstream
// default is used for it instead.
func (b SudoBaseline) sanitizedFor(rootScoped string) SudoBaseline {
	if !b.Observed || strings.TrimSpace(rootScoped) == "" {
		return b
	}
	up := upstreamBaseline()
	if _, seen := flagState(rootScoped, "env_reset"); seen {
		b.EnvReset = up.EnvReset
	}
	if securePathRe.MatchString(rootScoped) {
		b.SecurePath = up.SecurePath
	}
	if mentionsList(rootScoped, "env_keep") {
		b.Keep = up.Keep
	}
	if mentionsList(rootScoped, "env_delete") {
		b.Delete = up.Delete
	}
	if mentionsList(rootScoped, "env_check") {
		b.Check = up.Check
	}
	if exemptGroupRe.MatchString(rootScoped) {
		b.ExemptGroup = up.ExemptGroup
	}
	return b
}

// envListRe captures each env_keep / env_delete / env_check clause: an optional
// "!" (which clears the list), the list name, and an optional operator and value.
var envListRe = regexp.MustCompile(`(?:^|[\s,])(!?)(env_keep|env_delete|env_check)\b(?:\s*(\+=|-=|=)\s*("[^"]*"|[^\s,]+))?`)

func mentionsList(text, list string) bool {
	for _, m := range envListRe.FindAllStringSubmatch(text, -1) {
		if m[2] == list {
			return true
		}
	}
	return false
}

// pathInList reports whether, after replaying the Defaults clauses for the named
// list in order on top of start, any entry still matches the PATH variable. Only
// PATH-matching entries are tracked. "=" replaces the list, "+=" adds, "-="
// removes exact entries (string comparison, as sudo does), and "!list" clears it.
// Replaying the global clauses on top of a sudo -V list that already includes
// them gives the same result, because every operation is idempotent.
func pathInList(text, list string, start []string) bool {
	set := map[string]bool{}
	for _, e := range start {
		if envPatternMatchesPath(e) {
			set[e] = true
		}
	}
	for _, m := range envListRe.FindAllStringSubmatch(text, -1) {
		if m[2] != list {
			continue
		}
		neg, op := m[1] == "!", m[3]
		items := strings.Fields(strings.Trim(m[4], `"`))
		switch {
		case neg:
			set = map[string]bool{}
		case op == "=":
			set = map[string]bool{}
			fallthrough
		case op == "+=":
			for _, it := range items {
				if envPatternMatchesPath(it) {
					set[it] = true
				}
			}
		case op == "-=":
			for _, it := range items {
				delete(set, it)
			}
		}
	}
	return len(set) > 0
}

// envPatternMatchesPath reports whether an env_* list entry matches a
// caller-chosen PATH. The name part may use '*'. An "=value" part must match the
// value too; only an all-'*' value pattern is counted as matching, since a
// specific value pattern does not cover an arbitrary attacker PATH.
func envPatternMatchesPath(p string) bool {
	name, value, hasValue := strings.Cut(strings.TrimSpace(p), "=")
	if hasValue && strings.Trim(value, "*") != "" {
		return false
	}
	return globStar(name, "PATH")
}

// globStar matches s against a pattern whose only wildcard is '*' (zero or more
// characters), which is the only wildcard sudoers supports in env lists.
func globStar(p, s string) bool {
	if p == "" {
		return s == ""
	}
	if p[0] == '*' {
		for i := 0; i <= len(s); i++ {
			if globStar(p[1:], s[i:]) {
				return true
			}
		}
		return false
	}
	return s != "" && p[0] == s[0] && globStar(p[1:], s[1:])
}

// flagState returns the last setting of a boolean Defaults flag in text
// ("flag" on, "!flag" off) and whether the flag appeared at all.
func flagState(text, flag string) (on, seen bool) {
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '\n' || r == '\r'
	}) {
		switch tok {
		case flag:
			on, seen = true, true
		case "!" + flag:
			on, seen = false, true
		}
	}
	return on, seen
}

// pathKeptIn reports whether the caller's exported PATH survives into the
// command under the given Defaults text and baseline, ignoring secure_path
// (which is gated separately because exempt_group can bypass it).
func pathKeptIn(text string, b SudoBaseline) bool {
	reset := b.EnvReset
	if on, seen := flagState(text, "env_reset"); seen {
		reset = on
	}
	if reset {
		return pathInList(text, "env_keep", b.Keep)
	}
	return !pathInList(text, "env_delete", b.Delete) && !pathInList(text, "env_check", b.Check)
}

// securePathFrom applies the ordered secure_path= / !secure_path clauses in text
// on top of the baseline value.
func securePathFrom(text string, start bool) bool {
	set := start
	for _, m := range securePathRe.FindAllString(text, -1) {
		set = !strings.HasPrefix(m, "!")
	}
	return set
}

var exemptGroupRe = regexp.MustCompile(`(!?)\bexempt_group\b(?:\s*=\s*("[^"]*"|[^\s,]+))?`)

// exemptGroupIn returns the effective exempt_group (last setting wins, "!" clears).
func exemptGroupIn(text, start string) string {
	g := start
	for _, m := range exemptGroupRe.FindAllStringSubmatch(text, -1) {
		if m[1] == "!" {
			g = ""
		} else if m[2] != "" {
			g = strings.Trim(m[2], `"`)
		}
	}
	return strings.TrimPrefix(g, "%")
}

// exemptFromSecurePath reports whether the sudoers user token is in exempt_group,
// which secure_path does not apply to.
func exemptFromSecurePath(t probe.Target, user, group string) bool {
	user = strings.TrimSpace(user)
	if group == "" || user == "" || user == "ALL" {
		return false
	}
	if strings.HasPrefix(user, "%") {
		return strings.TrimPrefix(user, "%") == group
	}
	for _, m := range t.GroupMembers(group) {
		if m == user {
			return true
		}
	}
	return false
}

// rootScopedText collects the scoped Defaults text that applies when root runs
// sudo -V, so sanitizedFor can discard settings those scopes may have altered.
func rootScopedText(t probe.Target, scoped map[string]*strings.Builder) string {
	var sb strings.Builder
	for scope, b := range scoped {
		s := strings.TrimSpace(scope)
		applies := s == "root" || s == "#0" || s == "ALL"
		if g := strings.TrimPrefix(s, "%"); g != s {
			if g == "root" || g == "#0" {
				applies = true
			} else {
				for _, m := range t.GroupMembers(g) {
					if m == "root" {
						applies = true
						break
					}
				}
			}
		}
		if applies {
			sb.WriteString(b.String() + " ")
		}
	}
	return sb.String()
}

// PATH routes for a relative-command hijack.
const (
	pathRouteKept   = "kept"   // the exported PATH survives (no secure_path; PATH kept by env_keep or !env_reset)
	pathRouteSetenv = "setenv" // PATH can be set on the sudo command line (SETENV / Defaults setenv), even with secure_path
)

// pathRoute reports whether, and how, the invoker controls PATH for a command.
func pathRoute(t probe.Target, policy Policy, user string, cmnd Cmnd) (string, bool) {
	if !cmnd.NoSetenv && (cmnd.Setenv || setenvForUser(t, policy, user)) {
		return pathRouteSetenv, true
	}
	if flagForUser(t, user, policy.SecurePathSet, policy.SecurePathScopes) &&
		!exemptFromSecurePath(t, user, policy.ExemptGroup) {
		return "", false
	}
	if !flagForUser(t, user, policy.PathKept, policy.PathKeptScopes) {
		return "", false
	}
	return pathRouteKept, true
}
