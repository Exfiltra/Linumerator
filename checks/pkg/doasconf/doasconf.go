// Package doasconf implements check T-16: a permissive or writable doas
// configuration.
//
// doas (OpenBSD's sudo, packaged as opendoas on Linux) grants a user or group the
// right to run commands as another account. This is the doas counterpart of the
// sudo checks (T-01..T-03): it reports the rules an unprivileged account can abuse,
// and a writable doas.conf, and states the outcome of each — a shell (or a specific
// command) as root or as another user.
//
// A rule granted to an account that is already root-equivalent (uid 0 or a member of
// sudo/wheel/admin) is not an escalation and is skipped.
package doasconf

import (
	"sort"
	"strings"

	"linumerator/checks/pkg/sudorules"
	"linumerator/checks/probe"
)

// confPaths are where doas looks for its config (Linux opendoas, and the BSD path).
var confPaths = []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"}

// Check reports permissive or writable doas configuration.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	admins := t.AdminUsers()
	adminGroup := probe.AdminGroups

	var findings []probe.Finding
	for _, path := range confPaths {
		// doas refuses a doas.conf that is not owned by root or is group- or
		// world-writable ("is writable by group or other" / "not owned by root")
		// and ignores it entirely - no gid-0 exemption, stricter than sudo
		// (VM-verified on Kali, opendoas). So a writable doas.conf is not a root
		// path, and rules in an untrusted file are not live: both would be false
		// positives. Skip the file when doas would not honour it.
		if perm, ok, _ := t.StatFile(path); ok {
			if !probe.TrustRootOnly.Honours(perm) {
				continue
			}
		}

		content, err := t.Read(path)
		if err != nil {
			continue
		}
		rules := parseRules(content)
		for i, rule := range rules {
			if rule.deny {
				continue // a deny grants nothing; it only cancels earlier permits
			}
			if deniedLaterDoas(rules, i) {
				continue // a later matching deny overrides this permit (last-match-wins)
			}
			f, ok := ruleFinding(t, path, rule, admins, adminGroup)
			if ok {
				findings = append(findings, f)
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].Evidence < findings[j].Evidence })
	return probe.Verdict(t.Report(findings))
}

// rule is one parsed "permit" or "deny" line of doas.conf.
type rule struct {
	deny    bool // a "deny" line (restricts); applied last-match-wins against permits
	nopass  bool
	keepenv bool
	isGroup bool   // identity is a :group
	ident   string // user name or group name (without the leading ':')
	target  string // run-as account; "root" by default
	prog    string // restricted command program, empty for an unrestricted rule
	args    string // pinned arguments after "args" (empty string with hasArgs = "no args allowed")
	hasArgs bool   // the "args" keyword was present (arguments are pinned)
}

// parseRules extracts the permit AND deny rules from doas.conf, in file order, so
// the caller can apply doas's last-match-wins semantics (a later deny cancels an
// earlier permit).
func parseRules(content string) []rule {
	var rules []rule
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || (fields[0] != "permit" && fields[0] != "deny") {
			continue
		}

		var r rule
		r.deny = fields[0] == "deny"
		r.target = "root"
		i := 1
		// options come before the identity
		for i < len(fields) {
			switch fields[i] {
			case "nopass":
				r.nopass = true
				i++
			case "persist", "nolog":
				i++
			case "keepenv":
				r.keepenv = true
				i++
			case "setenv":
				// skip a "setenv { ... }" block
				i++
				for i < len(fields) && !strings.HasSuffix(fields[i], "}") {
					i++
				}
				if i < len(fields) {
					i++
				}
			default:
				goto identity
			}
		}
	identity:
		if i >= len(fields) {
			continue // malformed: no identity
		}
		r.ident = fields[i]
		if strings.HasPrefix(r.ident, ":") {
			r.isGroup = true
			r.ident = strings.TrimPrefix(r.ident, ":")
		}
		i++
		if i+1 < len(fields) && fields[i] == "as" {
			r.target = fields[i+1]
			i += 2
		}
		if i+1 < len(fields) && fields[i] == "cmd" {
			r.prog = fields[i+1]
			i += 2
			// "args ..." pins the argument list (an empty list = no arguments). With
			// no "args" keyword at all, the command may run with ANY arguments.
			if i < len(fields) && fields[i] == "args" {
				r.hasArgs = true
				r.args = strings.Join(fields[i+1:], " ")
			}
		}
		rules = append(rules, r)
	}
	return rules
}

// ruleFinding turns one permit rule into a finding, or ok=false when the grantee is
// already privileged, or when the rule is restricted to a specific command that is
// not actually an escalation (T-16 FP: "permit alice as root cmd /usr/bin/id" lets
// alice run a harmless command, and a command pinned to fixed arguments cannot reach
// a break-out). Restricted commands are analysed with T-01's full command analysis.
func ruleFinding(t probe.Target, path string, r rule, admins map[string]bool, adminGroup map[string]bool) (probe.Finding, bool) {
	var actor string
	if r.isGroup {
		if adminGroup[r.ident] {
			return probe.Finding{}, false
		}
		actor = "members of group " + r.ident
	} else {
		if r.ident == "root" || admins[r.ident] {
			return probe.Finding{}, false
		}
		actor = "user " + r.ident
	}

	runAs := ""
	if r.target != "root" {
		runAs = "-u " + r.target + " "
	}

	keepenvNote := ""
	if r.keepenv {
		keepenvNote = "; keepenv preserves the environment, so LD_PRELOAD can also give code execution"
	}
	identDesc := "user " + r.ident
	if r.isGroup {
		identDesc = "group " + r.ident
	}

	var caps []probe.Capability
	var outcome string
	if r.prog == "" {
		// Unrestricted permit: a full shell as the target.
		caps = []probe.Capability{{Kind: "shell", Command: "doas " + runAs + "/bin/sh"}}
		outcome = "spawn a shell"
	} else {
		// Restricted to a specific command: report only if that command is actually an
		// escalation (a GTFOBins break-out with controllable arguments, a pager escape,
		// or a writable target binary). A harmless or argument-pinned command is not.
		spec := doasSpec(r)
		caps = sudorules.CommandCaps(t, spec, r.target, false)
		if len(caps) == 0 {
			return probe.Finding{}, false // restricted to a non-escalating command
		}
		outcome = "run '" + strings.TrimSpace(r.prog+" "+r.args) + "' to escalate"
	}

	f := probe.Finding{
		Path:  path,
		Actor: actor,
		Gains: r.target,
		// The precondition is the permit rule, not the mode of doas.conf, so show
		// the rule rather than the default `namei -l`.
		Confirm: "cat " + probe.ShellQuote(path) + "   # the permit rule granting this",
		Effect:  outcome + " as " + r.target + keepenvNote,
	}

	if r.nopass {
		f.Evidence = "permit nopass grants " + identDesc + " " + grantDesc(r) + " as " + r.target + " with no password"
		f.Capabilities = caps
		return f, true
	}

	// Password-required permit: a real path, but not immediate. Rate it MEDIUM and
	// use the plain abuse command (not a confirmed capability).
	f.Evidence = "permit grants " + identDesc + " " + grantDesc(r) + " as " + r.target + " (a password is required)"
	f.Effect = outcome + " as " + r.target + " (doas; the account's own password is required)" + keepenvNote
	f.Command = "remove or tighten the permit rule in " + path + " (pin it to a specific non-escalating command, or drop it)"
	if len(caps) > 0 {
		f.Exploit = caps[0].Command
	}
	f.Sev = probe.SevMedium
	return f, true
}

// doasSpec builds the "prog [args]" command spec that CommandCaps analyses. When the
// "args" keyword pinned an EMPTY argument list (the command may run with no
// arguments), a placeholder empty argument is supplied so the analysis treats the
// arguments as pinned - only an arg-agnostic break-out (a pager/editor) then applies.
func doasSpec(r rule) string {
	switch {
	case !r.hasArgs:
		return r.prog // any arguments allowed
	case r.args == "":
		return r.prog + " ''" // pinned to no arguments
	default:
		return r.prog + " " + r.args // pinned to exactly these arguments
	}
}

// grantDesc describes what a rule grants, for the evidence line.
func grantDesc(r rule) string {
	if r.prog == "" {
		return "any command"
	}
	return "'" + strings.TrimSpace(r.prog+" "+r.args) + "'"
}

// deniedLaterDoas reports whether the permit at idx is overridden by a later deny
// for the same identity (doas is last-match-wins). A blanket "deny ident" cancels
// any permit; a "deny ident cmd X" cancels only a permit of that same command.
func deniedLaterDoas(rules []rule, idx int) bool {
	p := rules[idx]
	for j := idx + 1; j < len(rules); j++ {
		d := rules[j]
		if !d.deny || d.isGroup != p.isGroup || d.ident != p.ident {
			continue
		}
		if d.prog == "" {
			return true // deny-all for this identity
		}
		if p.prog != "" && d.prog == p.prog && d.args == p.args && d.hasArgs == p.hasArgs {
			return true // deny of this exact command
		}
	}
	return false
}
