package probe

import (
	"fmt"
	"path"
	"strings"
)

// Capability is one thing an actor can do once they abuse a finding, with the
// exact command that does it. Kind is a canonical tag (shell, command, file-read,
// file-write, library-load, ...) drawn from GTFOBins; Command is ready to run.
type Capability struct {
	Kind    string
	Command string
}

// capLabel maps a GTFOBins capability kind to the phrase shown to the user.
var capLabel = map[string]string{
	"shell":                "spawn a shell",
	"command":              "run any command",
	"privilege-escalation": "escalate privileges",
	"inherit":              "run a command with inherited privileges",
	"library-load":         "load a shared library (code execution)",
	"file-write":           "write any file",
	"file-read":            "read any file",
	"reverse-shell":        "open a reverse shell",
	"bind-shell":           "open a bind shell",
	"upload":               "exfiltrate a file",
	"download":             "fetch a remote file",
}

// Label returns the human phrase for a capability kind, falling back to the kind.
func (c Capability) Label() string {
	if l, ok := capLabel[c.Kind]; ok {
		return l
	}
	return c.Kind
}

// Finding is one confirmed privilege-escalation path reported by a check.
//
// Its fields carry everything needed to re-check and reproduce the finding by
// hand:
//
//	Path         - what is wrong, and where.
//	Evidence     - the confirmed fact (mode, owner, parsed rule...).
//	Actor        - who can abuse it (an audience: a group, "any local user", a user).
//	Gains        - whose privileges the actor ends up with. Empty means root.
//	Effect       - what that buys in one clause.
//	Command      - the remediation: what to change to close the finding. One line.
//	               Renders as the "abuse:" line. The attack itself goes in Exploit,
//	               not here. Checks that build via Writable/ReplaceableFor/CanCreateIn
//	               get a default "restrict write access ..." fix for free; Report fills
//	               a default fix for any other finding that sets Exploit but no Command.
//	Capabilities - when the path is a GTFOBins program, the specific capabilities
//	               it grants (shell, file read/write, ...) each with its command.
//	               When set, they are shown in place of the "abuse:" line.
//	Sev          - optional explicit severity. Left at its zero value (SevNone) the
//	               severity is computed from the capabilities and the victim; set it
//	               only when that model cannot express the risk, e.g. a group that
//	               grants a sensitive read rather than code execution.
type Finding struct {
	Path         string
	Evidence     string
	Actor        string
	Gains        string
	Effect       string
	Command      string
	Capabilities []Capability
	Sev          Severity
	// Confirm is an optional runnable command that proves the finding's
	// precondition holds on this host - a deterministic check the reader can paste,
	// distinct from the fix in Command and the attack in Exploit. It renders
	// as a "confirm:" line. Report fills a default (namei -l on an absolute Path)
	// when a check leaves it empty.
	Confirm string
	// Exploit is an optional runnable escalation command, set only when the finding
	// can name one that is guaranteed to work (e.g. a content-identified
	// interpreter), not a fabricated invocation. It renders as an "exploit:" line.
	Exploit string
}

// GainsOrRoot names the account the actor escalates to, defaulting to root.
func (f Finding) GainsOrRoot() string {
	if f.Gains == "" {
		return "root"
	}
	return f.Gains
}

// String renders the multi-line evidence block shown while the scan runs, in the
// colour of its severity.
func (f Finding) String() string {
	sev := f.Severity()
	line := "[!] " + f.Path
	if f.Evidence != "" {
		line += " " + f.Evidence
	}
	line += "\n      severity: " + sev.Label()
	if f.Effect != "" {
		line += "\n      effect: " + f.Effect
	}
	if f.Actor != "" {
		line += fmt.Sprintf("\n      who:    %s -> %s", f.Actor, f.GainsOrRoot())
	}
	for _, l := range f.capabilityLines("      ") {
		line += "\n" + l
	}
	if len(f.Capabilities) == 0 && f.Command != "" {
		line += "\n      abuse:  " + f.Command
	}
	for _, l := range labelledCommand("      ", "confirm", f.Confirm) {
		line += "\n" + l
	}
	for _, l := range labelledCommand("      ", "exploit", f.Exploit) {
		line += "\n" + l
	}
	return Colorize(line, sev)
}

// labelledCommand renders an optional "label:  command" block, indenting any
// continuation lines of a multi-line command to sit under the first. It returns
// nil when cmd is empty, so a finding without the field prints nothing.
func labelledCommand(pad, label, cmd string) []string {
	if cmd == "" {
		return nil
	}
	lines := strings.Split(cmd, "\n")
	out := []string{pad + label + ":  " + lines[0]}
	for _, extra := range lines[1:] {
		out = append(out, pad+strings.Repeat(" ", len(label)+3)+extra)
	}
	return out
}

// capabilityLines renders the "gains" summary and one labelled command per
// capability. pad is the leading indent for each line. Multi-line commands keep
// their extra lines, indented to sit under the command.
func (f Finding) capabilityLines(pad string) []string {
	if len(f.Capabilities) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var kinds []string
	for _, c := range f.Capabilities {
		if l := c.Label(); !seen[l] {
			seen[l] = true
			kinds = append(kinds, l)
		}
	}
	out := []string{pad + "gains:  " + strings.Join(kinds, "; ") + " (as " + f.GainsOrRoot() + ")"}
	for _, c := range f.Capabilities {
		cmd := strings.Split(c.Command, "\n")
		out = append(out, pad+"  "+c.Label()+":  "+cmd[0])
		for _, extra := range cmd[1:] {
			out = append(out, pad+"      "+extra)
		}
	}
	return out
}

// Reason renders the finding as the one-logical-record string stored in the test
// result. The runner splits it on newlines and indents each line, so the actor,
// effect and exploit command each become their own line in the report.
func (f Finding) Reason() string {
	var b strings.Builder
	b.WriteString(f.Path)
	if f.Evidence != "" {
		b.WriteString(" " + f.Evidence)
	}
	if f.Effect != "" {
		b.WriteString(" -> " + f.Effect)
	}
	b.WriteString("\n    severity: " + f.Severity().Label())
	if f.Actor != "" {
		fmt.Fprintf(&b, "\n    who:     %s -> %s", f.Actor, f.GainsOrRoot())
	}
	for _, l := range f.capabilityLines("    ") {
		b.WriteString("\n" + l)
	}
	if len(f.Capabilities) == 0 && f.Command != "" {
		b.WriteString("\n    abuse:   " + f.Command)
	}
	for _, l := range labelledCommand("    ", "confirm", f.Confirm) {
		b.WriteString("\n" + l)
	}
	for _, l := range labelledCommand("    ", "exploit", f.Exploit) {
		b.WriteString("\n" + l)
	}
	return Colorize(b.String(), f.Severity())
}

// Writable is the standard finding for a path that only root should be able to
// change, where controlling it yields root. It returns ok=false when nobody
// below root can write it, which keeps the hardening-only cases out of results.
func Writable(perm Permission, effect string) (Finding, bool) {
	return WritableFor(perm, "root", effect)
}

// WritableFor is Writable for an arbitrary victim: controlling the path yields
// that victim's privileges. It is how the checks report user-to-user
// escalation (e.g. a file a service running as "svc" executes), not only root.
// The actor is whoever can write the path other than the victim themselves.
func WritableFor(perm Permission, victim, effect string) (Finding, bool) {
	scope, ownerControls, ok := Writers(perm, victim)
	if !ok {
		return Finding{}, false
	}
	return writableFinding(perm, victim, effect, scope, ownerControls), true
}

// Writable is the mount- and membership-aware form of the package-level Writable. It
// resolves writers through t.Writers, so a writable-mode path on a read-only mount, one
// whose only group writer is an admin group, or one owned by a group with no non-root
// members is correctly NOT reported. Checks that have a Target must prefer this (and
// WritableFor below) over the pure functions, which see neither mounts nor membership.
func (t Target) Writable(perm Permission, effect string) (Finding, bool) {
	return t.WritableFor(perm, "root", effect)
}

// WritableFor is the Target form of WritableFor: it resolves writers through t.Writers,
// inheriting both the read-only-mount gate and the admin/empty-group suppression.
func (t Target) WritableFor(perm Permission, victim, effect string) (Finding, bool) {
	r, ok := t.WritersReach(perm, victim)
	if !ok {
		return Finding{}, false
	}
	f := writableFinding(perm, victim, effect, r.Scope, r.OwnerOnly)
	if r.Limit != "" {
		f.Evidence += "; " + r.Limit
	}
	return f, true
}

// ReplaceableFor reports a file that is not itself writable but whose parent directory
// lets someone other than victim rename it away and create a new file under the same
// name - as powerful as writing the file. A sticky directory only lets its owner (or the
// file's owner, or root) do that, so for a sticky directory only a non-root, non-victim
// directory owner counts.
func (t Target) ReplaceableFor(file, victim, effect string) (Finding, bool) {
	dir := path.Dir(file)
	dperm, err := t.Stat(dir)
	if err != nil || !dperm.IsDir {
		return Finding{}, false
	}
	var r Reached
	if dperm.Sticky() {
		if dperm.Owner == "" || dperm.Owner == "root" || dperm.Owner == victim {
			return Finding{}, false
		}
		if t.MountOf(dir).ReadOnly() {
			return Finding{}, false
		}
		var ok bool
		if r, ok = t.Reach(dir, Audience{Owner: dperm.Owner}, victim); !ok {
			return Finding{}, false
		}
	} else {
		var ok bool
		if r, ok = t.WritersReach(dperm, victim); !ok {
			return Finding{}, false
		}
	}
	scope := r.Scope
	evidence := "sits in directory " + dir + " writable by " + scope + " (" + dperm.ModeString() + " " + dperm.OwnerString() + ")"
	if r.Limit != "" {
		evidence += "; " + r.Limit
	}
	return Finding{
		Path:     file,
		Evidence: evidence,
		Actor:    scope,
		Gains:    victim,
		Effect:   effect,
		Command:  "restrict write access to " + dir + ": chown root:root " + dir + " && chmod go-w " + dir,
	}, true
}

// CanCreateIn reports a directory in which someone other than victim can create a new
// file. The sticky bit does not restrict creation (only rename/delete of existing
// files), so it is not an exception here.
func (t Target) CanCreateIn(dir, victim, effect string) (Finding, bool) {
	dperm, err := t.Stat(dir)
	if err != nil || !dperm.IsDir {
		return Finding{}, false
	}
	return t.WritableFor(dperm, victim, effect)
}

// writableFinding builds the finding shared by the pure and Target writable helpers.
func writableFinding(perm Permission, victim, effect, scope string, ownerControls bool) Finding {
	evidence := fmt.Sprintf("is writable by %s (%s %s)", scope, perm.ModeString(), perm.OwnerString())
	if ownerControls {
		evidence = fmt.Sprintf("is owned by %s, who can rewrite it (%s %s)",
			perm.Owner, perm.ModeString(), perm.OwnerString())
	}
	return Finding{
		Path:     perm.Path,
		Evidence: evidence,
		Actor:    scope,
		Gains:    victim,
		Effect:   effect,
		// Default remediation (the abuse: line). A check that has a more specific fix
		// overrides Command; the attack technique goes on Exploit, not here.
		Command: "restrict write access: chown root:root " + perm.Path + " && chmod go-w " + perm.Path + " (or remove it)",
	}
}

// Dedupe drops findings that repeat an earlier one for the same path and evidence,
// preserving order. Several checks reach the same file by more than one route (e.g. a
// path that is both a cron target and on a writable PATH entry); this collapses the
// duplicates. Checks that need a different key or an ordering of their own do their own
// deduplication instead of calling this.
func Dedupe(findings []Finding) []Finding {
	seen := map[string]bool{}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		key := f.Path + "\x00" + f.Evidence
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// Report writes one evidence block per finding to the target's output and
// returns the findings, so a caller can report and return in one step. Every
// check routes through here, so it is where each finding is given a default
// confirm command when the check did not set a more specific one.
func (t Target) Report(findings []Finding) []Finding {
	for i := range findings {
		if findings[i].Confirm == "" {
			findings[i].Confirm = defaultConfirm(findings[i])
		}
		if findings[i].Command == "" {
			findings[i].Command = defaultFix(findings[i])
		}
	}
	for _, finding := range findings {
		if t.Out != nil {
			fmt.Fprintln(t.Out, finding.String())
		}
	}
	return findings
}

// defaultFix supplies the abuse: (remediation) line for a finding that carries an
// attack (Exploit) but whose check set no fix of its own - the raw-literal
// writable-path findings that do not go through writableFinding. The caller (Report)
// only invokes it when Command is empty, so a finding that already set its own fix -
// every SUID, capability and sudo finding among them - keeps it. It returns a fix only
// for a finding that has an Exploit and an absolute Path; the remedy for every such
// case is to take away the write access the finding rests on.
func defaultFix(f Finding) string {
	if f.Exploit == "" || !strings.HasPrefix(f.Path, "/") {
		return ""
	}
	return "restrict write access to " + f.Path + " (chown root:root, chmod go-w), or remove it"
}

// defaultConfirm is the deterministic check printed for a finding whose check set
// no confirm of its own. For a finding anchored on a filesystem path it is
// `namei -l <path>`, which prints the mode and owner of every component on the way
// to the target - so one command confirms the finding's whole precondition at once:
// the target's own mode and owner (writability), and the searchability and
// ownership of each parent directory (reachability, and the replaceability of a
// file inside a writable directory). A finding not anchored on an absolute path
// (a group, a rule) gets none, and its check supplies its own confirm.
func defaultConfirm(f Finding) string {
	if strings.HasPrefix(f.Path, "/") {
		return "namei -l " + ShellQuote(f.Path)
	}
	return ""
}

// ShellQuote wraps s in single quotes so a space or shell metacharacter in a path
// cannot break a printed command, escaping any embedded single quote.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Verdict turns a finding list into the (exploitable, reason) pair every test
// case returns.
func Verdict(findings []Finding) (bool, string) {
	if len(findings) == 0 {
		return false, "Not exploitable"
	}

	reasons := make([]string, 0, len(findings))
	for _, finding := range findings {
		reasons = append(reasons, finding.Reason())
	}
	return true, strings.Join(reasons, "\n")
}
