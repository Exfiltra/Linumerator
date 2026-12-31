// Package crontab implements check T-07.
//
// It reports cron jobs that run a file an attacker can write, and writable cron
// files themselves. A job in the system crontab or /etc/cron.d runs as the user
// named in its 6th field (root, normally); a job in a per-user spool file
// (/var/spool/cron/crontabs/<u> on Debian, /var/spool/cron/<u> on RHEL) runs as
// <u>, so a script there that another account can write is a
// user-to-user escalation, not only a root one.
//
// It also follows one hop into a trusted (non-attacker-writable) shell script a job
// runs, re-applying the PATH-hijack and wildcard-injection checks to the commands
// inside it: a root cron that runs an absolute script which calls a command by bare
// name under an attacker-writable PATH entry is an escalation the direct-command
// checks alone do not see.
//
// This replaces a version that split commands on single spaces (missing the
// aligned "root    /path" layout), parsed shell scripts as crontabs, and
// dereferenced a nil owner when a file's uid was not in /etc/passwd.
package crontab

import (
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// systemFiles use the 6-field-plus-user format.
var systemFiles = []string{"/etc/crontab"}
var systemDirs = []string{"/etc/cron.d"}

// spoolDirs hold per-user crontabs, which have no user field and run as the user
// the file is named after. The layout differs by family:
//   - Debian/Ubuntu/Kali: /var/spool/cron/crontabs/<user>
//   - SUSE/openSUSE:       /var/spool/cron/tabs/<user>
//   - RHEL/CentOS/Fedora:  /var/spool/cron/<user> (no sub-level)
//
// All three are scanned. The "crontabs" and "tabs" sub-levels are themselves
// directory entries under /var/spool/cron, which spoolCrontabs skips when it reads
// that directory, so a host is never read twice; probe.Dedupe() is a further
// backstop against any path overlap. Any regular file directly under a spool dir is
// treated as a crontab named after a user; paths that do not exist are silently
// skipped, so listing all layouts is safe on every distro.
var spoolDirs = []string{
	"/var/spool/cron/crontabs", // Debian, Ubuntu, Kali
	"/var/spool/cron/tabs",     // SUSE, openSUSE
	"/var/spool/cron",          // RHEL, CentOS, Fedora
}

// runPartsDirs are executed as root by run-parts; the entries are scripts, so we
// check their writability rather than parsing them as cron lines. run-parts
// skips names containing a dot.
var runPartsDirs = []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"}

// Check reports writable cron jobs, scripts and files.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding

	for _, file := range systemFiles {
		findings = append(findings, systemCrontab(t, file)...)
	}
	for _, dir := range systemDirs {
		for _, entry := range t.Entries(dir) {
			if entry.IsDir() || cronSkipsName(t, entry.Name()) {
				// A file whose name this host's cron ignores never runs, so reporting
				// a job in it would be a false positive.
				continue
			}
			findings = append(findings, systemCrontab(t, path.Join(dir, entry.Name()))...)
		}
	}
	findings = append(findings, spoolCrontabs(t)...)
	findings = append(findings, runPartsScripts(t)...)

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// systemCrontab parses one system-format crontab (user named in the line) and
// also flags the crontab file itself when it is writable.
func systemCrontab(t probe.Target, file string) []probe.Finding {
	perm, ok, _ := t.StatFile(file)
	if !ok {
		return nil
	}

	// cron refuses a system crontab / /etc/cron.d file that is not owned by root or
	// is group- or world-writable (logging WRONG FILE OWNER / INSECURE MODE / BAD
	// FILE MODE) and does not run it. So such a file is neither a writable root path
	// nor a source of live jobs - both would be false positives. Verified on Ubuntu,
	// CentOS, Kali and AlmaLinux. The scripts a trusted crontab's jobs run are still
	// checked (jobFindings); the trust rule is on the crontab file, not its targets.
	if !probe.TrustRootOnly.Honours(perm) {
		return nil
	}

	var findings []probe.Finding
	if f, writable := t.Writable(perm, "add a cron job that runs as root"); writable {
		f.Exploit = "echo '* * * * * root cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> " + file
		findings = append(findings, f)
	}

	content, _ := t.Read(file)
	for _, job := range parseLines(content, true) {
		findings = append(findings, jobFindings(t, file, job)...)
	}
	return findings
}

// spoolCrontabs parses each per-user crontab under the spool directories, whose
// jobs run as the user the file is named after. It scans both the Debian and the
// RHEL layouts (see spoolDirs); directory entries are skipped, so the Debian
// "crontabs" subdirectory is not treated as a crontab.
//
// Note on the trust gate below: cron (both cronie and vixie/ISC cron) refuses to
// load a per-user crontab that is group- or world-writable, logging "INSECURE MODE
// (mode 0600 expected)" / "BAD FILE MODE" and skipping it (VM-verified on Ubuntu,
// CentOS, Kali, AlmaLinux). A non-owner can only write such a crontab by making it
// group/other-writable, which is exactly the state cron rejects, so the file-write
// finding is always a false positive and is suppressed. Jobs are parsed only from a
// crontab cron would actually run; the job-target scan is the path that catches the
// genuinely exploitable case (a clean 0600 crontab whose job runs a writable script).
func spoolCrontabs(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	for _, spoolDir := range spoolDirs {
		for _, entry := range t.Entries(spoolDir) {
			if entry.IsDir() {
				continue
			}
			user := entry.Name()
			file := path.Join(spoolDir, user)

			if perm, ok, _ := t.StatFile(file); ok {
				// cron ignores a spool crontab that is group- or world-writable.
				if perm.Mode&0o022 != 0 {
					continue
				}
			}

			content, _ := t.Read(file)
			for _, job := range parseLines(content, false) {
				job.user = user
				findings = append(findings, jobFindings(t, file, job)...)
			}
		}
	}
	return findings
}

// runPartsScripts flags writable scripts in the cron.* run-parts directories.
func runPartsScripts(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	for _, dir := range runPartsDirs {
		for _, entry := range t.Entries(dir) {
			if entry.IsDir() || runPartsSkipsName(t, entry.Name()) {
				// run-parts' naming rule is distro-dependent: Debian requires
				// [A-Za-z0-9_-] (so dots are skipped), while RHEL/Fedora run-parts
				// runs e.g. "backup.sh". A writable cron.daily/backup.sh is thus
				// reported on RHEL instead of being wrongly skipped everywhere.
				continue
			}
			script := path.Join(dir, entry.Name())
			perm, ok, _ := t.StatFile(script)
			if !ok {
				continue
			}
			if f, writable := t.Writable(perm, "runs as root on a schedule via run-parts"); writable {
				f.Exploit = "echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> " + script
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// job is one parsed cron entry.
type job struct {
	user    string // the account it runs as
	cmd     string // the command line
	envPath string // the PATH= in effect at this line, "" if none was set
}

// parseLines turns crontab text into jobs. hasUser is true for system crontabs
// (user in the 6th column) and false for per-user spool files.
//
// A PATH= assignment in a crontab applies to the jobs that follow it, so we track
// the current PATH as we go and attach it to each job: this is what lets the
// relative-command hijack check (pathHijackFindings) resolve a bare command name.
func parseLines(content string, hasUser bool) []job {
	var jobs []job
	var curPath string
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if isAssignment(line) { // PATH=, SHELL=, MAILTO=...
			if v, ok := pathAssignment(line); ok {
				curPath = v
			}
			continue
		}

		fields := strings.Fields(line)
		var rest []string
		switch {
		case strings.HasPrefix(fields[0], "@"): // @reboot, @daily, ...
			rest = fields[1:]
		case len(fields) >= 5:
			rest = fields[5:]
		default:
			continue // not a cron line
		}

		user := "root"
		if hasUser {
			if len(rest) < 2 {
				continue
			}
			user, rest = rest[0], rest[1:]
		}
		if len(rest) == 0 {
			continue
		}
		jobs = append(jobs, job{user: user, cmd: strings.Join(rest, " "), envPath: curPath})
	}
	return jobs
}

// pathAssignment returns the value of a PATH= crontab assignment, with any
// surrounding quotes stripped. ok is false for any other assignment (SHELL=, etc.).
func pathAssignment(line string) (string, bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 || strings.TrimSpace(line[:eq]) != "PATH" {
		return "", false
	}
	v := strings.TrimSpace(line[eq+1:])
	v = strings.Trim(v, "\"'")
	return v, true
}

// isAssignment matches a crontab environment line like NAME=value (no spaces
// before the =), which is not a job.
func isAssignment(line string) bool {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return false
	}
	return !strings.ContainsAny(line[:eq], " \t")
}

// jobFindings reports every writable absolute-path target of a job's command, the
// case where such a target sits in a writable directory (so it can be replaced even
// when the file itself is root-owned), a relative command resolved through a writable
// PATH directory, and any wildcard-injection exposure in the command itself.
//
// It also calls nestedFindings, which follows ONE hop into a non-writable shell
// script the job runs and re-applies only the PATH-hijack and wildcard checks to
// the commands inside it. It does not check whether files that script calls are
// writable: if a root job runs /opt/run.sh and that script calls a writable
// /opt/helper.py, the helper is not reported. A writable /opt/run.sh itself is
// still caught.
func jobFindings(t probe.Target, source string, j job) []probe.Finding {
	var findings []probe.Finding
	for _, token := range commandTargets(j.cmd) {
		perm, ok, _ := t.StatFile(token)
		if !ok {
			continue
		}
		effect := "is run by a cron job as " + j.user + " (" + source + ")"
		if f, writable := t.WritableFor(perm, j.user, effect); writable {
			f.Exploit = "echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> " + token + "   # runs as " + j.user
			findings = append(findings, f)
			continue // the file itself is writable; a parent-dir finding would be redundant
		}
		// The file is not writable, but if its directory is, an attacker can remove
		// the root-owned script and drop their own in its place.
		if f, ok := dirReplaceable(t, source, token, j); ok {
			findings = append(findings, f)
		}
	}
	findings = append(findings, pathHijackFindings(t, source, j)...)
	if f, ok := wildcardFinding(t, source, j); ok {
		findings = append(findings, f)
	}
	findings = append(findings, pythonFindings(t, source, j)...)
	findings = append(findings, execConsumerFindings(t, source, j)...)
	findings = append(findings, nestedFindings(t, source, j)...)
	return findings
}

// pythonFindings reports interpreter library-path escalations for a job that runs a
// Python script — either directly via a python* command (including relative script
// paths resolved against a leading cd) or via an executable script whose #! shebang
// invokes CPython: a writable stdlib module it loads, a writable .pth file, or a
// writable sys.path directory (probe.PythonHijackFindings). FriendZone, Symfonos 3.
func pythonFindings(t probe.Target, source string, j job) []probe.Finding {
	home := homeOf(t, j.user)
	cwd := home
	var out []probe.Finding
	ctx := "run by a cron job as " + j.user + " (" + source + ")"
	for _, seg := range splitCommands(j.cmd) {
		if dir, ok := cdTarget(seg, home, cwd); ok {
			cwd = dir
			continue
		}
		words := stripWrappers(stripRedirects(trimTokens(strings.Fields(seg))))
		if len(words) == 0 {
			continue
		}
		if isPythonName(words[0]) {
			out = append(out, t.PythonHijackFindings(words[0], pythonScriptArg(words[1:], cwd), j.user, ctx)...)
			continue
		}
		resolved := resolveDir(cwd, words[0])
		if isVirtualPath(resolved) {
			continue
		}
		if interp := pythonShebang(t, resolved); interp != "" {
			out = append(out, t.PythonHijackFindings(interp, resolved, j.user, ctx)...)
		}
	}
	return out
}

// isPythonName reports whether s (a path or bare command name) names CPython.
func isPythonName(s string) bool {
	base := strings.TrimPrefix(path.Base(s), "-")
	return base == "python" || strings.HasPrefix(base, "python2") || strings.HasPrefix(base, "python3")
}

// pythonScriptArg returns the first script-file operand passed to a Python
// interpreter, resolved against cwd, or "" when inline code (-c), a module (-m),
// stdin (-), or no script operand is given.
func pythonScriptArg(operands []string, cwd string) string {
	for i := 0; i < len(operands); i++ {
		tok := operands[i]
		if tok == "--" {
			if i+1 < len(operands) && operands[i+1] != "-" && !isVirtualPath(operands[i+1]) {
				return resolveDir(cwd, operands[i+1])
			}
			return ""
		}
		if tok == "-" {
			return "" // read script from stdin
		}
		if tok == "-c" || tok == "-m" {
			return "" // inline code or module: no script file
		}
		if tok == "-W" || tok == "-X" || tok == "-Q" || tok == "--check-hash-based-pycs" {
			i++ // skip value-taking interpreter option argument
			continue
		}
		if strings.HasPrefix(tok, "--") {
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			for j := 1; j < len(tok); j++ {
				switch tok[j] {
				case 'c', 'm':
					return ""
				case 'W', 'X', 'Q':
					if j == len(tok)-1 {
						i++ // trailing value-taking option consumes next token
					}
					j = len(tok) // rest of token is option value, not flags
				}
			}
			continue
		}
		if isVirtualPath(tok) {
			return ""
		}
		return resolveDir(cwd, tok)
	}
	return ""
}

// pythonShebang reads at most the first 256 bytes of file and returns the CPython
// interpreter named in its #! line (directly or via env), or "" otherwise.
func pythonShebang(t probe.Target, file string) string {
	if _, ok, _ := t.StatFile(file); !ok {
		return ""
	}
	f, err := os.Open(t.Path(file))
	if err != nil {
		return ""
	}
	defer f.Close()
	var buf [256]byte
	n, err := f.Read(buf[:])
	if n == 0 || (err != nil && err != io.EOF) {
		return ""
	}
	line := string(buf[:n])
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "#!") {
		return ""
	}
	fields := strings.Fields(strings.TrimSpace(line[2:]))
	if len(fields) == 0 {
		return ""
	}
	prog := fields[0]
	if isPythonName(prog) {
		return prog
	}
	if path.Base(prog) != "env" {
		return ""
	}
	for i := 1; i < len(fields); i++ {
		tok := fields[i]
		if tok == "--" {
			if i+1 < len(fields) && isPythonName(fields[i+1]) {
				return fields[i+1]
			}
			return ""
		}
		if tok == "-u" || tok == "-C" || tok == "-P" || tok == "--unset" || tok == "--chdir" {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") || isAssignment(tok) {
			continue
		}
		if isPythonName(tok) {
			return tok
		}
		return ""
	}
	return ""
}

// execConsumerFindings walks the job's command segments (tracking a leading `cd`)
// and reports two cron supply-chain escalations: a root `git pull`/`fetch` in a repo
// whose .git the actor can tamper with (git hooks / config run attacker code), and an
// allowlisted program that EXECUTES the content of files matched by a glob or read
// from a directory the actor can create files in (gnuplot, run-parts, ansible-playbook,
// a shell). Topology (gnuplot *.plt), Inject (ansible dir), Hunit (git pull).
func execConsumerFindings(t probe.Target, source string, j job) []probe.Finding {
	home := homeOf(t, j.user)
	cwd := home
	var out []probe.Finding
	for _, seg := range splitCommands(j.cmd) {
		if dir, ok := cdTarget(seg, home, cwd); ok {
			cwd = dir
			continue
		}
		words := stripWrappers(stripRedirects(trimTokens(strings.Fields(seg))))
		if len(words) == 0 {
			continue
		}
		out = append(out, gitPullFindings(t, source, j, words, cwd)...)
		out = append(out, globConsumerFindings(t, source, j, words, cwd)...)
	}
	return out
}

// maxNestedLines bounds how much of a followed script T-07 parses (one hop).
const maxNestedLines = 200

// nestedFindings follows one hop: for each absolute shell script a job runs that
// the attacker cannot already write (a writable script is reported by jobFindings
// above, and the bare-name trick is unnecessary when the script itself is
// writable), parse the commands inside it and re-apply the PATH-hijack and wildcard
// checks, using the PATH the job passes in plus any PATH= the script sets itself.
// This catches a root cron that runs an absolute, trusted script which internally
// calls a command by bare name resolved through an attacker-writable PATH entry.
//
// Deliberately one hop only: a script called by the script is not followed
// (bounds cost and avoids loops), and a compiled binary target cannot be parsed.
func nestedFindings(t probe.Target, source string, j job) []probe.Finding {
	var findings []probe.Finding
	for _, target := range commandTargets(j.cmd) {
		perm, ok, _ := t.StatFile(target)
		if !ok {
			continue
		}
		// A script the attacker can write is already covered by the writable-target
		// / writable-dir check; skip it here to avoid a duplicate finding.
		if _, writable := t.WritableFor(perm, j.user, ""); writable {
			continue
		}
		body, err := t.Read(target)
		if err != nil || !isShellScript(target, body) {
			continue
		}
		via := source + " -> " + target
		for _, inner := range scriptCommands(body, j.user, j.envPath) {
			findings = append(findings, pathHijackFindings(t, via, inner)...)
			if f, ok := wildcardFinding(t, via, inner); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// isShellScript reports whether the file at target with the given contents is a
// shell script T-07 can parse: a ".sh" name, or a shebang naming a POSIX shell.
func isShellScript(target, body string) bool {
	if strings.HasSuffix(target, ".sh") {
		return true
	}
	first := body
	if nl := strings.IndexByte(body, '\n'); nl >= 0 {
		first = body[:nl]
	}
	first = strings.TrimSpace(first)
	if !strings.HasPrefix(first, "#!") {
		return false
	}
	for _, sh := range []string{"sh", "bash", "dash", "ash", "ksh", "zsh"} {
		if strings.Contains(first, "/"+sh) || strings.HasSuffix(first, " "+sh) {
			return true
		}
	}
	return false
}

// scriptCommands breaks a followed script into pseudo-jobs: one per command found,
// each carrying the user it runs as and the PATH in effect where it appears. A
// PATH= (or "export PATH=") set inside the script overrides the inherited value
// from that point, mirroring parseLines' PATH tracking. Command lines are split on
// the shell separators ; && || | so a command after one is not overlooked.
func scriptCommands(body, user, inheritedPath string) []job {
	var jobs []job
	cur := inheritedPath
	for i, raw := range strings.Split(body, "\n") {
		if i >= maxNestedLines {
			break
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		assign := strings.TrimPrefix(line, "export ")
		if isAssignment(assign) {
			if v, ok := pathAssignment(assign); ok {
				cur = strings.NewReplacer("${PATH}", inheritedPath, "$PATH", inheritedPath).Replace(v)
			}
			continue // other assignments (SHELL=, a variable) are not commands
		}
		for _, seg := range splitCommands(line) {
			if seg = strings.TrimSpace(seg); seg != "" {
				jobs = append(jobs, job{user: user, cmd: seg, envPath: cur})
			}
		}
	}
	return jobs
}

// splitCommands splits a shell line on the separators that start a new command:
// ; && || and a pipe. A lone & is intentionally not a separator, so a redirection
// such as 2>&1 is left intact.
func splitCommands(line string) []string {
	return strings.Split(
		strings.NewReplacer("&&", "\x00", "||", "\x00", ";", "\x00", "|", "\x00").Replace(line),
		"\x00",
	)
}

// plausibleCommandName reports whether s could be a program name (so a writable
// PATH entry could hijack it): a letter/underscore start, then letters, digits,
// and . _ - +. This rejects redirections, numbers and variable references that
// splitting a script line can leave as a segment's first token.
func plausibleCommandName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case i > 0 && (r >= '0' && r <= '9' || r == '.' || r == '-' || r == '+'):
		default:
			return false
		}
	}
	return true
}

// dirReplaceable reports a job target that is not itself writable but sits in a
// directory an attacker can write, so the script can be swapped out (mv the original
// aside, drop a replacement). A sticky directory (e.g. /tmp, /var/tmp) is excluded:
// its sticky bit stops a non-owner from unlinking or renaming a file they do not
// own, so a root-owned script there cannot be replaced this way.
func dirReplaceable(t probe.Target, source, target string, j job) (probe.Finding, bool) {
	f, ok := t.ReplaceableFor(target, j.user,
		"replace the script via its writable directory (it is run by a cron job as "+j.user+" via "+source+")")
	if !ok {
		return probe.Finding{}, false
	}
	f.Exploit = "mv " + target + " " + target + ".orig; printf '#!/bin/sh\\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\\n' > " + target + "; chmod +x " + target + "   # runs as " + j.user
	return f, true
}

// systemPathDirs are the default command-search directories already audited by T-15
// (pkg/pathdirs). A writable one of these is reported there, so pathHijackFindings
// skips them to avoid cross-check duplication and reports only the extra directories
// a crontab's own PATH= introduces.
var systemPathDirs = map[string]bool{
	"/usr/local/sbin": true, "/usr/local/bin": true,
	"/usr/sbin": true, "/usr/bin": true, "/sbin": true, "/bin": true,
}

// shellBuiltins are first words that the shell runs itself rather than resolving
// against PATH, so a writable PATH directory cannot hijack them.
var shellBuiltins = map[string]bool{
	"cd": true, "echo": true, "test": true, "[": true,
	"true": true, "false": true, ":": true, "read": true,
}

// pathHijackFindings reports a job whose command is a bare relative name (no slash)
// resolved through a PATH that the crontab sets to include an attacker-writable
// directory. cron runs the job via the shell, which searches PATH in order, so a
// writable directory lets an attacker plant the named command and have cron run it
// as the job's user. Only directories the crontab's own PATH= adds are reported;
// the default search path is T-15's responsibility.
func pathHijackFindings(t probe.Target, source string, j job) []probe.Finding {
	if j.envPath == "" {
		return nil // no custom PATH: a relative command resolves on the default path (T-15)
	}
	cmd := firstToken(j.cmd)
	if cmd == "" || strings.ContainsAny(cmd, "/=") || shellBuiltins[cmd] || !plausibleCommandName(cmd) {
		// absolute/qualified, an inline VAR= assignment, a shell builtin, or a token
		// that is not a plausible program name (a redirection like 2>&1, a number,
		// "$VAR", …) - the last guards the split commands of a followed script.
		return nil
	}

	var findings []probe.Finding
	seen := map[string]bool{}
	for _, dir := range strings.Split(j.envPath, ":") {
		if !strings.HasPrefix(dir, "/") || systemPathDirs[dir] || seen[dir] {
			continue // relative PATH entry, a T-15 dir, or already reported
		}
		seen[dir] = true
		dperm, err := t.Stat(dir)
		if err != nil || !dperm.IsDir {
			continue
		}
		scope, _, ok := t.Writers(dperm, j.user)
		if !ok {
			continue
		}
		findings = append(findings, probe.Finding{
			Path:     source,
			Evidence: "cron job as " + j.user + " runs relative command '" + cmd + "' with PATH entry " + dir + " writable by " + scope + " (" + dperm.ModeString() + " " + dperm.OwnerString() + ")",
			Actor:    scope,
			Gains:    j.user,
			Effect:   "plant '" + cmd + "' in " + dir + " so cron resolves and runs it as " + j.user,
			Command:  "remove non-root write access to " + dir + " (chown root, chmod go-w)",
			Confirm:  "namei -l " + probe.ShellQuote(dir) + "   # the writable PATH directory cron resolves '" + cmd + "' in",
			Exploit:  "printf '#!/bin/sh\\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\\n' > " + dir + "/" + cmd + "; chmod +x " + dir + "/" + cmd + "   # runs as " + j.user,
		})
	}
	return findings
}

// firstToken returns the first whitespace-separated token of a command line,
// stripped of the quote characters a crontab command commonly wraps it in.
func firstToken(cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], "\"';)")
}

// wildcardTools are archivers and file utilities that read filenames as options,
// so a shell wildcard in their arguments lets crafted filenames inject flags.
var wildcardTools = map[string]string{
	"tar":   "--checkpoint=1 --checkpoint-action=exec",
	"rsync": "-e / --rsync-path",
	"zip":   "--unzip-command / -T -TT",
	"7z":    "-o / @listfile",
	"7za":   "-o / @listfile",
	"chown": "--reference=<file>",
	"chmod": "--reference=<file>",
}

// wildcardFinding flags a cron command that passes a shell wildcard to a tool that
// reads filenames as options, but ONLY when the attack is actually possible:
//
//   - the glob must be injectable: an expansion can start with "-", which requires
//     the pattern to BEGIN with an unquoted wildcard (*, ?, [). A literal prefix
//     (foo*, sub/*, /abs/*) expands to prefixed names that are never option-like,
//     and a quoted glob ('*') is not expanded by the shell at all - both excluded.
//   - the directory the glob expands in must be attacker-writable, so crafted
//     filenames can actually be planted. That directory is the job's working
//     directory - the cron user's HOME, updated by a leading `cd` on the line - and
//     its writability is resolved through the same membership-aware t.Writers the
//     rest of T-07 uses, naming the concrete audience.
func wildcardFinding(t probe.Target, source string, j job) (probe.Finding, bool) {
	home := homeOf(t, j.user)
	cwd := home
	for _, seg := range splitCommands(j.cmd) {
		if dir, ok := cdTarget(seg, home, cwd); ok {
			cwd = dir
			continue
		}
		tool := wildcardToolIn(seg)
		if tool == "" || !hasInjectableGlob(seg) {
			continue
		}
		dperm, err := t.Stat(cwd)
		if err != nil || !dperm.IsDir {
			continue // this segment's directory is unusable; a later segment may still be
		}
		scope, _, writable := t.Writers(dperm, j.user)
		if !writable {
			continue // not writable here; keep checking later segments
		}

		cmd := "touch -- ./--checkpoint=1 './--checkpoint-action=exec=sh pwn.sh'; echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' > pwn.sh   # in " + cwd + "; runs as " + j.user
		effect := "craft filenames that " + tool + " reads as options (argument injection) -> run a command as " + j.user
		if tool != "tar" {
			cmd = ""
			effect = "craft filenames (e.g. '" + wildcardTools[tool] + "') in " + cwd + " that " + tool + " reads as options (argument injection) -> run a command as " + j.user
		}
		return probe.Finding{
			Path:     source,
			Evidence: "cron job as " + j.user + " runs '" + tool + "' over an unquoted leading wildcard in " + cwd + " (writable by " + scope + ", " + dperm.ModeString() + " " + dperm.OwnerString() + "): " + j.cmd,
			Actor:    scope,
			Gains:    j.user,
			Effect:   effect,
			Command:  "pin paths and end option parsing in the cron command (e.g. tar ... -- ./*), or remove non-root write access to " + cwd,
			Confirm:  "namei -l " + probe.ShellQuote(cwd) + "   # the writable dir the wildcard expands in",
			Exploit:  cmd,
			Sev:      probe.SevHigh,
		}, true
	}
	return probe.Finding{}, false
}

// homeOf returns the home directory of a user, or "/" when it cannot be resolved.
func homeOf(t probe.Target, user string) string {
	if a, ok := t.AccountByName(user); ok && a.Home != "" {
		return a.Home
	}
	return "/"
}

// cdTarget reports whether a command segment is a `cd`, and the directory it moves
// to, resolved against home and the current working directory.
func cdTarget(seg, home, cwd string) (string, bool) {
	fields := strings.Fields(seg)
	if len(fields) == 0 || strings.Trim(fields[0], "\"';)") != "cd" {
		return "", false
	}
	if len(fields) == 1 {
		return home, true
	}
	dir := strings.Trim(fields[1], "\"';)")
	switch {
	case dir == "~" || strings.HasPrefix(dir, "~/"):
		return path.Join(home, strings.TrimPrefix(dir, "~")), true
	case dir == "-":
		return cwd, true // previous dir unknown; keep current
	case strings.HasPrefix(dir, "/"):
		return dir, true
	default:
		return path.Join(cwd, dir), true
	}
}

// wildcardToolIn returns the first wildcardTools program named in a segment, or "".
func wildcardToolIn(seg string) string {
	for _, raw := range strings.Fields(seg) {
		token := strings.Trim(raw, "\"';)")
		if _, ok := wildcardTools[path.Base(token)]; ok {
			return path.Base(token)
		}
	}
	return ""
}

// hasInjectableGlob reports whether a segment contains a token whose first value
// character is an unquoted wildcard (*, ?, [) - the only form whose expansion can
// start with "-" and so inject an option.
func hasInjectableGlob(seg string) bool {
	for _, token := range strings.Fields(seg) {
		if firstValueCharIsUnquotedGlob(token) {
			return true
		}
	}
	return false
}

// firstValueCharIsUnquotedGlob reports whether the first non-quote character of a
// token is a wildcard that is not inside single or double quotes. Leading quote
// marks are skipped (they are not value characters), so '*' is rejected (the * is
// quoted) while * and *.tgz are accepted and foo* / /srv/* are not.
func firstValueCharIsUnquotedGlob(token string) bool {
	inSingle, inDouble := false, false
	for _, r := range token {
		switch {
		case r == '\'' && !inDouble:
			inSingle = !inSingle
		case r == '"' && !inSingle:
			inDouble = !inDouble
		default:
			return (r == '*' || r == '?' || r == '[') && !inSingle && !inDouble
		}
	}
	return false
}

// --- git supply chain (Hunit) ---

// gitHookSubcmds are git subcommands that run repository hooks the actor can plant:
// pull/merge run post-merge, checkout runs post-checkout, rebase runs post-rewrite,
// clone runs post-checkout. fetch runs only the reference-transaction hook, and only
// on git >= 2.28 when the fetch updates refs (VM-verified on git 2.52: a root `git
// fetch` ran a planted reference-transaction hook as uid 0); see gitFetchHook.
// A writable config is a path for every subcommand (core.hooksPath / core.fsmonitor).
var gitHookSubcmds = map[string]bool{
	"pull": true, "merge": true, "checkout": true, "rebase": true, "clone": true,
	"fetch": true,
}

// gitFetchHook is the only hook `git fetch` executes (git >= 2.28, on ref updates).
const gitFetchHook = "reference-transaction"

// gitFetchHookState reports whether the host git runs the reference-transaction
// hook (added in git 2.28.0). known=false when `git --version` cannot be read: the
// fetch finding is then kept but marked unconfirmed.
func gitFetchHookState(t probe.Target) (runs, known bool) {
	out, err := t.Command("git", "--version")
	if err != nil {
		return false, false
	}
	maj, min, _ := parseGitVersion(out)
	if maj == 0 {
		return false, false
	}
	return maj > 2 || (maj == 2 && min >= 28), true
}

// gitPullFindings reports a cron git invocation whose repository the actor can
// subvert: a writable hook (or hooks directory) that a hook-running subcommand
// executes, or a writable .git/config whose core.hooksPath / core.fsmonitor runs an
// attacker command on the next git operation. Verified on git 2.7.4: a root `git
// pull` ran a writable .git/hooks/post-merge as uid 0.
func gitPullFindings(t probe.Target, source string, j job, words []string, cwd string) []probe.Finding {
	if path.Base(words[0]) != "git" {
		return nil
	}
	sub, repo := gitSubAndRepo(words[1:], cwd)
	if sub == "" {
		return nil
	}
	gitdir := repo + "/.git"
	if perm, err := t.Stat(gitdir); err != nil || !perm.IsDir {
		// A bare repo names .git itself; otherwise there is no repo to subvert here.
		if perm, err := t.Stat(repo + "/HEAD"); err == nil && !perm.IsDir {
			gitdir = repo
		} else {
			return nil
		}
	}

	// safe.directory gate (CVE-2022-24765, git >= 2.35.2): modern git refuses to run
	// in a repository whose .git is owned by someone other than the user running it,
	// so the hooks never fire. When .git is owned by root or the victim there is no
	// such refusal and the finding holds on every git version; otherwise it depends on
	// the git version, and on a modern or unreadable git it is reported LOW unconfirmed.
	gp, _ := t.Stat(gitdir)
	ownerSafe := gp.Owner == "root" || gp.Owner == j.user
	unconfirmed := !ownerSafe && gitRefusesDubiousOwnership(t)
	note := func(f probe.Finding) probe.Finding {
		if unconfirmed {
			f.Sev = probe.SevLow
			f.Evidence += " (unconfirmed: git safe.directory may refuse this repo's ownership on this git version)"
		}
		return f
	}

	var out []probe.Finding
	cfg := gitdir + "/config"
	if perm, isFile, _ := t.StatFile(cfg); isFile {
		if f, w := t.WritableFor(perm, j.user, "is the git config of a repo where "+ctxGit(j, source, sub)+"; set core.hooksPath or core.fsmonitor to run a command as "+j.user); w {
			f.Exploit = "git config -f " + cfg + " core.fsmonitor 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb'   # runs as " + j.user + " on the next git operation"
			out = append(out, note(f))
		}
	}

	// fetch runs only reference-transaction, and only on git >= 2.28. On an older
	// git there is no hook path; on an unreadable version keep the finding but mark
	// it unconfirmed with the version requirement.
	hookRuns := gitHookSubcmds[sub]
	plantName := map[string]string{"checkout": "post-checkout", "clone": "post-checkout", "rebase": "post-rewrite"}[sub]
	if plantName == "" {
		plantName = "post-merge"
	}
	fetchNote := func(f probe.Finding) probe.Finding { return f }
	if sub == "fetch" {
		plantName = gitFetchHook
		runs, known := gitFetchHookState(t)
		switch {
		case known && !runs:
			hookRuns = false
		case known:
			fetchNote = func(f probe.Finding) probe.Finding {
				f.Evidence += " (git fetch runs the " + gitFetchHook + " hook on ref updates; host git >= 2.28)"
				return f
			}
		default:
			fetchNote = func(f probe.Finding) probe.Finding {
				f.Sev = probe.SevLow
				f.Evidence += " (unconfirmed: git fetch runs the " + gitFetchHook + " hook only on git >= 2.28; host git version unreadable)"
				return f
			}
		}
	}
	if hookRuns {
		hooksDir := gitdir + "/hooks"
		reported := false
		for _, e := range t.Entries(hooksDir) {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".sample") {
				continue // .sample hooks are not executed by git
			}
			if sub == "fetch" && e.Name() != gitFetchHook {
				continue // fetch executes no other hook
			}
			hp := path.Join(hooksDir, e.Name())
			perm, isFile, _ := t.StatFile(hp)
			if !isFile || perm.Mode&0o111 == 0 {
				// git runs a hook only when it is executable. A writable but
				// non-executable hook is inert: the actor can rewrite its contents
				// but cannot set the execute bit on a file it does not own (VM-
				// verified). The writable-hooks-directory branch below covers planting
				// a NEW executable hook, which the actor does own.
				continue
			}
			if f, w := t.WritableFor(perm, j.user, "is a git hook run when "+ctxGit(j, source, sub)+"; it executes as "+j.user); w {
				f.Exploit = "echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> " + hp + "   # runs as " + j.user + " on the next git " + sub
				out = append(out, fetchNote(note(f)))
				reported = true
			}
		}
		if !reported {
			if f, w := t.CanCreateIn(hooksDir, j.user, "is the git hooks directory of a repo where "+ctxGit(j, source, sub)+"; a planted hook runs as "+j.user); w {
				f.Exploit = "printf '#!/bin/sh\\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\\n' > " + hooksDir + "/" + plantName + "; chmod +x " + hooksDir + "/" + plantName + "   # runs as " + j.user + " on the next git " + sub
				out = append(out, fetchNote(note(f)))
			}
		}
	}
	return out
}

func ctxGit(j job, source, sub string) string {
	return "a cron job as " + j.user + " runs 'git " + sub + "' (" + source + ")"
}

// gitSubAndRepo returns the git subcommand and the repository working directory,
// honouring -C <dir> and --git-dir=<dir>; the repo defaults to the job's working dir.
func gitSubAndRepo(args []string, cwd string) (sub, repo string) {
	repo = cwd
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" && i+1 < len(args):
			i++
			repo = resolveDir(repo, args[i])
		case strings.HasPrefix(a, "--git-dir="):
			repo = resolveDir(repo, strings.TrimSuffix(strings.TrimPrefix(a, "--git-dir="), "/.git"))
		case a == "-c" && i+1 < len(args):
			i++ // inline config override; skip its value
		case strings.HasPrefix(a, "-"):
			// a global option such as --no-pager
		default:
			return a, repo
		}
	}
	return "", repo
}

func resolveDir(base, dir string) string {
	if strings.HasPrefix(dir, "/") {
		return path.Clean(dir)
	}
	return path.Join(base, dir)
}

// gitRefusesDubiousOwnership reports whether the host git enforces the safe.directory
// ownership check (CVE-2022-24765), mainlined in git 2.35.2. An unreadable version is
// treated as enforcing, so the finding is kept but marked unconfirmed rather than
// asserted.
func gitRefusesDubiousOwnership(t probe.Target) bool {
	out, err := t.Command("git", "--version")
	if err != nil {
		return true
	}
	maj, min, pat := parseGitVersion(out)
	switch {
	case maj == 0:
		return true
	case maj != 2:
		return maj > 2
	case min != 35:
		return min > 35
	default:
		return pat >= 2
	}
}

var gitVersionRe = regexp.MustCompile(`git version (\d+)\.(\d+)(?:\.(\d+))?`)

func parseGitVersion(s string) (maj, min, pat int) {
	m := gitVersionRe.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, 0
	}
	return atoiCron(m[1]), atoiCron(m[2]), atoiCron(m[3])
}

func atoiCron(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// --- glob / directory execute-consumers (Topology, Inject) ---

// execConsumers run the CONTENT of the files they are given, so a file the actor
// plants (matched by a glob, or dropped into a directory they read) is executed as
// the job's user. gnuplot runs system()/load in a .plt; run-parts runs every script
// in a directory; ansible-playbook runs a playbook's tasks; a shell runs the matched
// script. Data-only readers (cat, grep, awk-over-data, tar) are deliberately absent.
// Verified: run-parts executed a planted script as uid 0.
var execConsumers = map[string]bool{
	"gnuplot": true, "run-parts": true, "ansible-playbook": true,
	"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true, "zsh": true,
}

// shellPrograms are the POSIX shells in execConsumers. Unlike gnuplot,
// ansible-playbook, and run-parts, a shell executes only its first positional
// operand (or an inline -c string / -s stdin, neither of which names script
// files on disk); subsequent operands are $1..$N data arguments.
var shellPrograms = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true, "zsh": true,
}

// shellScriptOperand returns the single script-file operand passed to a shell,
// or ok=false when -c (inline command string) or -s (stdin) is present or no
// positional script operand follows the leading options.
func shellScriptOperand(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" || tok == "-" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if tok == "-o" || tok == "+o" || tok == "-O" || tok == "+O" || tok == "--rcfile" || tok == "--init-file" {
			i++ // skip the option's argument
			continue
		}
		if strings.HasPrefix(tok, "--") || strings.HasPrefix(tok, "+") {
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			for j := 1; j < len(tok); j++ {
				switch tok[j] {
				case 'c', 's':
					return "", false // inline command string or stdin, not a script file
				case 'o', 'O':
					if j == len(tok)-1 {
						i++ // trailing -o/-O consumes the next argument
					}
					j = len(tok) // rest of token is the option value, not flags
				}
			}
			continue
		}
		return tok, true
	}
	return "", false
}

// globConsumerFindings reports an execConsumer run over a glob or directory whose
// directory the actor can create files in. Root resolves the glob with DAC override,
// so even a write-only (-wx) directory is exploitable: the actor needs only create
// access, which t.Writers (write+search) confirms.
func globConsumerFindings(t probe.Target, source string, j job, words []string, cwd string) []probe.Finding {
	prog := path.Base(words[0])
	if !execConsumers[prog] {
		return nil
	}
	isShell := shellPrograms[prog]
	var targets []string
	if isShell {
		script, ok := shellScriptOperand(words[1:])
		if !ok {
			return nil
		}
		targets = []string{script}
	} else {
		targets = words[1:]
	}
	for _, raw := range targets {
		if !isShell && strings.HasPrefix(raw, "-") {
			continue // an option, not a target
		}
		dir, label, ok := consumerTargetDir(t, prog, raw, cwd)
		if !ok {
			continue
		}
		dperm, err := t.Stat(dir)
		if err != nil || !dperm.IsDir {
			continue
		}
		scope, _, writable := t.Writers(dperm, j.user)
		if !writable {
			continue
		}
		return []probe.Finding{{
			Path:     source,
			Evidence: "cron job as " + j.user + " runs '" + prog + "' over " + label + " in " + dir + " writable by " + scope + " (" + dperm.ModeString() + " " + dperm.OwnerString() + "): " + j.cmd,
			Actor:    scope,
			Gains:    j.user,
			Effect:   "plant a file " + prog + " executes to run a command as " + j.user,
			Command:  "remove non-root write access to " + dir + " (chown root, chmod go-w)",
			Confirm:  "namei -l " + probe.ShellQuote(dir) + "   # the writable directory " + prog + " executes files from",
			Exploit:  consumerCommand(prog, dir, j.user),
		}}
	}
	return nil
}

// consumerTargetDir resolves the directory the actor must be able to create files in
// for a consumer argument: the directory part of a glob (any consumer), or a directory
// argument itself (run-parts DIR, ansible-playbook DIR). A plain file argument is not a
// plant target here (a writable script file is already caught by jobFindings).
func consumerTargetDir(t probe.Target, prog, raw, cwd string) (dir, label string, ok bool) {
	if i := strings.IndexAny(raw, "*?["); i >= 0 {
		glob := raw
		if !strings.HasPrefix(glob, "/") {
			glob = path.Join(cwd, glob)
			i = strings.IndexAny(glob, "*?[")
		}
		return path.Dir(glob[:i]), "a glob match", true
	}
	if prog == "run-parts" || prog == "ansible-playbook" {
		d := resolveDir(cwd, raw)
		if perm, err := t.Stat(d); err == nil && perm.IsDir {
			return d, "its directory contents", true
		}
	}
	return "", "", false
}

// consumerCommand is the planting command the finding prints for each consumer.
func consumerCommand(prog, dir, user string) string {
	switch prog {
	case "gnuplot":
		return "printf 'system(\"cp /bin/bash /tmp/rb; chmod +s /tmp/rb\")\\n' > " + dir + "/val.plt   # runs as " + user + " when gnuplot loads it"
	case "ansible-playbook":
		return "write a playbook whose task runs 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' into " + dir + "   # runs as " + user
	default: // run-parts and shells execute a planted script
		return "printf '#!/bin/sh\\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\\n' > " + dir + "/00val; chmod +x " + dir + "/00val   # runs as " + user
	}
}

// interpreters run the script named as their first path operand, so that operand
// is an execution target in addition to the interpreter itself.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true, "zsh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"php": true, "node": true, "nodejs": true, "awk": true, "gawk": true,
}

// wrappers run another command given later on the same line. posOperands is how
// many of the wrapper's OWN positional operands precede the wrapped command, after
// its options are consumed: timeout takes a duration, flock takes a lock file, the
// rest take none (env/sudo carry only options and VAR=val, handled below).
var wrappers = map[string]int{
	"timeout": 1, "flock": 1,
	"nice": 0, "ionice": 0, "nohup": 0, "setsid": 0, "stdbuf": 0,
	"time": 0, "env": 0, "sudo": 0, "doas": 0,
}

// wrapperValueOpts lists, per wrapper, the options that consume the following token
// as their value, so it is not mistaken for the wrapped command.
var wrapperValueOpts = map[string]map[string]bool{
	"timeout": {"-s": true, "-k": true, "--signal": true, "--kill-after": true},
	"nice":    {"-n": true, "--adjustment": true},
	"ionice":  {"-c": true, "-n": true, "-p": true},
	"flock":   {"-w": true, "-E": true, "--timeout": true, "--conflict-exit-code": true},
	"stdbuf":  {"-i": true, "-o": true, "-e": true},
	"sudo":    {"-u": true, "-g": true, "-U": true, "--user": true, "--group": true},
	"doas":    {"-u": true},
}

// commandTargets returns the paths a cron command actually EXECUTES: the program it
// runs and, when that program is a shell/interpreter, the script it runs. It splits
// the line on the shell separators that start a new command, and for each segment
// strips redirections (and their targets) and any leading wrapper programs
// (timeout, nice, env, sudo -u, ...) to reach the real command. Data operands,
// option values and redirect targets are deliberately NOT returned: a backup's
// output file or a config the job reads is not a script cron executes.
func commandTargets(cmd string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(token string) {
		if strings.HasPrefix(token, "/") && !isVirtualPath(token) && !seen[token] {
			seen[token] = true
			out = append(out, token)
		}
	}
	for _, seg := range splitCommands(cmd) {
		words := trimTokens(strings.Fields(seg))
		words = stripRedirects(words)
		words = stripWrappers(words)
		if len(words) == 0 {
			continue
		}
		add(words[0])
		if interpreters[path.Base(words[0])] {
			if script := interpreterScript(words[1:]); script != "" {
				add(script)
			}
		}
	}
	return out
}

// trimTokens strips the quote characters a crontab command commonly wraps tokens in.
func trimTokens(words []string) []string {
	for i, w := range words {
		words[i] = strings.Trim(w, "\"';)")
	}
	return words
}

// stripWrappers removes leading wrapper programs (and their options and positional
// operands) so the slice begins at the command they run. It loops, so chained and
// nested wrappers - "nice -n 19 timeout 300 /x", "/usr/bin/env bash /x" - all reduce
// to the real command.
func stripWrappers(words []string) []string {
	for len(words) > 0 {
		prog := path.Base(words[0])
		pos, isWrapper := wrappers[prog]
		if !isWrapper {
			return words
		}
		rest := words[1:]
		valueOpts := wrapperValueOpts[prog]
		for len(rest) > 0 { // consume this wrapper's options and env assignments
			tok := rest[0]
			if strings.HasPrefix(tok, "-") {
				rest = rest[1:]
				if valueOpts[tok] && len(rest) > 0 {
					rest = rest[1:]
				}
				continue
			}
			if prog == "env" && isAssignment(tok) {
				rest = rest[1:]
				continue
			}
			break
		}
		for ; pos > 0 && len(rest) > 0; pos-- { // consume positional operands
			rest = rest[1:]
		}
		words = rest
	}
	return words
}

// stripRedirects drops redirection operators and the targets they consume, so a
// "> /var/log/job.log" or "2>&1" is never treated as an executable.
func stripRedirects(words []string) []string {
	var out []string
	for i := 0; i < len(words); i++ {
		tok := words[i]
		if !isRedirect(tok) {
			out = append(out, tok)
			continue
		}
		if !redirectCarriesTarget(tok) && i+1 < len(words) {
			i++ // the following token is the redirect target
		}
	}
	return out
}

// isRedirect reports whether a token is a shell redirection operator, with or
// without an attached target: ">", ">>", "<", "2>", "&>", ">/dev/null", "2>&1".
func isRedirect(tok string) bool {
	t := strings.TrimLeft(tok, "0123456789")
	return strings.HasPrefix(t, ">") || strings.HasPrefix(t, "<") || strings.HasPrefix(tok, "&>")
}

// redirectCarriesTarget reports whether a redirection token already includes its
// target (">/dev/null", "2>&1"), so the next token is not part of the redirect.
func redirectCarriesTarget(tok string) bool {
	t := strings.TrimLeft(tok, "0123456789")
	t = strings.TrimPrefix(t, "&")
	t = strings.TrimLeft(t, "<>")
	t = strings.TrimPrefix(t, "&") // ">&1"
	return t != ""
}

// interpreterScript returns the first absolute path among an interpreter's
// operands - the script it runs - or "" when the interpreter runs inline code
// (-c / perl -e) or no script path is given.
func interpreterScript(operands []string) string {
	for _, tok := range operands {
		if tok == "-c" || tok == "-e" {
			return "" // inline code follows, not a file
		}
		if strings.HasPrefix(tok, "/") && !isVirtualPath(tok) {
			return tok
		}
	}
	return ""
}

// isVirtualPath matches the kernel pseudo-filesystems. A redirect like
// "> /dev/null" names a path there, but it is never a script cron runs, and
// /dev/null is world-writable by design, so these must not be treated as targets.
func isVirtualPath(p string) bool {
	return strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/")
}

// cronSkipsName reports whether this host's cron ignores a file of the given name
// in /etc/cron.d, so a job in it never runs and must not be flagged. (The
// run-parts directories use runPartsSkipsName, whose rules differ.)
//
// The naming rule differs by implementation:
//   - Debian-family cron (ISC/vixie cron, used on Debian, Ubuntu, Kali) applies the
//     run-parts naming rule: a name must be letters, digits, underscores and
//     hyphens only, so ANY dot - "backup.disabled", ".dpkg-old" - means the file is
//     ignored (unless cron runs with -l/LSB mode, off by default).
//   - cronie (RHEL, Fedora, CentOS, SUSE) is more permissive: it ignores only a
//     leading "." or "#", a trailing "~", and the ".rpmsave"/".rpmorig"/".rpmnew"
//     suffixes - so "backup.disabled" (and, in a run-parts dir, "backup.sh") DOES
//     run there.
//
// We detect Debian by /etc/debian_version. On any other or unknown host we apply
// cronie's rules, which skip fewer files: the safe default for a scanner is to
// report a job, not hide it. (The RHEL run-parts script skips a few more temp
// suffixes, e.g. ",", ".swp"; not modelling those only risks a benign over-report,
// never a missed finding.)
func cronSkipsName(t probe.Target, name string) bool {
	if name == "" {
		return true
	}
	// Ignored by every implementation.
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "#") || strings.HasSuffix(name, "~") {
		return true
	}
	if t.Exists("/etc/debian_version") {
		return !isRunPartsName(name) // Debian: strict [A-Za-z0-9_-] only
	}
	for _, suffix := range []string{".rpmsave", ".rpmorig", ".rpmnew"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// runPartsSkipsName reports whether the host's run-parts ignores a file of the
// given name in a cron.{hourly,daily,weekly,monthly} directory, so a script there
// never runs and must not be flagged.
//
//   - Debian run-parts (debianutils) requires strict [A-Za-z0-9_-] names, so any dot
//     or other character means the file is skipped (verified with `run-parts --test`
//     on Kali).
//   - RHEL/Fedora run-parts (the crontabs shell script) runs e.g. "backup.sh" and
//     even "#hash"; it ignores only a leading ".", a trailing "~" or ",", and the
//     ".cfsaved"/".rpmsave"/".rpmorig"/".rpmnew"/".swp"/",v" suffixes (verified
//     against /usr/bin/run-parts and `run-parts --list` on CentOS 7). Note this
//     differs from cronSkipsName: run-parts does NOT skip a leading "#".
//
// Detected by /etc/debian_version; unknown hosts use the RHEL rules, which skip
// fewer files (the safe default: report, not hide).
func runPartsSkipsName(t probe.Target, name string) bool {
	// A leading dot is skipped everywhere: Debian's strict rule rejects it, and the
	// RHEL run-parts glob (bash "*") never matches a dotfile.
	if name == "" || strings.HasPrefix(name, ".") {
		return true
	}
	if t.Exists("/etc/debian_version") {
		return !isRunPartsName(name) // Debian: strict [A-Za-z0-9_-] only
	}
	if strings.HasSuffix(name, "~") || strings.HasSuffix(name, ",") {
		return true // the crontabs run-parts glob excludes *~ and *,
	}
	for _, suffix := range []string{".cfsaved", ".rpmsave", ".rpmorig", ".rpmnew", ".swp", ",v"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// isRunPartsName reports whether a name is one run-parts will execute: a non-empty
// string of ASCII letters, digits, underscores and hyphens only. run-parts runs
// the cron.hourly/daily/weekly/monthly directories on every distribution, so this
// rule is not distro-specific.
func isRunPartsName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}
