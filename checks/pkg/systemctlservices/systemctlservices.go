// Package systemctlservices implements check T-08.
//
// It reports systemd services that execute a file an attacker can write, or
// whose unit file an attacker can edit. A service with no User= (or User=root)
// runs as root; one with User=svc runs as svc, so a writable program it starts
// is a user-to-user escalation to svc.
//
// This replaces a version that only read the first ExecStart, stat'd the whole
// value as one path (missing any command with arguments or a "-" prefix), was
// fooled by a commented-out "#User=" line, and aborted the whole directory walk
// on the first unreadable unit.
package systemctlservices

import (
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

var unitDirs = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// execKeys are the directives whose value systemd executes.
var execKeys = []string{"ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"}

// interpreters run a script given as their next argument, so that script must be
// checked too, not just the interpreter binary.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "php": true, "env": true,
}

// userLine matches a User= assignment. [ \t]* (not \s*) keeps the match on one line, so
// a bare "User=" does not swallow the next line's value; the captured value may be empty.
var userLine = regexp.MustCompile(`(?m)^[ \t]*User[ \t]*=[ \t]*([^\s#;]*)`)

// dynamicUserLine and permissionsStartOnlyLine match those boolean assignments the
// same way userLine matches User=.
var (
	dynamicUserLine          = regexp.MustCompile(`(?m)^[ \t]*DynamicUser[ \t]*=[ \t]*([^\s#;]*)`)
	permissionsStartOnlyLine = regexp.MustCompile(`(?m)^[ \t]*PermissionsStartOnly[ \t]*=[ \t]*([^\s#;]*)`)
)

// systemd versions that introduced the features T-08 interprets (systemd NEWS and
// systemd.exec(5) "Added in version"). An older systemd logs "Unknown lvalue" for
// DynamicUser= and ignores it, so the unit runs as User= (root by default); it logs
// "Executable path is not absolute, ignoring" for an Exec line with an unknown
// prefix and never runs that line. Both verified on systemd 229 (Ubuntu 16.04).
const (
	versionPlusPrefix  = 231 // "+": run with full privileges
	versionDynamicUser = 232 // DynamicUser=
	versionBangPrefix  = 235 // "!" and "!!": skip setuid()/setgid()/setgroups()
	versionColonPrefix = 243 // ":": no environment variable substitution
)

// dropInDirs is the systemd unit search path for drop-ins, highest priority first.
var dropInDirs = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

// dropIns returns the <name>.d/*.conf files that apply to a unit, in the order systemd
// applies them: a file name in a higher-priority directory masks the same name lower
// down, and the survivors are applied sorted by file name. This finds an /etc override of
// a /usr/lib vendor unit, which reading only the unit's own directory would miss.
func dropIns(t probe.Target, name string) []string {
	chosen := map[string]string{}
	for _, dir := range dropInDirs {
		d := path.Join(dir, name+".d")
		for _, e := range t.Entries(d) {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			if _, masked := chosen[e.Name()]; !masked {
				chosen[e.Name()] = path.Join(d, e.Name())
			}
		}
	}
	names := make([]string, 0, len(chosen))
	for n := range chosen {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, chosen[n])
	}
	return out
}

// Check reports writable systemd service executables and unit files.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding
	var owners []string // owners[i] names the unit that produced findings[i]
	seenUnit := map[string]bool{}
	seenTimer := map[string]bool{}
	sd := detectSystemd(t)

	for _, dir := range unitDirs {
		for _, entry := range t.Entries(dir) {
			name := entry.Name()
			if entry.IsDir() {
				continue
			}
			switch {
			case strings.HasSuffix(name, ".service") && !seenUnit[name]:
				seenUnit[name] = true
				for _, f := range unitFindings(t, sd, dir, name) {
					findings, owners = append(findings, f), append(owners, name)
				}
			case strings.HasSuffix(name, ".timer") && !seenTimer[name]:
				seenTimer[name] = true
				for _, f := range timerFindings(t, dir, name) {
					findings, owners = append(findings, f), append(owners, name)
				}
			}
		}
	}

	findings = mergeShared(findings, owners)
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// mergeShared collapses findings that name the same path with the same evidence
// (one writable file or directory reached through several units, such as a shared
// ExecStart binary or two binaries whose RUNPATH resolves to one directory). Plain
// deduplication would keep an arbitrary one, possibly the unit running as a service
// account rather than the one running as root. The most severe finding is kept and
// its effect names every other unit the same path reaches.
func mergeShared(findings []probe.Finding, owners []string) []probe.Finding {
	type group struct {
		best   int
		others []string
	}
	groups := map[string]*group{}
	var order []string
	for i, f := range findings {
		key := f.Path + "\x00" + f.Evidence
		g, ok := groups[key]
		if !ok {
			groups[key] = &group{best: i}
			order = append(order, key)
			continue
		}
		if f.Severity() > findings[g.best].Severity() {
			g.others = append(g.others, owners[g.best]+" as "+findings[g.best].Gains)
			g.best = i
		} else {
			g.others = append(g.others, owners[i]+" as "+f.Gains)
		}
	}
	out := make([]probe.Finding, 0, len(order))
	for _, key := range order {
		g := groups[key]
		f := findings[g.best]
		var also []string
		seen := map[string]bool{owners[g.best] + " as " + f.Gains: true}
		for _, o := range g.others {
			if !seen[o] {
				seen[o] = true
				also = append(also, o)
			}
		}
		if len(also) > 0 {
			sort.Strings(also)
			f.Effect += "; also reached through " + strings.Join(also, ", ")
		}
		out = append(out, f)
	}
	return out
}

// systemdInfo is the host systemd version; known is false when it cannot be read.
type systemdInfo struct {
	version int
	known   bool
}

// atLeast reports whether the host systemd is known to be at least version v.
func (s systemdInfo) atLeast(v int) bool { return s.known && s.version >= v }

// supports reports whether the host systemd honours a feature added in version v.
// An unknown version is treated as current, so a prefix that elevates a command to
// root is reported rather than dropped.
func (s systemdInfo) supports(v int) bool { return !s.known || s.version >= v }

var sharedLibVersion = regexp.MustCompile(`^libsystemd-shared-([0-9]+)`)
var systemctlVersion = regexp.MustCompile(`(?m)^systemd ([0-9]+)`)

// detectSystemd reads the host systemd version without starting a process when it
// can: systemd >= 231 installs its private library as libsystemd-shared-<version>.so
// (/usr/lib/systemd, /lib/systemd, /usr/lib64/systemd, or a multiarch
// /usr/lib/<triplet>/systemd). Older systemd has no such file, so the fallback is
// "systemctl --version", which any user may run.
func detectSystemd(t probe.Target) systemdInfo {
	dirs := []string{"/usr/lib/systemd", "/lib/systemd", "/usr/lib64/systemd", "/lib64/systemd"}
	for _, base := range []string{"/usr/lib", "/lib"} {
		for _, e := range t.Entries(base) {
			if strings.Contains(e.Name(), "-linux-") {
				dirs = append(dirs, path.Join(base, e.Name(), "systemd"))
			}
		}
	}
	best := systemdInfo{}
	for _, d := range dirs {
		for _, e := range t.Entries(d) {
			if m := sharedLibVersion.FindStringSubmatch(e.Name()); m != nil {
				if v, err := strconv.Atoi(m[1]); err == nil && v > best.version {
					best = systemdInfo{version: v, known: true}
				}
			}
		}
	}
	if best.known {
		return best
	}
	if out, err := t.Command("systemctl", "--version"); err == nil {
		if m := systemctlVersion.FindStringSubmatch(out); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil {
				return systemdInfo{version: v, known: true}
			}
		}
	}
	return systemdInfo{}
}

// lastBool returns the last boolean assignment matched by re (systemd applies the
// last one across the unit and its drop-ins); an empty value resets to false.
func lastBool(re *regexp.Regexp, content string) bool {
	val := false
	for _, m := range re.FindAllStringSubmatch(content, -1) {
		switch strings.ToLower(m[1]) {
		case "1", "yes", "y", "true", "t", "on":
			val = true
		default:
			val = false
		}
	}
	return val
}

// validDynamicName is systemd's strict user-name rule (valid_user_group_name): a
// letter or '_' first, then letters, digits, '_' or '-', at most 31 characters.
var validDynamicName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,30}$`)

// dynamicUserName is the account systemd allocates for DynamicUser=yes without
// User=: the unit name prefix (the part before "@" or the type suffix). When the
// prefix is not a valid user name systemd uses a hashed "_du<hex>" name instead
// (live: val_revR2.c.service ran as _due80e3eeca1ffe1b1), so a generic label is
// returned for it; the effect line still says "(DynamicUser)".
func dynamicUserName(unitName string) string {
	n := strings.TrimSuffix(unitName, path.Ext(unitName))
	if i := strings.IndexByte(n, '@'); i >= 0 {
		n = n[:i]
	}
	if !validDynamicName.MatchString(n) {
		return "_du<hash>"
	}
	return n
}

// fixDir is the confirm/fix line for a writable directory finding; <dir> appears twice.
const fixDir = "chown root:root <dir>; chmod 755 <dir>   # then systemctl daemon-reload"

func unitFindings(t probe.Target, sd systemdInfo, dir, name string) []probe.Finding {
	unitPath := path.Join(dir, name)
	content, err := t.Read(unitPath)
	if err != nil {
		return nil // unreadable or dangling symlink: skip this unit, not the rest
	}
	var findings []probe.Finding

	// Merge drop-in overrides the way systemd does: from every directory on the unit
	// search path (so an /etc override of a /usr/lib vendor unit counts), not only the
	// directory the unit was found in. A drop-in can change User= or add Exec lines.
	for _, conf := range dropIns(t, name) {
		extra, err := t.Read(conf)
		if err != nil {
			continue
		}
		content += "\n" + extra
		// A writable drop-in is as powerful as a writable unit: it can set ExecStart= or
		// User=. Victim is root, because whoever writes it also chooses User=.
		if perm, ok, _ := t.StatFile(conf); ok {
			if f, w := t.WritableFor(perm, "root", "is a systemd drop-in for "+name+"; rewrite its ExecStart= or User="); w {
				f.Exploit = "printf '[Service]\\nExecStart=\\nExecStart=/bin/sh -c \"cp /bin/bash /tmp/rb;chmod +s /tmp/rb\"\\n' >> " + conf + "   # drop-in override; runs as the unit's user on restart"
				findings = append(findings, f)
			}
		}
	}

	// systemd applies the LAST User= assignment across the unit and its drop-ins; an
	// empty value ("User=") resets to the default, root.
	victim := "root"
	userSet := false
	for _, m := range userLine.FindAllStringSubmatch(content, -1) {
		if m[1] == "" {
			victim, userSet = "root", false
		} else {
			victim, userSet = m[1], true
		}
	}
	// DynamicUser=yes without User= runs the unit as a transient account named after
	// the unit, but only on systemd >= 232; an older systemd ignores the directive and
	// runs it as root. With an unknown version, keep root.
	dynamic := false
	if !userSet && lastBool(dynamicUserLine, content) && sd.atLeast(versionDynamicUser) {
		if n := dynamicUserName(name); n != "" && n != "root" {
			victim, dynamic = n, true
		}
	}
	permissionsStartOnly := lastBool(permissionsStartOnlyLine, content)
	preload := probe.SplitPreload(unitEnv(t, content)["LD_PRELOAD"])

	// The unit file itself: rewriting it changes what runs as the victim. If it is not
	// writable, a writable *directory* lets an attacker rename it and drop a replacement.
	if perm, ok, _ := t.StatFile(unitPath); ok {
		if f, writable := t.WritableFor(perm, victim, "its ExecStart runs as "+victim+"; rewrite it"); writable {
			f.Exploit = "u=" + unitPath + "; new=$(sed 's#^ExecStart=.*#ExecStart=/bin/sh -c \"cp /bin/bash /tmp/rb;chmod +s /tmp/rb\"#' \"$u\"); printf '%s\\n' \"$new\" > \"$u\"   # in-place rewrite via redirect (needs file write, not dir write); then on restart: /tmp/rb -p"
			findings = append(findings, f)
		} else if f, w := t.ReplaceableFor(unitPath, victim, "defines what runs as "+victim+"; replace the unit file via its writable directory"); w {
			f.Command = strings.Replace(fixDir, "<dir>", path.Dir(unitPath), 2)
			findings = append(findings, f)
		}
	}

	// Each executed program (and any script it interprets). A file that is not writable
	// but sits in a writable directory can be renamed away and replaced. ELF binaries
	// are also checked for writable (or creatable) DT_RPATH / DT_RUNPATH directories.
	for _, line := range execLines(content) {
		prefixes, command := parseExecPrefixes(line.value)
		runAs, runs := lineVictim(sd, victim, line.key, prefixes, permissionsStartOnly)
		if !runs {
			continue // this systemd ignores the whole line
		}
		as := runAs
		if dynamic && runAs != "root" {
			as = runAs + " (DynamicUser)"
		}
		for _, target := range execTargets(command, prefixes.argv0) {
			if scannerRelative(target) {
				continue
			}
			perm, ok, _ := t.StatFile(target)
			if !ok {
				continue
			}
			effect := "is executed by " + name + " as " + as
			if f, writable := t.WritableFor(perm, runAs, effect); writable {
				f.Exploit = "echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> " + target + "   # runs as " + runAs + " on restart"
				findings = append(findings, f)
			} else if f, w := t.ReplaceableFor(target, runAs, "it "+effect+"; replace it via its writable directory"); w {
				f.Command = strings.Replace(fixDir, "<dir>", path.Dir(target), 2)
				findings = append(findings, f)
			}
			findings = append(findings, elfRpathFindings(t, target, name, runAs, preload)...)
		}
		// Interpreter library-path hijack: a Python ExecStart loads stdlib modules,
		// .pth files and sys.path directories the actor may be able to write (gap
		// cluster 4). The interpreter program and its script are taken from the Exec
		// command (or a script's #! shebang); PythonHijackFindings returns nothing for
		// a non-Python program.
		if interp, script := pythonExecTarget(t, command, prefixes.argv0); interp != "" {
			ctx := "executed by " + name + " as " + as
			findings = append(findings, t.PythonHijackFindings(interp, script, runAs, ctx)...)
		}
	}

	// A writable drop-in directory lets someone add a new .conf that overrides the unit,
	// even when every existing drop-in is read-only. Victim is root: a new .conf sets User=.
	for _, d := range dropInDirs {
		dd := path.Join(d, name+".d")
		if f, w := t.CanCreateIn(dd, "root", "is the drop-in directory for "+name+"; a new .conf here can set ExecStart= and User="); w {
			f.Command = strings.Replace(fixDir, "<dir>", dd, 2)
			findings = append(findings, f)
		}
	}
	return findings
}

// elfRpathFindings checks DT_RPATH and DT_RUNPATH directories of an ELF binary
// executed by a systemd service. If a listed directory exists and is writable,
// or does not exist yet under a writable ancestor directory (such as a leftover
// /tmp/... CI build path), an attacker can plant a shared library loaded as victim.
func elfRpathFindings(t probe.Target, binary, unitName, victim string, preload []string) []probe.Finding {
	var findings []probe.Finding
	for _, rdir := range t.ELFLoaderPathsWithPreload(binary, preload) {
		if t.Exists(rdir) {
			effect := "is in the ELF RPATH/RUNPATH of " + binary + " (executed by " + unitName + " as " + victim + "); plant a shared library there for code execution as " + victim
			if f, writable := t.CanCreateIn(rdir, victim, effect); writable {
				f.Exploit = "ldd " + binary + "   # place a matching shared library with a constructor payload in " + rdir + "; runs as " + victim + " when " + unitName + " starts"
				findings = append(findings, f)
			}
			continue
		}
		// Missing RPATH directory: walk up to the deepest existing ancestor directory.
		anc := path.Dir(rdir)
		for anc != "/" && anc != "." && !t.Exists(anc) {
			anc = path.Dir(anc)
		}
		effect := "allows creating missing ELF RPATH/RUNPATH directory " + rdir + " of " + binary + " (executed by " + unitName + " as " + victim + ") and planting a shared library"
		if f, writable := t.CanCreateIn(anc, victim, effect); writable {
			f.Exploit = "mkdir -p " + rdir + " && ldd " + binary + "   # drop a matching shared library into " + rdir + "; runs as " + victim + " when " + unitName + " starts"
			findings = append(findings, f)
		}
	}
	return findings
}

// timerFindings reports a writable .timer unit. systemd activates timers as root,
// so rewriting one (its OnCalendar schedule or the Unit= it triggers) runs a unit of
// the attacker's choosing as root. The triggered service's own ExecStart/unit is
// already covered by the .service scan.
func timerFindings(t probe.Target, dir, name string) []probe.Finding {
	unitPath := path.Join(dir, name)
	perm, ok, _ := t.StatFile(unitPath)
	if !ok {
		return nil
	}
	f, writable := t.WritableFor(perm, "root",
		"is a systemd timer activated as root; rewrite its Unit= or OnCalendar to run a unit you control")
	if !writable {
		return nil
	}
	f.Exploit = "u=" + unitPath + "; new=$(sed 's#^Unit=.*#Unit=evil.service#' \"$u\"); printf '%s\\n' \"$new\" > \"$u\"   # in-place rewrite via redirect (needs file write, not dir write); point the timer at a .service whose ExecStart you can write (see T-08)"
	return []probe.Finding{f}
}

// execLine is one Exec* directive: its key (ExecStart, ExecStartPre, ...) and value.
type execLine struct{ key, value string }

// execLines returns the Exec* commands systemd keeps after reading content (the
// unit followed by its drop-ins, in load order).
func execLines(content string) []execLine {
	var values []execLine
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		for _, key := range execKeys {
			rest := strings.TrimPrefix(line, key)
			if rest == line { // key is not a prefix
				continue
			}
			rest = strings.TrimSpace(rest)
			// Guard against ExecStart matching ExecStartPre: the key must be
			// followed by '=' (optionally after spaces), nothing else.
			if strings.HasPrefix(rest, "=") {
				value := strings.TrimSpace(rest[1:])
				if value == "" {
					// An empty assignment ("ExecStart=", typically in a drop-in)
					// clears every earlier command of that key.
					kept := values[:0]
					for _, v := range values {
						if v.key != key {
							kept = append(kept, v)
						}
					}
					values = kept
				} else {
					values = append(values, execLine{key, value})
				}
				break
			}
		}
	}
	return values
}

// execTargets extracts the files systemd actually runs from one Exec command (its
// prefixes already removed): the program, plus the script when the program is an
// interpreter. With the "@" prefix the second word is argv[0], not an argument.
func execTargets(command string, argv0 bool) []string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return nil
	}

	var targets []string
	program := fields[0]
	if strings.HasPrefix(program, "/") {
		targets = append(targets, program)
	}
	args := fields[1:]
	if argv0 && len(args) > 0 {
		args = args[1:]
	}
	if interpreters[path.Base(program)] {
		for _, arg := range args {
			if strings.HasPrefix(arg, "/") { // the script being interpreted
				targets = append(targets, arg)
				break
			}
		}
	}
	return targets
}

// pythonExecTarget returns the Python interpreter program and the script path of an
// Exec command (prefixes already stripped), or "","" when the program is not Python
// (directly or via a #! shebang). The interpreter is returned even without a script
// (an inline -c/-m run) so the .pth and sys.path-directory findings, which do not need
// the script, still apply.
func pythonExecTarget(t probe.Target, command string, argv0 bool) (interp, script string) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "", ""
	}
	program := fields[0]
	if !isPythonName(program) {
		if !strings.HasPrefix(program, "/") || scannerRelative(program) {
			return "", ""
		}
		if shebang := pythonShebang(t, program); shebang != "" {
			return shebang, program
		}
		return "", ""
	}
	args := fields[1:]
	if argv0 && len(args) > 0 {
		args = args[1:]
	}
	for _, a := range args {
		if a == "-c" || a == "-m" {
			return program, "" // inline code or module: no script file
		}
		if strings.HasPrefix(a, "/") {
			return program, a
		}
	}
	return program, ""
}

// isPythonName reports whether s (a path or bare command name) names CPython.
func isPythonName(s string) bool {
	base := strings.TrimPrefix(path.Base(s), "-")
	return base == "python" || strings.HasPrefix(base, "python2") || strings.HasPrefix(base, "python3")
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
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if eq := strings.IndexByte(tok, '='); eq > 0 && !strings.ContainsAny(tok[:eq], " \t") {
			continue
		}
		if isPythonName(tok) {
			return tok
		}
		return ""
	}
	return ""
}

// execPrefixes are the special characters systemd.service(5) allows before an Exec
// command; they may appear in any order.
type execPrefixes struct {
	argv0    bool // "@": the next word is argv[0]
	plus     bool // "+": full privileges, User=/DynamicUser= not applied
	bang     bool // "!": User=/Group= credentials not applied, so the command runs as root
	bangbang bool // "!!": like "!" only where the kernel lacks ambient capabilities
	colon    bool // ":": no environment variable substitution
}

// parseExecPrefixes splits the leading modifiers ("-", "@", ":", "+", "!", "!!")
// from an Exec value and returns them with the remaining command.
func parseExecPrefixes(value string) (execPrefixes, string) {
	var p execPrefixes
	value = strings.TrimSpace(value)
	for len(value) > 0 {
		switch {
		case strings.HasPrefix(value, "!!"):
			p.bangbang = true
			value = value[2:]
		case value[0] == '!':
			p.bang = true
			value = value[1:]
		case value[0] == '+':
			p.plus = true
			value = value[1:]
		case value[0] == '@':
			p.argv0 = true
			value = value[1:]
		case value[0] == ':':
			p.colon = true
			value = value[1:]
		case value[0] == '-':
			value = value[1:]
		default:
			return p, value
		}
		value = strings.TrimSpace(value)
	}
	return p, value
}

// lineVictim returns the account one Exec line runs as, and false when the host
// systemd predates one of its prefixes and therefore ignores the line. "+" and "!"
// skip the User= credentials, so the command runs as root (verified on systemd 257:
// uid=0 for both, while the unit's ExecStart ran as User=nobody). "!!" is a no-op on
// any kernel with ambient capabilities (Linux >= 4.3), so the unit's account applies.
// PermissionsStartOnly=yes runs every Exec line except ExecStart= as root (verified on
// systemd 229 and 257).
func lineVictim(sd systemdInfo, unitVictim, key string, p execPrefixes, permissionsStartOnly bool) (string, bool) {
	if (p.plus && !sd.supports(versionPlusPrefix)) ||
		((p.bang || p.bangbang) && !sd.supports(versionBangPrefix)) ||
		(p.colon && !sd.supports(versionColonPrefix)) {
		return "", false
	}
	if p.plus || p.bang {
		return "root", true
	}
	if permissionsStartOnly && key != "ExecStart" {
		return "root", true
	}
	return unitVictim, true
}

// scannerRelative reports paths that name an object of whichever process opens them
// (/dev/stdin, /dev/fd/N, /proc/self/...). Stat'ing one describes the scanner's own
// file descriptors (such as its report log), not anything the service would run.
func scannerRelative(p string) bool {
	switch p {
	case "/dev/stdin", "/dev/stdout", "/dev/stderr", "/proc/self", "/proc/thread-self":
		return true
	}
	return strings.HasPrefix(p, "/dev/fd/") || strings.HasPrefix(p, "/proc/self/") ||
		strings.HasPrefix(p, "/proc/thread-self/")
}

var (
	environmentLine     = regexp.MustCompile(`^[ \t]*Environment[ \t]*=(.*)$`)
	environmentFileLine = regexp.MustCompile(`^[ \t]*EnvironmentFile[ \t]*=(.*)$`)
)

// unitEnv returns the environment the unit's commands get from Environment= and
// EnvironmentFile= (read in order; an empty assignment clears earlier ones of that
// directive; variables from EnvironmentFile= override Environment=, as in
// systemd.exec(5)). Only used to see an LD_PRELOAD the loader will honour.
// Specifiers and variable references are not expanded.
func unitEnv(t probe.Target, content string) map[string]string {
	var assigns, files []string
	for _, line := range strings.Split(content, "\n") {
		if m := environmentLine.FindStringSubmatch(line); m != nil {
			if strings.TrimSpace(m[1]) == "" {
				assigns = nil
			} else {
				assigns = append(assigns, splitQuoted(m[1])...)
			}
		} else if m := environmentFileLine.FindStringSubmatch(line); m != nil {
			v := strings.TrimSpace(m[1])
			if v == "" {
				files = nil
			} else {
				files = append(files, strings.TrimPrefix(v, "-"))
			}
		}
	}
	env := map[string]string{}
	for _, a := range assigns {
		if k, v, ok := strings.Cut(a, "="); ok {
			env[k] = v
		}
	}
	for _, f := range files {
		body, err := t.Read(strings.TrimSpace(f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				env[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"'")
			}
		}
	}
	return env
}

// splitQuoted splits an Environment= value into its assignments: words separated
// by whitespace, where single or double quotes group a word and are removed.
func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	inWord := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}
