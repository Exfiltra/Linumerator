// Package sysvinit implements check T-21: writable SysV init scripts and
// inetd/xinetd service configuration and target programs.
//
// On a systemd host, systemd-sysv-generator turns every /etc/init.d LSB script
// into a generated unit whose ExecStart is "/etc/init.d/<name> start" (verified
// on Ubuntu 16.04: /run/systemd/generator.late/apparmor.service carries
// SourcePath=/etc/init.d/apparmor). The script therefore runs as root on service
// start or at boot, so a writable init script is root code execution. T-08 covers
// only native systemd units and T-11 only rc.local, so these scripts are an
// uncovered surface (gap item G-4).
//
// systemd-sysv-generator does NOT wrap a script when a native unit of the same
// name exists (ssh.service beside /etc/init.d/ssh, verified on Ubuntu 16.04), and
// service/invoke-rc.d then call the native unit; such a script runs only if root
// invokes /etc/init.d/<name> directly, so it is reported LOW. Whether a wrapped
// script also runs at boot depends on an /etc/rcN.d/S??<name> link, which the
// effect states.
//
// inetd and xinetd run the program named in their configuration when a client
// connects, usually as root. Two classes of findings are reported:
//   - Writable inetd.conf, inetd.d/*, xinetd.conf, xinetd.d/* or the xinetd.d
//     directory itself (applies after the next reload/SIGHUP, restart or boot).
//   - Writable or replaceable server binaries (and interpreter scripts) named by
//     active (non-disabled, non-INTERNAL) entries inside readable inetd/xinetd
//     configs, which inetd/xinetd execve fresh on each incoming connection.
//
// Only the xinetd configuration xinetd actually loads is considered, parsed by
// xinetd's own rules (xinetdConfig/parseXinetdFile): the -f file of a running
// xinetd or /etc/xinetd.conf (absent: nothing loads), its top-level
// include/includedir directives (an unincluded /etc/xinetd.d is never read),
// the defaults enabled/disabled lists of every loaded file, and the entry and
// attribute syntax that makes xinetd reject a service. Targets that are or
// resolve through kernel pseudo-paths (/proc/*, /dev/fd/*, /dev/std*) are
// ignored. With no inetd/xinetd
// process running the configuration is inert and reported LOW.
//
// A fourth surface (postfix.go) covers Postfix master.cf `pipe` transports, which
// run an argv script as their user= attribute on mail delivery: a writable such
// script is code execution as that user. See postfix.go for the details.
//
// Documentation: docs/T-21-sysv-inetd-services.md
package sysvinit

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// rcLocal paths are reported by T-11; skip them here to avoid a duplicate.
var rcLocal = map[string]bool{"/etc/init.d/rc.local": true, "/etc/rc.local": true}

var superInterpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "php": true, "env": true,
}

// Check reports writable SysV init scripts and inetd/xinetd configs and server programs.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	var findings []probe.Finding
	findings = append(findings, scanInitd(t)...)
	findings = append(findings, scanInetd(t)...)
	findings = append(findings, scanXinetd(t)...)
	findings = append(findings, scanPostfix(t)...)

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// scanInitd reports writable, executable /etc/init.d scripts.
func scanInitd(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	for _, e := range t.Entries("/etc/init.d") {
		if e.IsDir() {
			continue
		}
		p := path.Join("/etc/init.d", e.Name())
		if rcLocal[p] {
			continue
		}
		perm, ok, _ := t.StatFile(p)
		if !ok || perm.Mode&0o111 == 0 {
			continue
		}
		name := e.Name()
		unit, shadowed := nativeUnit(t, name)
		effect := "add a command to an init script that runs as root when the service is started (no /etc/rcN.d S-link, so not at boot)"
		if bootEnabled(t, name) {
			effect = "add a command to an init script that runs as root at boot (S-link in /etc/rcN.d) and whenever the service is started"
		}
		if shadowed {
			effect = "add a command to an init script that systemd does not run: native unit " + unit + " takes precedence, so it runs only if root invokes " + p + " directly"
		}
		finding, writable := t.Writable(perm, effect)
		if !writable {
			continue
		}
		if shadowed {
			finding.Sev = probe.SevLow
		}
		finding.Exploit = "echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> " + p + "   # then start/restart the service (or wait for boot): /tmp/rb -p"
		findings = append(findings, finding)
	}
	return findings
}

// scanInetd reports writable classic inetd configuration files and writable or
// replaceable server programs referenced by active inetd service lines.
func scanInetd(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	files := []string{"/etc/inetd.conf"}
	for _, e := range t.Entries("/etc/inetd.d") {
		if !e.IsDir() {
			files = append(files, path.Join("/etc/inetd.d", e.Name()))
		}
	}
	for _, f := range files {
		perm, ok, _ := t.StatFile(f)
		if !ok {
			continue
		}
		if finding, writable := t.Writable(perm, "rewrite an inetd service line to run an arbitrary program (typically as root) on connection, after the next inetd reload (SIGHUP), restart or boot"); writable {
			finding.Exploit = "echo 'ingreslock stream tcp nowait root /bin/sh sh -i' >> " + f + "   # inetd spawns a root shell on the ingreslock port after reload/restart"
			findings = append(findings, inertUnless(t, finding, "inetd"))
		}
		if content, err := t.Read(f); err == nil {
			findings = append(findings, scanInetdTargets(t, f, content)...)
		}
	}
	return findings
}

// scanInetdTargets checks the server programs (and tcpd/interpreter targets) of
// active lines in an inetd configuration file:
//
//	<service> <socktype> <proto> <flags> <user[:group]> <server_path> [<argv...>]
func scanInetdTargets(t probe.Target, cfgPath, content string) []probe.Finding {
	var findings []probe.Finding
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[5] == "internal" || !strings.HasPrefix(fields[5], "/") {
			continue
		}
		svcName := fields[0]
		victim := resolveUser(t, parseInetdUser(fields[4]))
		for _, target := range resolveServerTargets(fields[5], fields[6:], true) {
			findings = append(findings, checkSuperTarget(t, "inetd", svcName, cfgPath, victim, target)...)
		}
	}
	return findings
}

// shellNames are the interpreters whose -s reads the script from stdin and whose
// -o/-O/--rcfile take a value (unlike, e.g., python -s / -O).
var shellNames = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true}

// resolveUser maps a numeric user (xinetd and inetd accept a UID) to its account
// name, because ownership and the victim are compared by name.
func resolveUser(t probe.Target, user string) string {
	uid, err := strconv.Atoi(user)
	if err != nil {
		return user
	}
	if uid == 0 {
		return "root"
	}
	if name := t.UserName(uid); name != "" {
		return name
	}
	return user
}

func parseInetdUser(field string) string {
	u := field
	if idx := strings.IndexAny(u, ":."); idx >= 0 {
		u = u[:idx]
	}
	if u == "" || u == "0" {
		return "root"
	}
	return u
}

// xinetdConf is the configuration file xinetd reads when started without -f.
const xinetdConf = "/etc/xinetd.conf"

// xinetdStockDir is the drop-in directory the stock xinetd.conf includes.
const xinetdStockDir = "/etc/xinetd.d"

// maxIncludeDepth bounds include/includedir recursion (xinetd itself does not
// guard against include loops; the scanner must).
const maxIncludeDepth = 8

// readXinetdFile reads one xinetd configuration file. It is a variable so tests
// can simulate a file the scanning user is not permitted to read (tests run as
// root, where chmod 000 does not deny reads).
var readXinetdFile = func(t probe.Target, p string) (string, error) { return t.Read(p) }

// xinetdService is one service entry that xinetd accepts.
type xinetdService struct {
	name       string
	id         string
	cfgPath    string
	user       string
	server     string
	serverArgs []string
	internal   bool
}

// xinetdLayout is what xinetd loads: the configuration files it parses, the
// directories it reads through includedir, the services it accepts, and the
// enabled/disabled lists of the defaults blocks.
type xinetdLayout struct {
	files    []string
	dirs     []string
	services []xinetdService
	enabled  map[string]bool // nil unless some defaults block sets "enabled"
	disabled map[string]bool
}

// active reports whether xinetd keeps svc after remove_disabled_services
// (confparse.c): with an "enabled" list, only listed ids survive; ids in the
// "disabled" list are removed. Both lists are matched against the service id.
func (l xinetdLayout) active(svc xinetdService) bool {
	if l.enabled != nil && !l.enabled[svc.id] {
		return false
	}
	return !l.disabled[svc.id]
}

// xinetdConfigRoots returns the configuration files xinetd starts from: the
// -f <file> of each running xinetd (options.c; the last -f wins), and
// /etc/xinetd.conf for a running xinetd without -f or when none runs (the file
// the next start reads). A relative -f path cannot be resolved by the scanner;
// it is returned as-is and treated as unreadable.
func xinetdConfigRoots(t probe.Target) []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			roots = append(roots, p)
		}
	}
	for _, pid := range processPIDs(t, "xinetd") {
		cfg := xinetdConf
		raw, err := t.Read(filepath.Join("/proc", pid, "cmdline"))
		if err == nil {
			argv := strings.Split(strings.TrimRight(raw, "\x00"), "\x00")
			for i := 1; i < len(argv); i++ {
				switch argv[i] {
				case "-f":
					if i+1 < len(argv) {
						i++
						cfg = argv[i]
					}
				case "-filelog", "-syslog", "-limit", "-pidfile", "-logprocs", "-shutdownprocs", "-cc":
					i++ // option value
				}
			}
		}
		if strings.HasPrefix(cfg, "/") {
			cfg = path.Clean(cfg)
		}
		add(cfg)
	}
	if len(roots) == 0 {
		add(xinetdConf)
	}
	return roots
}

// xinetdConfig follows xinetd's configuration loading (parse.c, includedir.c,
// confparse.c) from each root file:
//   - a root that does not exist loads nothing: xinetd exits at start-up
//     without its configuration (init.c "couldn't get configuration") and a
//     failed SIGHUP reconfiguration keeps the old services;
//   - a root that exists but the scanning user may not read (e.g. a 0600
//     xinetd.conf in a low-privilege scan) hides its includes, so the stock
//     layout (includedir /etc/xinetd.d) is assumed rather than going quiet;
//   - otherwise top-level include/includedir directives are followed
//     recursively; a drop-in directory nothing includes is never read (S-08).
func xinetdConfig(t probe.Target) xinetdLayout {
	l := xinetdLayout{disabled: map[string]bool{}}
	seenFile := map[string]bool{}
	seenDir := map[string]bool{}

	var addFile func(f string, depth int)
	var addDir func(d string, depth int)
	addFile = func(f string, depth int) {
		if seenFile[f] {
			return
		}
		seenFile[f] = true
		l.files = append(l.files, f)
		content, err := readXinetdFile(t, f)
		if err != nil {
			return // writability is still checked; contents are unknown
		}
		p := parseXinetdFile(content)
		for _, svc := range p.services {
			svc.cfgPath = f
			l.services = append(l.services, svc)
		}
		if p.enabledSet && l.enabled == nil {
			l.enabled = map[string]bool{}
		}
		for _, n := range p.enabled {
			l.enabled[n] = true
		}
		for _, n := range p.disabled {
			l.disabled[n] = true
		}
		if depth >= maxIncludeDepth {
			return
		}
		for _, inc := range p.includes {
			if inc.dir {
				addDir(inc.path, depth+1)
			} else {
				addFile(inc.path, depth+1)
			}
		}
	}
	addDir = func(d string, depth int) {
		if seenDir[d] {
			return
		}
		seenDir[d] = true
		l.dirs = append(l.dirs, d)
		for _, f := range includedirFiles(t, d) {
			addFile(f, depth)
		}
	}

	for _, root := range xinetdConfigRoots(t) {
		if !strings.HasPrefix(root, "/") {
			addDir(xinetdStockDir, 1) // relative -f: unknown file, assume stock layout
			continue
		}
		perm, err := t.Stat(root)
		if err != nil || perm.IsDir {
			continue // absent (or not a file): xinetd loads nothing from it
		}
		if _, err := readXinetdFile(t, root); err != nil {
			seenFile[root] = true
			l.files = append(l.files, root)
			addDir(xinetdStockDir, 1)
			continue
		}
		addFile(root, 0)
	}
	return l
}

// includedirFiles lists the files xinetd's includedir reads from dir: it skips
// names containing a dot or ending in a tilde (xinetd.conf(5); includedir.c also
// skips "." and ".." this way) and anything that is not a regular file.
func includedirFiles(t probe.Target, dir string) []string {
	var files []string
	for _, e := range t.Entries(dir) {
		n := e.Name()
		if strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
			continue
		}
		p := path.Join(dir, n)
		if perm, err := t.Stat(p); err != nil || !perm.Mode.IsRegular() {
			continue
		}
		files = append(files, p)
	}
	return files
}

type xinetdInclude struct {
	path string
	dir  bool
}

// xinetdParsed is what one xinetd configuration file contributes.
type xinetdParsed struct {
	includes   []xinetdInclude
	services   []xinetdService
	enabledSet bool // a defaults block set "enabled" (even to an empty list)
	enabled    []string
	disabled   []string
}

// xinetdLines returns the lines xinetd's next_line() yields: blank lines and
// lines whose first non-blank character is '#' are skipped. A '#' later in a
// line is NOT a comment (parsesup.c).
func xinetdLines(content string) []string {
	var lines []string
	for _, raw := range strings.Split(content, "\n") {
		s := strings.TrimLeft(raw, " \t\r\f\v")
		if s == "" || s[0] == '#' {
			continue
		}
		lines = append(lines, raw)
	}
	return lines
}

// onlyChar mirrors line_has_only_1_char: the line holds exactly one ch and
// nothing else but blanks.
func onlyChar(line string, ch byte) bool {
	return strings.TrimSpace(line) == string(ch)
}

// parseAttrLine mirrors parse_line/get_attr_op: "name OP value ...", where the
// name must be followed by a blank before the operator ("user=root" is an
// error) and OP is "=", "+=" or "-=". ok=false means the line fails to parse.
func parseAttrLine(line string) (name, op string, values []string, ok bool) {
	s := strings.TrimLeft(line, " \t\r\f\v")
	end := strings.IndexAny(s, " \t\r\f\v=")
	if end <= 0 || s[end] == '=' {
		return "", "", nil, false
	}
	name = s[:end]
	rest := strings.TrimLeft(s[end:], " \t\r\f\v")
	switch {
	case strings.HasPrefix(rest, "="):
		op, rest = "=", rest[1:]
	case strings.HasPrefix(rest, "+="), strings.HasPrefix(rest, "-="):
		op, rest = rest[:2], rest[2:]
	default:
		return "", "", nil, false
	}
	return name, op, strings.Fields(rest), true
}

// parseXinetdFile mirrors parse_conf_file / find_next_entry / parse_entry /
// skip_entry of xinetd for one file:
//   - between entries, a line whose first token is "include"/"includedir" (with
//     a path), "service <name>" or "defaults" starts an entry; "service" and
//     "defaults" need the next line to be a lone "{" (so "service x {" on one
//     line is rejected). Anything else is a bad entry and every line up to the
//     next lone "}" is skipped - directives inside that span are inactive;
//   - an entry ends at a lone "}"; braces inside attribute values do not count;
//   - a service with an unparsable attribute line, or with "disable" set to
//     anything but "no", is dropped; single-valued attributes keep their first
//     setting and need exactly one value; socket_type, wait, user and server
//     are required (confparse.c service_attr_check) unless the service is
//     INTERNAL;
//   - only the first defaults block of a file is parsed; its enabled/disabled
//     names accumulate into the global lists with any operator (parsers.c).
func parseXinetdFile(content string) xinetdParsed {
	var p xinetdParsed
	lines := xinetdLines(content)
	i := 0
	next := func() (string, bool) {
		if i >= len(lines) {
			return "", false
		}
		i++
		return lines[i-1], true
	}
	skipEntry := func() {
		for {
			l, ok := next()
			if !ok || onlyChar(l, '}') {
				return
			}
		}
	}
	foundDefaults := false
	for {
		line, ok := next()
		if !ok {
			return p
		}
		f := strings.Fields(line)
		switch {
		case f[0] == "include" || f[0] == "includedir":
			if len(f) < 2 {
				skipEntry()
				continue
			}
			if strings.HasPrefix(f[1], "/") {
				inc := path.Clean(f[1])
				if !pseudoPath(inc) {
					p.includes = append(p.includes, xinetdInclude{path: inc, dir: f[0] == "includedir"})
				}
			}
		case f[0] == "service" || f[0] == "defaults":
			if f[0] == "service" && len(f) < 2 {
				skipEntry()
				continue
			}
			if brace, ok := next(); !ok || !onlyChar(brace, '{') {
				skipEntry()
				continue
			}
			if f[0] == "defaults" {
				if foundDefaults {
					skipEntry()
					continue
				}
				foundDefaults = parseXinetdDefaultsEntry(&p, next)
				continue
			}
			if svc, ok := parseXinetdServiceEntry(f[1], next); ok {
				p.services = append(p.services, svc)
			} else {
				skipEntry()
			}
		default:
			skipEntry()
		}
	}
}

// parseXinetdDefaultsEntry reads a defaults block up to its lone "}". It
// returns false when a line fails to parse: xinetd then stops the block there
// (without skipping), so the following lines are read as top-level lines, and
// a later defaults block in the same file is still accepted.
func parseXinetdDefaultsEntry(p *xinetdParsed, next func() (string, bool)) bool {
	for {
		line, ok := next()
		if !ok {
			return false
		}
		if onlyChar(line, '}') {
			return true
		}
		name, _, values, ok := parseAttrLine(line)
		if !ok {
			return false
		}
		switch name {
		case "enabled":
			p.enabledSet = true
			p.enabled = append(p.enabled, values...)
		case "disabled":
			p.disabled = append(p.disabled, values...)
		}
	}
}

// parseXinetdServiceEntry reads a service block up to its lone "}". ok=false
// means xinetd drops the service (the caller then skips to the next lone "}").
func parseXinetdServiceEntry(name string, next func() (string, bool)) (xinetdService, bool) {
	svc := xinetdService{name: name}
	set := map[string]bool{}
	for {
		line, ok := next()
		if !ok {
			return svc, false // incomplete entry
		}
		if onlyChar(line, '}') {
			break
		}
		attr, op, values, ok := parseAttrLine(line)
		if !ok {
			return svc, false
		}
		single := map[string]bool{"user": true, "server": true, "disable": true, "id": true, "socket_type": true, "wait": true}
		if single[attr] {
			if set[attr] || op != "=" || len(values) != 1 {
				continue // xinetd ignores the line ("already set", bad operator or value count)
			}
		}
		switch attr {
		case "user":
			svc.user = values[0]
		case "server":
			svc.server = values[0]
		case "id":
			svc.id = values[0]
		case "disable":
			if values[0] != "no" {
				return svc, false // "yes" disables; any other value is a parse error
			}
		case "server_args":
			if set[attr] || op != "=" {
				continue
			}
			svc.serverArgs = values
		case "type":
			for _, v := range values {
				if v == "INTERNAL" {
					svc.internal = true
				}
			}
		}
		set[attr] = true
	}
	if svc.id == "" {
		svc.id = svc.name
	}
	if !set["socket_type"] || !set["wait"] {
		return svc, false
	}
	if !svc.internal && (!set["user"] || !set["server"]) {
		return svc, false
	}
	return svc, true
}

// scanXinetd reports writable xinetd configuration files / drop-in directories
// and writable or replaceable server programs of the services xinetd actually
// loads and keeps (xinetdConfig).
func scanXinetd(t probe.Target) []probe.Finding {
	var findings []probe.Finding
	layout := xinetdConfig(t)
	for _, d := range layout.dirs {
		if finding, ok := t.CanCreateIn(d, "root", "drop a new xinetd service (user = root) that runs an arbitrary program on connection, after the next xinetd reload (SIGHUP), restart or boot"); ok {
			finding.Exploit = "write " + path.Join(d, "evil") + " (no dot in the name) defining a service with user = root and server = /path/to/payload"
			findings = append(findings, inertUnless(t, finding, "xinetd"))
		}
	}
	for _, f := range layout.files {
		perm, ok, _ := t.StatFile(f)
		if !ok {
			continue
		}
		effect := "rewrite the xinetd service to run an arbitrary program as its configured user on connection, after the next xinetd reload (SIGHUP), restart or boot"
		if u := describeServerUser(t, f); u == "root" || u == "0" {
			effect = "rewrite this root xinetd service to run an arbitrary program as root on connection, after the next xinetd reload (SIGHUP), restart or boot"
		}
		if finding, writable := t.Writable(perm, effect); writable {
			finding.Exploit = "edit " + f + " to set server = /path/to/payload (user = root for a root shell)"
			findings = append(findings, inertUnless(t, finding, "xinetd"))
		}
	}
	for _, svc := range layout.services {
		if svc.internal || !strings.HasPrefix(svc.server, "/") || !layout.active(svc) {
			continue
		}
		victim := svc.user
		if victim == "0" {
			victim = "root"
		}
		victim = resolveUser(t, victim)
		for _, target := range resolveServerTargets(svc.server, svc.serverArgs, false) {
			findings = append(findings, checkSuperTarget(t, "xinetd", svc.name, svc.cfgPath, victim, target)...)
		}
	}
	return findings
}

// resolveServerTargets returns the server binary plus any wrapped tcpd binary or
// interpreter script argument. In classic inetd.conf (inetdArgv0=true), the first
// argument token is argv[0] (except for tcpd, where argv[0] is the real server path).
func resolveServerTargets(server string, args []string, inetdArgv0 bool) []string {
	var targets []string
	server = path.Clean(server)
	targets = append(targets, server)

	base := path.Base(server)
	if base == "tcpd" && len(args) > 0 && strings.HasPrefix(args[0], "/") {
		wrapped := path.Clean(args[0])
		targets = append(targets, wrapped)
		base = path.Base(wrapped)
		args = args[1:]
		inetdArgv0 = false
	}
	if inetdArgv0 && len(args) > 0 {
		// inetd.conf: the first argument token is argv[0] (e.g. "python3" or
		// "/usr/bin/python3"), never the script.
		args = args[1:]
	}
	if superInterpreters[base] {
		shell := shellNames[base]
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-c" || a == "-e" || a == "-m" || (shell && a == "-s") {
				break // inline code, module, or (shell -s) script read from stdin
			}
			if shell && (a == "--rcfile" || a == "--init-file" || a == "-o" || a == "-O") {
				i++ // shell option value, not the script
				continue
			}
			if strings.HasPrefix(a, "/") {
				targets = append(targets, path.Clean(a))
				break
			}
		}
	}
	return targets
}

// pseudoPath reports kernel pseudo-paths whose meaning depends on the process
// that opens them: /proc/* (e.g. /proc/self), /dev/fd/* and /dev/std{in,out,err}.
// Stat-ing them from the scanner describes the scanner's own descriptors (its
// stdin, its report log), not anything the super-server's child would run, so
// they are never a writable target (S-01). For the child they are the socket.
func pseudoPath(p string) bool {
	switch p {
	case "/proc", "/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr":
		return true
	}
	return strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/dev/fd/")
}

// viaProcFS reports whether p is a pseudo-path or resolves through /proc:
// symlinks are followed component by component inside the target, so a hop
// into /proc anywhere along the way (/run/x -> /proc/self/fd, /dev/fd ->
// /proc/self/fd) is detected. Mirrors procprograms.viaProcFS.
func viaProcFS(t probe.Target, p string) bool {
	underProc := func(s string) bool { return s == "/proc" || strings.HasPrefix(s, "/proc/") }
	p = path.Clean("/" + p)
	if pseudoPath(p) {
		return true
	}
	cur := "/"
	rest := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for hops := 0; len(rest) > 0; {
		c := rest[0]
		rest = rest[1:]
		if c == "" || c == "." {
			continue
		}
		next := path.Join(cur, c)
		if underProc(next) || pseudoPath(next) {
			return true
		}
		link, err := os.Readlink(t.Path(next))
		if err != nil {
			cur = next // not a symlink (or absent): keep walking lexically
			continue
		}
		if hops++; hops > 40 {
			return false // symlink loop: the stat fails anyway
		}
		if t.Root != "" && strings.HasPrefix(link, t.Root+"/") {
			link = strings.TrimPrefix(link, t.Root)
		}
		if strings.HasPrefix(link, "/") {
			cur = "/"
		}
		rest = append(strings.Split(strings.Trim(link, "/"), "/"), rest...)
	}
	return false
}

func checkSuperTarget(t probe.Target, daemon, svcName, cfgPath, victim, target string) []probe.Finding {
	if viaProcFS(t, target) {
		return nil
	}
	perm, ok, _ := t.StatFile(target)
	if !ok {
		return nil
	}
	effect := fmt.Sprintf("is executed by %s service %s (%s) as %s on incoming connection", daemon, svcName, cfgPath, victim)
	if f, writable := t.WritableFor(perm, victim, effect); writable {
		if isScript(t, target) {
			f.Exploit = fmt.Sprintf("echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> %s   # connect to the %s %s port to trigger as %s", target, daemon, svcName, victim)
		} else {
			// Appending shell text to a compiled binary never runs; overwrite it.
			f.Exploit = fmt.Sprintf("cp /path/to/payload %s   # overwrite the binary, then connect to the %s %s port to trigger as %s", target, daemon, svcName, victim)
		}
		return []probe.Finding{inertUnless(t, f, daemon)}
	}
	repEffect := fmt.Sprintf("is executed by %s service %s (%s) as %s on incoming connection; replace it via its writable directory", daemon, svcName, cfgPath, victim)
	if f, rep := t.ReplaceableFor(target, victim, repEffect); rep {
		f.Exploit = fmt.Sprintf("mv %s %s.bak && cp /path/to/payload %s && chmod +x %s   # connect to the %s %s port to trigger as %s", target, target, target, target, daemon, svcName, victim)
		return []probe.Finding{inertUnless(t, f, daemon)}
	}
	return nil
}

// isScript reports whether target starts with a "#!" interpreter line, so that
// appending a command to it runs that command.
func isScript(t probe.Target, target string) bool {
	fh, err := os.Open(t.Path(target))
	if err != nil {
		return false
	}
	defer fh.Close()
	var b [2]byte
	n, _ := fh.Read(b[:])
	return n == 2 && string(b[:]) == "#!"
}

// describeServerUser returns the "user" directive of an xinetd service file.
func describeServerUser(t probe.Target, f string) string {
	content, err := t.Read(f)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "user" && fields[1] == "=" {
			return fields[2]
		}
	}
	return ""
}

// unitDirs is the systemd unit search path systemd-sysv-generator consults.
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"}

// nativeUnit reports a native unit (or mask) named <name>.service, which makes
// systemd-sysv-generator skip the init script. Only meaningful on a systemd host
// (/run/systemd/system present); elsewhere the script is the service.
func nativeUnit(t probe.Target, name string) (string, bool) {
	if !t.Exists("/run/systemd/system") {
		return "", false
	}
	unit := name + ".service"
	for _, d := range unitDirs {
		p := path.Join(d, unit)
		if t.Exists(p) || t.IsSymlink(p) {
			return p, true
		}
	}
	return "", false
}

// bootEnabled reports an S-link for the script in a multi-user runlevel directory.
func bootEnabled(t probe.Target, name string) bool {
	for _, rl := range []string{"2", "3", "4", "5", "S"} {
		for _, e := range t.Entries("/etc/rc" + rl + ".d") {
			n := e.Name()
			if len(n) > 3 && n[0] == 'S' && strings.TrimLeft(n[1:], "0123456789") == name {
				return true
			}
		}
	}
	return false
}

// processPIDs lists the PIDs of processes whose comm is one of names.
func processPIDs(t probe.Target, names ...string) []string {
	var pids []string
	for _, e := range t.Entries("/proc") {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm, err := t.Read(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		for _, n := range names {
			if strings.TrimSpace(comm) == n {
				pids = append(pids, e.Name())
				break
			}
		}
	}
	return pids
}

// processRunning reports whether a process with one of the given comm names runs.
func processRunning(t probe.Target, names ...string) bool {
	return len(processPIDs(t, names...)) > 0
}

// inertUnless lowers a super-server finding to LOW when that daemon is not running.
func inertUnless(t probe.Target, f probe.Finding, daemon string) probe.Finding {
	if processRunning(t, daemon) {
		return f
	}
	f.Sev = probe.SevLow
	f.Effect = fmt.Sprintf("%s - inert while no %s is running (none is)", f.Effect, daemon)
	return f
}
