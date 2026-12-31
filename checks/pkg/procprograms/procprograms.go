// Package procprograms implements check T-22: writable or replaceable binaries
// and interpreter scripts executed by running processes (gap item G-3).
//
// Cron (T-07), systemd (T-08) and SysV/inetd (T-21) cover standard service
// definitions, but vendor agents, supervisor workers and custom loops often run
// binaries or scripts from /opt, /srv or /usr/local that are not directly named
// in a unit or crontab. Inspecting /proc/<pid>/exe and /proc/<pid>/cmdline finds
// live processes running as root (or another account) whose executable or script
// an unprivileged user can modify or replace for code execution on the next
// restart or run.
//
// False-positive guards:
//   - Processes in a different root filesystem (containers, chroots) are skipped
//     by comparing /proc/<pid>/root (or container cgroups when non-root) against
//     the inspected "/", while host services using systemd PrivateTmp=true (new
//     mount namespace, same "/") are still checked. Their /tmp paths are checked
//     only when the mount namespace is provably shared (ns link, or identical
//     /proc/<pid>/mountinfo for a non-root scan).
//   - An unlinked executable ("... (deleted)" in /proc/<pid>/exe) is never itself
//     a target; only the file now at its original path (what the next start
//     executes, and what a non-root scan sees via argv[0]) is inspected.
//   - Paths relative to the opening process (/dev/fd/N, /dev/stdin, /proc/self/...,
//     or any path resolving through /proc) are never stat'ed by the scanner.
//   - Only the first positional script argument of an interpreter is inspected
//     (never inline code - including attached or clustered forms such as
//     python3 -c"...", perl -ne '...', php -r'...' - nor data arguments).
//
// When /proc is mounted with hidepid and other users' processes are hidden from
// a non-root scan, the check returns probe.Unavailable ("error", never "false")
// if no finding was already confirmed.
//
// Documentation: docs/T-22-running-process-programs.md
package procprograms

import (
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"linumerator/checks/probe"
)

// Check reports writable or replaceable programs and scripts of running processes.
func Check() (bool, string) {
	return scan(probe.System())
}

type procTarget struct {
	path string
	kind string // "executable" or "interpreter script"
	note string // extra context appended inside the effect's parentheses
}

// deletedExeNote marks a root-scan executable whose running image was unlinked:
// the file now at the original path is what the next start executes.
const deletedExeNote = "; the running image was unlinked and this file now at its path is what the next start executes"

func scan(t probe.Target) (bool, string) {
	var pids []int
	for _, e := range t.Entries("/proc") {
		if !e.IsDir() {
			continue
		}
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)

	rootDev, rootIno, haveRootID := dirDevIno(t.Path("/"))
	selfContainerCG := selfContainerScope(t)
	hiddenProcs := false

	seenTarget := map[string]bool{}
	var findings []probe.Finding

	self := os.Getpid()
	for _, pid := range pids {
		if t.Root == "" && pid == self {
			continue // the scanner itself is not a target
		}
		cmdRaw, err := t.Read(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			if os.IsPermission(err) {
				hiddenProcs = true
			}
			continue
		}
		trimmed := strings.TrimRight(cmdRaw, "\x00")
		if strings.TrimSpace(trimmed) == "" {
			continue // kernel thread or zombie
		}

		if !sharesHostRoot(t, pid, rootDev, rootIno, haveRootID, selfContainerCG) {
			continue // process runs inside a container or chroot with its own "/"
		}

		euid, ok := processEUID(t, pid)
		if !ok {
			continue
		}
		victim := t.UserName(euid)
		if victim == "" {
			if euid == 0 {
				victim = "root"
			} else {
				victim = "uid " + strconv.Itoa(euid)
			}
		}

		comm := processComm(t, pid)
		argv := strings.Split(trimmed, "\x00")
		for _, pt := range extractTargets(t, pid, argv) {
			key := pt.path + "\x00" + victim
			if seenTarget[key] {
				continue
			}
			if viaProcFS(t, pt.path) {
				// /dev/fd/N, /dev/stdin, /proc/self/... (or any path whose
				// resolution passes through /proc) names a file relative to the
				// process that opens it: stat'ing it here would inspect the
				// scanner's own descriptors, not the file the process runs.
				continue
			}
			if underPrivateTmp(pt.path) && !sameMountNS(t, pid) {
				// /tmp and /var/tmp of a PrivateTmp=yes service (or any process in
				// another mount namespace) are not the host's /tmp: the host file at
				// that path is a different file.
				continue
			}
			perm, isFile, _ := t.StatFile(pt.path)
			if !isFile {
				continue
			}
			seenTarget[key] = true

			effect := fmt.Sprintf("is the %s of running process %s (PID %d, running as %s%s); modifications run as %s when the process restarts or re-runs", pt.kind, comm, pid, victim, pt.note, victim)
			if f, writable := t.WritableFor(perm, victim, effect); writable {
				if pt.kind == "interpreter script" {
					f.Exploit = fmt.Sprintf("cp %s /tmp/orig.$$ && append payload to %s   # runs as %s on next restart/invocation of %s", pt.path, pt.path, victim, comm)
				} else {
					f.Exploit = fmt.Sprintf("cp /path/to/payload %s   # writable binary; overwrite it while %s (PID %d) is stopped (an in-place write fails with ETXTBSY while it is mapped), then it runs as %s on next start", pt.path, comm, pid, victim)
				}
				findings = append(findings, f)
				continue
			}

			repEffect := fmt.Sprintf("is the %s of running process %s (PID %d, running as %s%s); rename and replace it via its writable directory so the replacement runs as %s on next start", pt.kind, comm, pid, victim, pt.note, victim)
			if f, rep := t.ReplaceableFor(pt.path, victim, repEffect); rep {
				dir := path.Dir(pt.path)
				f.Exploit = fmt.Sprintf("mv %s %s.bak && cp /path/to/payload %s && chmod +x %s   # writable directory %s allows replacing the running binary even while mapped", pt.path, pt.path, pt.path, pt.path, dir)
				findings = append(findings, f)
			}
		}

		// Interpreter library-path hijack: a running Python process loads stdlib
		// modules, .pth files and sys.path directories the actor may be able to write
		// (gap cluster 4). Deduplication across a worker pool is handled by the final
		// probe.Dedupe (keyed on path+evidence).
		if interp, script, ok := pythonInvocation(t, pid, argv); ok {
			if script != "" && (viaProcFS(t, script) || (underPrivateTmp(script) && !sameMountNS(t, pid))) {
				script = "" // do not read a script that is not the host's file
			}
			ctx := fmt.Sprintf("running process %s (PID %d, running as %s)", comm, pid, victim)
			findings = append(findings, t.PythonHijackFindings(interp, script, victim, ctx)...)
		}
	}

	if len(findings) == 0 && (hiddenProcs || (procHasHidePID(t) && !scannerIsRoot(t))) {
		return probe.Unavailable("other users' processes in /proc are hidden (hidepid); run as root to inspect all running process programs")
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// extractTargets returns the executable binary and (when the executable is an
// interpreter) the script file for one running process.
func extractTargets(t probe.Target, pid int, argv []string) []procTarget {
	if len(argv) == 0 {
		return nil
	}

	var out []procTarget
	// An unlinked binary (" (deleted)", e.g. an upgraded package not yet restarted)
	// is never itself a target: the running inode is gone. What the next start of
	// the process executes is whatever file now sits at the original path, so that
	// file is inspected instead (an upgraded 0755 root binary stays quiet; a
	// writable file placed there is reported). This is also exactly what a
	// non-root scan sees: it cannot read /proc/<pid>/exe of another user's
	// process (EACCES) and falls back to argv[0], so both scans agree.
	exePath, exeDeleted := readProcLink(t, fmt.Sprintf("/proc/%d/exe", pid))

	prog := exePath
	if prog == "" && !exeDeleted && strings.HasPrefix(argv[0], "/") {
		prog = path.Clean(argv[0])
	}
	if prog != "" {
		pt := procTarget{path: prog, kind: "executable"}
		if exeDeleted {
			pt.note = deletedExeNote
		}
		out = append(out, pt)
	}

	// The interpreter family and its argument list are derived from argv (the way
	// the process was invoked), because the arguments belong to argv[0]. When env
	// wraps the interpreter (env KEY=VALUE python3 -W ignore script.py), argv[0] is
	// env while /proc/<pid>/exe resolves to the final interpreter; parsing from exe
	// would skip the env unwrap and misread env's own tokens as script arguments.
	// exe is used only as a fallback when argv[0]'s basename is not a known
	// interpreter (e.g. a renamed argv[0]).
	interpName := ""
	if len(argv[0]) > 0 {
		// Handle argv[0] forms such as "python3", "/usr/bin/python3", "-bash".
		interpName = normalizeInterpreter(strings.TrimPrefix(path.Base(argv[0]), "-"))
	}

	args := argv[1:]
	if interpName == "env" {
		interpName, args = unwrapEnv(args)
	}
	if interpName == "" && prog != "" {
		interpName = normalizeInterpreter(path.Base(prog))
	}
	if interpName == "" {
		return out
	}

	cwd, cwdDeleted := readProcLink(t, fmt.Sprintf("/proc/%d/cwd", pid))
	if cwdDeleted {
		cwd = ""
	}
	if script := extractScriptArg(interpName, args, cwd); script != "" {
		out = append(out, procTarget{path: script, kind: "interpreter script"})
	}
	return out
}

// pythonInvocation reports whether a running process is a CPython interpreter and
// returns its interpreter program (the real exe when readable, else argv[0]) and the
// script path it runs (resolved through /proc/<pid>/cwd), for PythonHijackFindings.
func pythonInvocation(t probe.Target, pid int, argv []string) (interp, script string, ok bool) {
	if len(argv) == 0 {
		return "", "", false
	}
	exePath, exeDeleted := readProcLink(t, fmt.Sprintf("/proc/%d/exe", pid))
	interpName := normalizeInterpreter(strings.TrimPrefix(path.Base(argv[0]), "-"))
	args := argv[1:]
	if interpName == "env" {
		interpName, args = unwrapEnv(args)
	}
	if interpName != "python" {
		if interpName == "" && exePath != "" && normalizeInterpreter(path.Base(exePath)) == "python" {
			interpName = "python" // argv[0] was renamed; fall back to the exe basename
		} else {
			return "", "", false
		}
	}
	interp = exePath
	if interp == "" || exeDeleted {
		interp = argv[0] // non-root scan (exe unreadable) or deleted: use argv[0]
	}
	cwd, cwdDeleted := readProcLink(t, fmt.Sprintf("/proc/%d/cwd", pid))
	if cwdDeleted {
		cwd = ""
	}
	return interp, extractScriptArg("python", args, cwd), true
}

// normalizeInterpreter maps an executable basename (including versioned names
// like python3.12, php8.2, perl5.38, ruby3.1) to a canonical interpreter family,
// or "" when the binary is not a supported script interpreter.
func normalizeInterpreter(base string) string {
	switch base {
	case "env":
		return "env"
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox":
		if base == "busybox" {
			return ""
		}
		return "sh"
	case "node", "nodejs":
		return "node"
	case "awk", "gawk", "mawk", "nawk":
		return "awk"
	case "java":
		return "java"
	}
	for _, prefix := range []string{"python", "perl", "ruby", "php", "lua", "tclsh"} {
		if base == prefix {
			return prefix
		}
		if strings.HasPrefix(base, prefix) {
			rest := base[len(prefix):]
			if len(rest) > 0 && ((rest[0] >= '0' && rest[0] <= '9') || rest[0] == '.') {
				return prefix
			}
		}
	}
	return ""
}

// unwrapEnv strips /usr/bin/env flags and KEY=VALUE assignments and returns the
// wrapped interpreter family and its remaining arguments.
func unwrapEnv(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			if i < len(args) {
				return normalizeInterpreter(path.Base(args[i])), args[i+1:]
			}
			return "", nil
		}
		if a == "-u" || a == "--unset" || a == "-C" || a == "--chdir" {
			i++ // consumes next token
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue // -i, -S, -0, etc.
		}
		if strings.Contains(a, "=") && !strings.HasPrefix(a, "/") {
			continue // KEY=VALUE
		}
		return normalizeInterpreter(path.Base(a)), args[i+1:]
	}
	return "", nil
}

// extractScriptArg returns the script path executed by interp from args (after
// argv[0]), or "" if inline code (-c/-e/-m) is used or no script path is given.
// Only the FIRST positional script argument is ever returned so data arguments
// passed to the script are never mistaken for executable scripts.
func extractScriptArg(interp string, args []string, cwd string) string {
	resolve := func(p string) string {
		if p == "" || p == "-" {
			return ""
		}
		if strings.HasPrefix(p, "/") {
			return path.Clean(p)
		}
		if strings.HasPrefix(cwd, "/") {
			return path.Join(cwd, p)
		}
		return ""
	}

	if interp == "java" {
		for i := 0; i < len(args); i++ {
			if args[i] == "-jar" && i+1 < len(args) {
				return resolve(args[i+1])
			}
		}
		return ""
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return resolve(args[i+1])
			}
			return ""
		}
		if a == "-" {
			return "" // reading script from stdin
		}
		if interp == "sh" && len(a) > 1 && a[0] == '+' {
			// +o name / +O name unset shell options: also flags, not the script.
			if last := a[len(a)-1]; last == 'o' || last == 'O' {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			// Inline code or module execution: next token is code/module, not a file.
			switch interp {
			case "sh":
				// -c runs inline code; -s reads the script from stdin and makes the
				// remaining words positional parameters. Either may be in a cluster.
				if !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "cs") {
					return ""
				}
				// -o/-O take the next token as an option name, also at the end of a
				// cluster such as -eo pipefail.
				if a == "--rcfile" || a == "--init-file" ||
					(!strings.HasPrefix(a, "--") && (strings.HasSuffix(a, "o") || strings.HasSuffix(a, "O"))) {
					i++ // option value (e.g. -o pipefail), not the script
				}
			case "python", "perl", "ruby", "php", "lua":
				if strings.HasPrefix(a, "--") {
					act, val := parseLongOption(interp, a)
					switch act {
					case longNoScript:
						return "" // inline code, or an option whose arity is unknown
					case longScript:
						if val != "" {
							return resolve(val) // php --file=x
						}
						if i+1 < len(args) {
							return resolve(args[i+1]) // php --file x
						}
						return ""
					case longSkipNext:
						i++ // option value in the next token (ruby --encoding UTF-8)
					}
					continue
				}
				// One short-option token, possibly a cluster (perl -ne, python -uc)
				// with an attached value (python3 -c"code", php -r'code', -Wignore).
				res := parseShortCluster(interp, a)
				switch {
				case res.inline:
					return "" // inline code, stdin or PATH search: no script file follows
				case res.script != "":
					return resolve(res.script) // php -ffile
				case res.scriptNext:
					if i+1 < len(args) {
						return resolve(args[i+1]) // php -f file
					}
					return ""
				case res.skipNext:
					i++ // option value in the next token (python -W ignore, perl -I dir)
				}
			case "node":
				// node does not cluster short options, but accepts -pe and an
				// attached or "=" value: -e"code", --eval=code, --print=code.
				if (!strings.HasPrefix(a, "--") && (strings.HasPrefix(a, "-e") || strings.HasPrefix(a, "-p"))) ||
					a == "--eval" || a == "--print" || strings.HasPrefix(a, "--eval=") || strings.HasPrefix(a, "--print=") {
					return ""
				}
				if a == "-r" || a == "-C" {
					i++
					continue
				}
				if strings.HasPrefix(a, "--") {
					act, _ := parseLongOption(interp, a)
					switch act {
					case longNoScript:
						return "" // node takes the next token as the value of any non-boolean option
					case longSkipNext:
						i++
					}
				}
			case "awk":
				if a == "-f" && i+1 < len(args) {
					return resolve(args[i+1])
				}
				if a == "-F" || a == "-v" {
					i++
					continue
				}
			}
			continue
		}
		// In awk without -f, the first positional argument is the inline awk program,
		// not a script file!
		if interp == "awk" {
			return ""
		}
		return resolve(a)
	}
	return ""
}

// readProcLink reads a /proc/<pid>/{exe,cwd} symlink inside t, stripping any
// sandbox root prefix and reporting whether the kernel marked it " (deleted)".
func readProcLink(t probe.Target, procLink string) (clean string, deleted bool) {
	link, err := os.Readlink(t.Path(procLink))
	if err != nil || link == "" {
		return "", false
	}
	if strings.HasSuffix(link, " (deleted)") {
		base := strings.TrimSuffix(link, " (deleted)")
		if t.Root != "" && strings.HasPrefix(base, t.Root) {
			base = strings.TrimPrefix(base, t.Root)
		}
		if !strings.HasPrefix(base, "/") {
			return "", true
		}
		return path.Clean(base), true
	}
	if t.Root != "" && strings.HasPrefix(link, t.Root) {
		link = strings.TrimPrefix(link, t.Root)
	}
	if !strings.HasPrefix(link, "/") {
		return "", false
	}
	return path.Clean(link), false
}

// viaProcFS reports whether p is, or resolves through, a /proc path. Such paths
// (/dev/fd/N, /dev/stdin, /proc/self/fd/N, /proc/self/exe, ...) are relative to the
// process that opens them: resolved by the scanner they name the scanner's own
// descriptors or binary, not the file the inspected process runs. Symlinks are
// followed component by component inside the target so a hop into /proc anywhere
// along the way (/dev/fd -> /proc/self/fd) is detected.
func viaProcFS(t probe.Target, p string) bool {
	underProc := func(s string) bool { return s == "/proc" || strings.HasPrefix(s, "/proc/") }
	p = path.Clean("/" + p)
	switch {
	case underProc(p), p == "/dev/fd", strings.HasPrefix(p, "/dev/fd/"),
		p == "/dev/stdin", p == "/dev/stdout", p == "/dev/stderr":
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
		if underProc(next) {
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

func underPrivateTmp(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/")
}

// sameMountNS reports whether pid is provably in the scanner's mount namespace.
//
// The namespace links are compared when both can be read (root scan). A non-root
// scan cannot readlink another user's /proc/<pid>/ns/mnt (ptrace check, EACCES),
// but /proc/<pid>/mountinfo stays world-readable, so the two mount tables are
// compared instead. Mount IDs (first field) are allocated from one system-wide
// pool and a cloned mount namespace (PrivateTmp=, unshare -m, containers) gets
// fresh IDs for every copied mount, so two byte-identical, non-empty mount tables
// can only come from the same namespace. Any difference, or any read error,
// returns false, so a /tmp path of such a process is never guessed.
func sameMountNS(t probe.Target, pid int) bool {
	own, err1 := os.Readlink(t.Path("/proc/self/ns/mnt"))
	other, err2 := os.Readlink(t.Path(fmt.Sprintf("/proc/%d/ns/mnt", pid)))
	if err1 == nil && err2 == nil {
		return own != "" && own == other
	}
	ownMI, err1 := t.Read("/proc/self/mountinfo")
	otherMI, err2 := t.Read(fmt.Sprintf("/proc/%d/mountinfo", pid))
	return err1 == nil && err2 == nil && strings.TrimSpace(ownMI) != "" && ownMI == otherMI
}

// sharesHostRoot reports whether pid runs against the same "/" directory as the
// inspected target. Comparing (Dev, Ino) of /proc/<pid>/root with "/" skips
// containers and chroots while keeping host services that use systemd
// PrivateTmp=true (which creates a new mount namespace without changing "/").
// When non-root cannot stat /proc/<pid>/root, it falls back to checking
// /proc/<pid>/cgroup for a container scope different from our own.
func sharesHostRoot(t probe.Target, pid int, rootDev uint64, rootIno uint64, haveRootID bool, selfContainerCG string) bool {
	pRoot := t.Path(fmt.Sprintf("/proc/%d/root", pid))
	if dev, ino, ok := dirDevIno(pRoot); ok && haveRootID {
		return dev == rootDev && ino == rootIno
	}
	// Non-root fallback (or sandbox without /proc/<pid>/root): inspect cgroup.
	if cg, err := t.Read(fmt.Sprintf("/proc/%d/cgroup", pid)); err == nil {
		if scope := containerScopeFromCgroup(cg); scope != "" && scope != selfContainerCG {
			return false
		}
	}
	return true
}

func dirDevIno(hostPath string) (uint64, uint64, bool) {
	fi, err := os.Stat(hostPath)
	if err != nil {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}

func selfContainerScope(t probe.Target) string {
	cg, err := t.Read("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	return containerScopeFromCgroup(cg)
}

func containerScopeFromCgroup(cg string) string {
	for _, line := range strings.Split(cg, "\n") {
		line = strings.TrimSpace(line)
		// docker, podman, kubernetes, LXC/LXD (cgroup v1 /lxc/, v2 lxc.payload.),
		// containerd and CRI-O scopes, and systemd-nspawn/machined guests.
		for _, marker := range []string{"/docker/", "docker-", "libpod-", "/kubepods", "/lxc/", "lxc.payload.", "/containerd/", "cri-containerd-", "crio-", "/machine.slice/"} {
			if idx := strings.Index(line, marker); idx >= 0 {
				return line[idx:]
			}
		}
	}
	return ""
}

// processEUID reads the effective UID from /proc/<pid>/status ("Uid: real eff ..."),
// falling back to the owner of /proc/<pid>.
func processEUID(t probe.Target, pid int) (int, bool) {
	if status, err := t.Read(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(status, "\n") {
			if strings.HasPrefix(line, "Uid:") {
				f := strings.Fields(line)
				if len(f) >= 3 {
					if euid, err := strconv.Atoi(f[2]); err == nil {
						return euid, true
					}
				}
			}
		}
	}
	if perm, err := t.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
		return perm.UID, true
	}
	return 0, false
}

func processComm(t probe.Target, pid int) string {
	if raw, err := t.Read(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		if name := strings.TrimSpace(raw); name != "" {
			return name
		}
	}
	return "process"
}

func procHasHidePID(t probe.Target) bool {
	m := t.MountOf("/proc")
	for _, opt := range m.Options {
		if strings.HasPrefix(opt, "hidepid=") {
			val := strings.TrimPrefix(opt, "hidepid=")
			if val != "0" && val != "off" {
				return true
			}
		}
	}
	return false
}

func scannerIsRoot(t probe.Target) bool {
	if status, err := t.Read("/proc/self/status"); err == nil {
		for _, line := range strings.Split(status, "\n") {
			if strings.HasPrefix(line, "Uid:") {
				f := strings.Fields(line)
				if len(f) >= 3 {
					return f[2] == "0"
				}
			}
		}
	}
	return false
}

// shortCluster is how an interpreter parsed one single-dash option token.
type shortCluster struct {
	inline     bool   // inline code / stdin / PATH lookup: no script file follows
	skipNext   bool   // the next argv token is this option's value
	script     string // attached script path (php -ffile)
	scriptNext bool   // the next argv token is the script path (php -f file)
}

// clusterSpec lists, per interpreter, which short-option letters change how the
// rest of a clustered token (and the next token) is read. Letters not listed are
// value-less flags and the cluster continues after them.
type clusterSpec struct {
	inline   string // inline code (-c/-e/-r), stdin/REPL, or a PATH lookup (-S)
	withArg  string // value is the rest of the token, or the next token when last
	attached string // value is the rest of the token only (possibly empty)
	script   string // value is the script file (rest of token or next token)
}

var clusterSpecs = map[string]clusterSpec{
	// python: -c code / -m module (attached or separate); -W/-X (and python2
	// -Q division) take a value.
	"python": {inline: "cm", withArg: "WXQ"},
	// perl: -e/-E inline code, -S looks the script up in PATH; -I dir may be
	// separate; -i[ext] -M/-m -d[:mod] -D -F -x[dir] -V[:name] consume the rest
	// of the token. -l[oct], -0[oct|xHEX], -C[flags] are handled in parseShortCluster.
	"perl": {inline: "eES", withArg: "I", attached: "iMmdDFxV"},
	// ruby: -e inline code, -S PATH lookup; -C (alias -X)/-I/-r/-E take a value;
	// -i[ext] -x[dir] -F -K -W[level] -T[level] consume the rest of the token.
	"ruby": {inline: "eS", withArg: "CXIrE", attached: "ixFKWT"},
	// php: -r/-R/-B/-E inline code, -a interactive; -c/-d/-z/-S/-t take a value
	// (-S addr: the following positional is the router script); -f/-F script.
	"php": {inline: "rRBEa", withArg: "cdzSt", script: "fF"},
	// lua: -e inline code; -l module takes a value.
	"lua": {inline: "e", withArg: "l"},
}

// parseShortCluster parses one short-option token such as "-c", "-cprint(1)",
// "-uc", "-ne" or "-Wignore" the way interp's own option parser does: letters are
// read left to right until one takes a value, which is the rest of the token or,
// when nothing follows it, the next argv token.
func parseShortCluster(interp, a string) shortCluster {
	spec := clusterSpecs[interp]
	isOct := func(c byte) bool { return c >= '0' && c <= '7' }
	for i := 1; i < len(a); i++ {
		c := a[i]
		last := i+1 == len(a)
		rest := ""
		if !last {
			rest = a[i+1:]
		}
		if interp == "php" && strings.HasPrefix(rest, "=") {
			// php_getopt strips one "=" before an attached value (-f=path,
			// -d=x=1); a bare "-f=" then takes its value from the next token.
			rest = rest[1:]
			last = rest == ""
		}
		switch {
		case strings.IndexByte(spec.inline, c) >= 0:
			return shortCluster{inline: true}
		case strings.IndexByte(spec.script, c) >= 0:
			if last {
				return shortCluster{scriptNext: true}
			}
			return shortCluster{script: rest}
		case strings.IndexByte(spec.withArg, c) >= 0:
			return shortCluster{skipNext: last}
		case strings.IndexByte(spec.attached, c) >= 0:
			return shortCluster{}
		case interp == "perl" && c == 'l':
			// -l[octnum]: optional octal digits, then the cluster continues (-lne).
			for i+1 < len(a) && isOct(a[i+1]) {
				i++
			}
		case (interp == "perl" || interp == "ruby") && c == '0':
			// -0[octal] (perl also -0xHEX), then the cluster continues (-0ne).
			if interp == "perl" && i+1 < len(a) && (a[i+1] == 'x' || a[i+1] == 'X') {
				return shortCluster{} // hex value consumes the rest of the token
			}
			for i+1 < len(a) && isOct(a[i+1]) {
				i++
			}
		case interp == "perl" && c == 'C':
			// -C[number|IOEioSDAaL list]; the cluster continues after it.
			for i+1 < len(a) && ((a[i+1] >= '0' && a[i+1] <= '9') || strings.IndexByte("IOEioSDAaL", a[i+1]) >= 0) {
				i++
			}
		}
	}
	return shortCluster{}
}

// longAction is how one "--name[=value]" option affects the search for the script.
type longAction int

const (
	longContinue longAction = iota // boolean option, or its value is attached with "="
	longSkipNext                   // the next argv token is the option's value
	longScript                     // the value (attached, else the next token) is the script
	longNoScript                   // inline code, or an option whose arity is unknown
)

// longOptionSpec lists, per interpreter, long options by how their parser treats
// them. Every interpreter here accepts both "--name=value" and "--name value"
// for options that take a value, so a value option consumes the next token only
// when no "=" is present. A long option not listed is of unknown arity: the
// following token may be its value rather than the script, so no script is
// guessed (a false negative is acceptable, reporting the wrong file is not).
type longOptionSpec struct {
	boolean, withArg, inline, script []string
}

var longOptionSpecs = map[string]longOptionSpec{
	"python": {
		boolean: []string{"help", "help-env", "help-xoptions", "help-all", "version"},
		withArg: []string{"check-hash-based-pycs"},
	},
	// php_cli.c long options.
	"php": {
		boolean: []string{"info", "syntax-check", "lint", "modules", "no-php-ini", "no-chdir", "no-header",
			"hide-args", "version", "help", "usage", "strip", "syntax-highlight", "highlight", "ini", "profile-info"},
		withArg: []string{"php-ini", "define", "zend-extension", "docroot", "server"},
		inline: []string{"run", "process-code", "process-begin", "process-end", "interactive",
			"rf", "rc", "re", "rz", "ri", "rfunction", "rclass", "rextension", "rzendextension", "rextinfo"},
		script: []string{"file", "process-file"},
	},
	// ruby.c is_option_with_arg.
	"ruby": {
		boolean: []string{"version", "verbose", "copyright", "yydebug", "help", "debug", "jit", "yjit", "rjit", "mjit"},
		withArg: []string{"encoding", "external-encoding", "internal-encoding", "enable", "disable",
			"dump", "parser", "backtrace-limit", "crash-report"},
	},
	"node": {
		boolean: []string{"inspect", "inspect-brk", "inspect-wait", "enable-source-maps", "no-warnings",
			"no-deprecation", "trace-warnings", "trace-deprecation", "throw-deprecation", "pending-deprecation",
			"trace-uncaught", "abort-on-uncaught-exception", "expose-gc", "preserve-symlinks",
			"preserve-symlinks-main", "experimental-modules", "experimental-vm-modules",
			"experimental-json-modules", "experimental-wasm-modules", "experimental-top-level-await",
			"frozen-intrinsics", "zero-fill-buffers", "insecure-http-parser", "no-addons",
			"no-global-search-paths", "report-on-fatalerror", "report-uncaught-exception", "report-on-signal",
			"harmony", "use-strict", "watch", "no-experimental-fetch", "no-force-async-hooks-checks"},
		withArg: []string{"require", "loader", "experimental-loader", "import", "conditions"},
		inline:  []string{"eval", "print"},
	},
}

// parseLongOption classifies one "--name" or "--name=value" token of interp.
func parseLongOption(interp, a string) (longAction, string) {
	name, val, hasVal := strings.Cut(strings.TrimPrefix(a, "--"), "=")
	in := func(list []string) bool {
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	spec := longOptionSpecs[interp]
	switch {
	case in(spec.inline):
		return longNoScript, ""
	case in(spec.script):
		return longScript, val
	case in(spec.withArg):
		if hasVal {
			return longContinue, ""
		}
		return longSkipNext, ""
	case in(spec.boolean):
		return longContinue, ""
	case hasVal:
		return longContinue, "" // value attached: the next token is not consumed
	}
	return longNoScript, ""
}
