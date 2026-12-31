package suidbins

// Custom-SUID ELF behavioural audit (T-04 extension).
//
// Beyond the GTFOBins/renamed-copy logic in suid.go, this file inspects *custom*
// (non-distribution) setuid-root ELF executables for two confirmed-or-audit-worthy
// privilege paths, using only Go's debug/elf parser and the binary's string table
// (no external readelf, no disassembler, nothing executed):
//
//  1. Relative-command execution (PATH hijack). The binary imports a PATH-searching
//     exec function and its strings contain a bare command token (no slash) that
//     resolves to a real executable in a standard bin directory. An actor prepends a
//     writable directory to PATH, plants that command, and runs the binary.
//  2. Hardcoded attacker-writable path. The binary's strings contain an absolute
//     path under a world-writable scratch root (/tmp, /var/tmp, /dev/shm), or an
//     absolute path whose file or parent directory a non-owner can write, and the
//     binary execs. The actor creates/overwrites that path.
//
// Scope is deliberately narrow to keep false positives at zero (LESSONS-LEARNED
// §core): only setuid files owned by root (uid 0) that are NOT a distribution
// binary -- either they sit outside the standard bin directories, or no package
// owns them (dpkg -S / rpm -qf). GTFOBins and renamed-copy hits are handled in
// suid.go and never reach here, so nothing is double-reported.
//
// Severity is derived from the exact run-privilege mechanism, which was measured on
// the project VMs (Ubuntu 16.04 dash / glibc 2.23, CentOS Stream 10 bash 5.2 /
// glibc 2.39) and is identical on both:
//
//   - system()/popen() run the command through "/bin/sh -c". When the shell starts
//     with euid != ruid it DROPS euid to ruid, so the command runs as the
//     unprivileged caller UNLESS the binary first raised its real UID to 0
//     (setuid/setreuid/setresuid). A plain system("tar") in a setuid-root helper is
//     therefore inert and is NOT reported.
//   - execvp()/execlp()/execvpe() exec the target directly, with euid 0 preserved,
//     so the hijacked program runs with euid 0 regardless of ruid (a compiled
//     payload then calls setuid(0)). This is a confirmed path (HIGH).
//
// Because the scanner cannot see call arguments statically, it cannot prove that a
// setuid-family call raises (setuid(0)) rather than drops (setuid(getuid())), nor
// that the binary does not reset PATH itself. Those residual cases are reported at
// MEDIUM with the word "unconfirmed", never higher.

import (
	"bytes"
	"debug/elf"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// standardBinDirs are the distribution binary directories. A setuid file in one of
// these is "custom" only if no package owns it; one anywhere else is custom by
// location. Also the directories a bare command name is resolved against.
var standardBinDirs = map[string]bool{
	"/usr/bin": true, "/bin": true, "/usr/sbin": true, "/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
	"/usr/libexec": true, "/usr/local/libexec": true, "/libexec": true,
}

// commandResolveDirs is the default command search path: where a bare command token
// must resolve to a real executable for it to count as a PATH-hijack target.
var commandResolveDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// scratchRoots are world-writable by design; an absolute path under one is an
// attacker-controlled exec target whenever the binary execs it.
var scratchRoots = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

// Imported libc symbols grouped by behaviour.
var (
	shellExecSyms = map[string]bool{"system": true, "popen": true}
	pathExecSyms  = map[string]bool{"execvp": true, "execlp": true, "execvpe": true, "execvP": true}
	absExecSyms   = map[string]bool{"execv": true, "execl": true, "execle": true, "execve": true, "fexecve": true}
	uidRaiseSyms  = map[string]bool{"setuid": true, "setreuid": true, "setresuid": true, "seteuid": true}
	envSetSyms    = map[string]bool{"setenv": true, "putenv": true}
)

// maxELFBytes caps how much of a candidate file is read for string extraction.
// These helpers are tiny; a huge file is not one of them.
const maxELFBytes = 32 << 20

// commandToken matches a plausible bare command name (lower-case start, no slash).
var commandToken = regexp.MustCompile(`^[a-z][a-z0-9_.+-]{1,19}$`)

// commonWords are frequent English/identifier tokens that also happen to be real
// executable names on some hosts; excluded from the relative-command signal so a
// prose string never raises a finding. The exec-import + custom-root-suid gating
// already makes this rare; this is belt-and-braces.
var commonWords = map[string]bool{
	"test": true, "true": true, "false": true, "yes": true, "time": true,
	"users": true, "who": true, "info": true, "file": true, "dir": true,
	"link": true, "free": true, "look": true, "last": true, "line": true,
	// libc/coreutils symbol-name collisions (backstop for the whole-file fallback):
	"printf": true, "sleep": true, "unlink": true, "env": true, "nice": true,
	"kill": true, "sync": true, "stat": true, "chroot": true, "truncate": true,
	"getopt": true, "seq": true, "tee": true, "pwd": true, "echo": true,
}

// binSignals is what the ELF parse and string scan found in one candidate binary.
type binSignals struct {
	shellExec bool
	pathExec  bool
	absExec   bool
	uidRaise  bool
	pathReset bool     // sets PATH itself (env-set import + a "PATH" string): likely mitigated
	relCmds   []string // bare command tokens that resolve to a real executable
	absPaths  []string // absolute path tokens the binary references
}

func (s binSignals) anyExec() bool { return s.shellExec || s.pathExec || s.absExec }

// elfSignals parses a candidate file with debug/elf and scans its string table.
// ok is false for anything that is not a readable ELF.
func elfSignals(t probe.Target, p string) (binSignals, bool) {
	data, err := os.ReadFile(t.Path(p))
	if err != nil || len(data) < 4 || string(data[:4]) != "\x7fELF" {
		return binSignals{}, false
	}
	if len(data) > maxELFBytes {
		data = data[:maxELFBytes]
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return binSignals{}, false
	}

	var s binSignals
	imports := map[string]bool{}
	if syms, err := ef.ImportedSymbols(); err == nil {
		for _, sym := range syms {
			imports[sym.Name] = true
		}
	}
	for name := range imports {
		switch {
		case shellExecSyms[name]:
			s.shellExec = true
		case pathExecSyms[name]:
			s.pathExec = true
		case absExecSyms[name]:
			s.absExec = true
		case uidRaiseSyms[name]:
			s.uidRaise = true
		}
	}

	resolvable := map[string]bool{}
	seenAbs := map[string]bool{}
	sawPATHString := false
	for _, run := range printableRuns(stringData(ef, data)) {
		fields := strings.Fields(run)
		if len(fields) == 0 {
			continue
		}
		first := fields[0]
		if first == "PATH" || strings.HasPrefix(first, "PATH=") {
			sawPATHString = true
		}
		// Bare command: the leading token of a run, no slash, resolves to a real exe.
		if commandToken.MatchString(first) && !strings.Contains(first, "/") && !commonWords[first] {
			if !resolvable[first] && resolvesToExecutable(t, first) {
				resolvable[first] = true
				s.relCmds = append(s.relCmds, first)
			}
		}
		// Absolute path tokens anywhere in the run (exec targets, scratch files).
		for _, f := range fields {
			if looksLikeAbsPath(f) && !seenAbs[f] {
				seenAbs[f] = true
				s.absPaths = append(s.absPaths, f)
			}
		}
	}
	sort.Strings(s.relCmds)
	sort.Strings(s.absPaths)
	s.pathReset = sawPATHString && importsAny(imports, envSetSyms)
	return s, true
}

func importsAny(imports, set map[string]bool) bool {
	for name := range set {
		if imports[name] {
			return true
		}
	}
	return false
}

// resolvesToExecutable reports whether a bare command name is a real regular file
// in one of the default command directories on the target.
func resolvesToExecutable(t probe.Target, name string) bool {
	for _, dir := range commandResolveDirs {
		if _, ok, _ := t.StatFile(path.Join(dir, name)); ok {
			return true
		}
	}
	return false
}

// looksLikeAbsPath reports whether a token is an absolute path with a file-like
// basename (so "/" and "/usr/" are ignored, "/tmp/listusers" is kept).
func looksLikeAbsPath(tok string) bool {
	if !strings.HasPrefix(tok, "/") || len(tok) < 3 || strings.HasSuffix(tok, "/") {
		return false
	}
	// Reject tokens with characters a real path argument would not carry on its own.
	for _, r := range tok {
		if r <= ' ' || r == '"' || r == '\'' || r == '*' || r == '%' {
			return false
		}
	}
	return path.Base(tok) != "" && path.Base(tok) != "."
}

// stringData returns the bytes to scan for literal strings: the read-only and
// writable data sections (.rodata*, .data*), where program string literals live.
// It deliberately excludes the symbol string tables (.dynstr, .strtab), whose
// imported-symbol names (e.g. "printf", "system") would otherwise be mistaken for
// commands the binary runs. If no data section is found (an unusual or stripped
// layout), it falls back to the whole file; the expanded commonWords stop-list and
// the real-executable resolution keep that path from raising a false command.
func stringData(ef *elf.File, whole []byte) []byte {
	var buf []byte
	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_PROGBITS {
			continue
		}
		if sec.Name == ".rodata" || strings.HasPrefix(sec.Name, ".rodata") ||
			sec.Name == ".data" || sec.Name == ".data.rel.ro" {
			if d, err := sec.Data(); err == nil {
				buf = append(buf, d...)
				buf = append(buf, 0)
			}
		}
	}
	if len(buf) == 0 {
		return whole
	}
	return buf
}

// printableRuns splits a byte buffer into maximal runs of printable ASCII of length
// >= 2 (the strings(1) model), the terminators being any byte outside 0x20..0x7e.
func printableRuns(data []byte) []string {
	var runs []string
	start := -1
	for i, b := range data {
		if b >= 0x20 && b <= 0x7e {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= 2 {
				runs = append(runs, string(data[start:i]))
			}
			start = -1
		}
	}
	if start >= 0 && len(data)-start >= 2 {
		runs = append(runs, string(data[start:]))
	}
	return runs
}

// customBinaryFindings runs the behavioural audit for one setuid-root ELF binary
// that suid.go could not attribute to a GTFOBins program. It returns zero or more
// findings. pkg answers "does a package own this path".
func customBinaryFindings(t probe.Target, perm probe.Permission, actor string, pkg *pkgOwnership) []probe.Finding {
	// Only setuid files owned by root (uid 0). setgid-only and user-owned custom
	// binaries are out of scope for this detection (documented in T-04).
	if !perm.SetUID() || perm.Owner != "root" || perm.UID != 0 {
		return nil
	}
	s, ok := elfSignals(t, perm.Path)
	if !ok || !s.anyExec() {
		return nil
	}
	// Nothing worth a finding before we pay for the (rare) package-ownership query.
	if len(s.relCmds) == 0 && len(s.absPaths) == 0 {
		return nil
	}
	if !isCustomBinary(t, perm.Path, pkg) {
		return nil
	}

	var findings []probe.Finding
	if f, ok := writablePathFinding(t, perm, actor, s); ok {
		findings = append(findings, f)
	}
	if f, ok := relativeCommandFinding(perm, actor, s); ok {
		findings = append(findings, f)
	}
	return findings
}

// writablePathFinding (detection 2/3): the binary execs a hardcoded path under a
// world-writable scratch root, or any absolute path a non-owner can write/replace.
func writablePathFinding(t probe.Target, perm probe.Permission, actor string, s binSignals) (probe.Finding, bool) {
	// The target runs with root privilege only if a direct exec preserves euid 0,
	// or the binary can raise its real UID to 0. A pure system()/popen() with no
	// uid-raise drops to the caller -> not an escalation.
	directExec := s.pathExec || s.absExec
	if !directExec && !s.uidRaise {
		return probe.Finding{}, false
	}
	for _, p := range s.absPaths {
		if !isScratchPath(p) && !strings.HasPrefix(p, "/") {
			continue
		}
		who, writerActor, confirmed := writableTarget(t, p)
		if !confirmed {
			continue
		}
		findingActor := actor
		if findingActor == "any user on the system" {
			findingActor = writerActor
		}
		sev := probe.SevHigh
		rootNote := "the binary raises its real UID to 0 before the call (setuid-family import present)"
		if directExec {
			sev = probe.SevCritical
			rootNote = "a direct exec (execv/execl/execvp family) preserves euid 0"
		}
		fix := "use an absolute, root-owned path for the executed file, not one under an attacker-writable directory"
		return probe.Finding{
			Path:     perm.Path,
			Evidence: "is a custom setuid-root binary that executes the attacker-writable path " + p + " (" + perm.ModeString() + " " + perm.OwnerString() + "); " + who,
			Actor:    findingActor,
			Gains:    "root",
			Effect:   "an actor plants " + p + " and this root binary executes it (" + rootNote + ")",
			Command:  fix,
			Exploit:  plantCommand(p, perm.Path),
			Sev:      sev,
		}, true
	}
	return probe.Finding{}, false
}

// relativeCommandFinding (detection 1): the binary runs a bare command via a
// PATH-searching exec. Severity follows the measured run-privilege mechanism.
func relativeCommandFinding(perm probe.Permission, actor string, s binSignals) (probe.Finding, bool) {
	if len(s.relCmds) == 0 || !(s.shellExec || s.pathExec) {
		return probe.Finding{}, false
	}
	// A binary that sets PATH itself is very likely mitigated; staying quiet beats a
	// false alarm (LESSONS-LEARNED: a missed case is less serious than a false one).
	if s.pathReset {
		return probe.Finding{}, false
	}
	cmds := strings.Join(s.relCmds, ", ")

	// Confirmed path: execvp-family preserves euid 0 into the hijacked program, and
	// no uid-raise is present that might instead be dropping privileges.
	if s.pathExec && !s.uidRaise {
		return probe.Finding{
			Path:     perm.Path,
			Evidence: "is a custom setuid-root binary that runs relative command(s) [" + cmds + "] through a PATH-searching exec (execvp family) (" + perm.ModeString() + " " + perm.OwnerString() + ")",
			Actor:    actor,
			Gains:    "root",
			Effect:   "the hijacked program runs with euid 0: an actor prepends a writable directory to PATH, plants one of these commands there, and runs this binary to execute code as root",
			Command:  "rebuild the binary to call commands by absolute path (and reset PATH)",
			Exploit:  hijackCommand(s.relCmds[0], perm.Path),
			Sev:      probe.SevHigh,
		}, true
	}

	// Unconfirmed: a shell exec escalates only if the binary raised ruid to 0, and an
	// execvp paired with a uid-raise might instead be dropping privileges. Either way
	// the scanner cannot prove it statically -> MEDIUM, "unconfirmed".
	if s.uidRaise {
		return probe.Finding{
			Path:     perm.Path,
			Evidence: "is a custom setuid-root binary that runs relative command(s) [" + cmds + "] via a PATH-searching exec and manipulates its UID (" + perm.ModeString() + " " + perm.OwnerString() + ")",
			Actor:    actor,
			Gains:    "root",
			Effect:   "PATH hijack candidate (unconfirmed): a command run via system()/popen() escalates only if the binary raises its real UID to 0 before the call and does not reset PATH; /bin/sh drops privileges otherwise. Verify the call sequence by hand",
			Command:  "rebuild the binary to call commands by absolute path and reset PATH",
			Confirm:  "nm -D " + perm.Path + " | grep -E 'setuid|setreuid|setresuid'   # must show a real-UID raise to 0 for the hijack to work",
			Exploit:  "mkdir -p /tmp/x; printf '#!/bin/sh\\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\\n' > /tmp/x/" + s.relCmds[0] + "; chmod +x /tmp/x/" + s.relCmds[0] + "; PATH=/tmp/x:$PATH " + perm.Path + "   # only if the binary raises ruid to 0",
			Sev:      probe.SevMedium,
		}, true
	}

	// shell exec, bare command, but NO uid-raise: /bin/sh drops privileges, so the
	// command runs as the unprivileged caller. Not an escalation -> not reported.
	return probe.Finding{}, false
}

// isScratchPath reports whether p is under a world-writable scratch root.
func isScratchPath(p string) bool {
	for _, root := range scratchRoots {
		if strings.HasPrefix(p, root) {
			return true
		}
	}
	return false
}

// writableTarget reports who, other than root, can supply the file at p: either the
// existing file is writable/replaceable, or (for a not-yet-existing file) its parent
// directory lets a non-owner create it. Returns a clean evidence clause, the actor
// string from the underlying probe helper, and whether a non-root writer was confirmed.
func writableTarget(t probe.Target, p string) (string, string, bool) {
	if perm, ok, _ := t.StatFile(p); ok {
		if f, w := t.WritableFor(perm, "root", ""); w {
			return "the exec target " + f.Evidence, f.Actor, true
		}
		if f, w := t.ReplaceableFor(p, "root", ""); w {
			return "the exec target can be replaced via its parent directory " + path.Dir(p), f.Actor, true
		}
		return "", "", false
	}
	// Not present: can a non-owner create it in the parent directory?
	if f, w := t.CanCreateIn(path.Dir(p), "root", ""); w {
		return "its parent directory " + path.Dir(p) + " " + f.Evidence, f.Actor, true
	}
	return "", "", false
}

// hijackCommand builds a one-line benign proof for a relative-command hijack.
func hijackCommand(cmd, binary string) string {
	return "mkdir -p /tmp/x; printf '#!/bin/sh\\nchmod u+s /bin/bash\\n' > /tmp/x/" + cmd +
		"; chmod +x /tmp/x/" + cmd + "; PATH=/tmp/x:$PATH " + binary + "; /bin/bash -p"
}

// plantCommand builds a one-line benign proof for a writable-path hijack.
func plantCommand(target, binary string) string {
	return "printf '#!/bin/sh\\nchmod u+s /bin/bash\\n' > " + target + "; chmod +x " + target + "; " + binary + "; /bin/bash -p"
}

// isCustomBinary reports whether a setuid file is non-distribution: either it sits
// outside the standard binary directories, or (inside one) no package owns it.
func isCustomBinary(t probe.Target, p string, pkg *pkgOwnership) bool {
	if !standardBinDirs[path.Dir(p)] {
		return true
	}
	return pkg.owned(t, p) == ownedNo
}

type ownership int

const (
	ownedUnknown ownership = iota
	ownedYes
	ownedNo
)

// pkgOwnership answers "does a distribution package own this path", via dpkg -S or
// rpm -qf, discovering which tool exists on first use and caching per path.
type pkgOwnership struct {
	tool  string // "", "dpkg", "rpm", or "none"
	cache map[string]ownership
}

func newPkgOwnership() *pkgOwnership { return &pkgOwnership{cache: map[string]ownership{}} }

func (p *pkgOwnership) owned(t probe.Target, binPath string) ownership {
	if v, ok := p.cache[binPath]; ok {
		return v
	}
	v := p.query(t, binPath)
	p.cache[binPath] = v
	return v
}

func (p *pkgOwnership) query(t probe.Target, binPath string) ownership {
	if p.tool == "" {
		p.tool = detectPkgTool(t)
	}
	switch p.tool {
	case "dpkg":
		return interpretPkg(t.Command("dpkg", "-S", binPath))
	case "rpm":
		return interpretPkg(t.Command("rpm", "-qf", binPath))
	default:
		return ownedUnknown
	}
}

// detectPkgTool picks dpkg or rpm by probing with the path-ownership query itself;
// an unavailable command returns empty output with an error.
func detectPkgTool(t probe.Target) string {
	if out, err := t.Command("dpkg", "-S", "/"); available(out, err) {
		return "dpkg"
	}
	if out, err := t.Command("rpm", "-qf", "/"); available(out, err) {
		return "rpm"
	}
	return "none"
}

// available reports whether a package-tool invocation actually ran (as opposed to
// the command being absent, which yields empty output and an error).
func available(out string, err error) bool { return out != "" || err == nil }

// interpretPkg maps a dpkg -S / rpm -qf result to ownership. "no path found" /
// "not owned by any package" means the tool ran and disclaims the file.
func interpretPkg(out string, err error) ownership {
	if !available(out, err) {
		return ownedUnknown
	}
	low := strings.ToLower(out)
	if strings.Contains(low, "no path found") || strings.Contains(low, "not owned by") {
		return ownedNo
	}
	if strings.TrimSpace(out) == "" {
		return ownedUnknown
	}
	return ownedYes
}
