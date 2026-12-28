// Package gtfobins answers, for the privilege-escalation cases, exactly what a
// program buys an attacker when it runs as another user - not just "it can
// escalate", but which capabilities it grants (spawn a shell, run a command,
// read any file, write any file, load a library, ...) and the precise command
// for each, in both the sudo and the setuid context.
//
// The capability data lives in gtfobins_data.go, generated from the upstream
// project github.com/GTFOBins/gtfobins.github.io. This file is the thin API over
// it: it turns a program name and a victim into ready-to-run commands by adding
// the sudo prefix (sudo context) or substituting the binary's real path (setuid
// context).
//
// Keeping this in one place means T-01 (sudo) and T-04 (setuid) agree on what
// "exploitable" means and print real, copy-pasteable commands.
package gtfobins

import (
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// name reduces a command path to the program's base name, lower-cased.
func name(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if i := strings.IndexByte(cmd, ' '); i >= 0 {
		cmd = cmd[:i]
	}
	return strings.ToLower(path.Base(cmd))
}

// Exploitable reports whether the program (given as a path or bare name) has any
// known break-out in a sudo or setuid context.
func Exploitable(cmd string) bool {
	n := name(cmd)
	return len(sudoCaps[n]) > 0 || len(suidCaps[n]) > 0
}

// SuidNames returns every program name with a known setuid break-out, sorted so
// callers see a stable order (Go map iteration is randomised, which otherwise
// makes a renamed-copy attribution non-deterministic across runs). T-04 uses it
// to recognise a renamed setuid copy of any of them by content.
func SuidNames() []string {
	out := make([]string, 0, len(suidCaps))
	for n := range suidCaps {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SudoCapabilities returns what running cmdPath under sudo as victim grants: one
// capability per GTFOBins function, each with a ready-to-run command (sudo, the
// run-as flag, then the break-out). victim "" or "root" needs no -u flag.
func SudoCapabilities(cmdPath, victim string) []probe.Capability {
	n := name(cmdPath)
	prefix := "sudo "
	if victim != "" && victim != "root" && victim != "ALL" {
		prefix = "sudo -u " + victim + " "
	}
	var out []probe.Capability
	for _, c := range sudoCaps[n] {
		out = append(out, probe.Capability{Kind: c.Kind, Command: injectPrefix(c.Code, n, prefix)})
	}
	return out
}

// SuidCapabilities returns what the setuid binary at binPath grants (victim is
// its owner): one capability per GTFOBins function, each command rewritten to
// call the binary by its real path.
func SuidCapabilities(binPath string) []probe.Capability {
	return SuidCapabilitiesAs(binPath, binPath)
}

// SuidCapabilitiesAs returns the setuid break-outs of knownName (a GTFOBins
// program such as "bash"), with every command rewritten to call binPath. Use it
// when binPath is a renamed copy of knownName - e.g. a setuid copy of /bin/bash
// saved as /tmp/rootbash - so the break-out is reported against the real file
// even though its name is not itself a GTFOBins entry.
func SuidCapabilitiesAs(knownName, binPath string) []probe.Capability {
	n := name(knownName)
	var out []probe.Capability
	for _, c := range suidCaps[n] {
		out = append(out, probe.Capability{Kind: c.Kind, Command: replaceName(c.Code, n, binPath)})
	}
	return out
}

// ShellCommandAsAll is the break-out for a sudo "ALL" grant (any command), which
// is not tied to a specific program.
func ShellCommandAsAll(victim string) probe.Capability {
	cmd := "sudo /bin/bash"
	if victim != "" && victim != "root" && victim != "ALL" {
		cmd = "sudo -u " + victim + " /bin/bash"
	}
	return probe.Capability{Kind: "shell", Command: cmd}
}

// injectPrefix inserts prefix (e.g. "sudo -u alice ") immediately before the
// first standalone occurrence of the program name in a GTFOBins code template, so
// a piped template such as "echo DATA | cp ..." becomes "echo DATA | sudo cp ...".
// If the name is not found as a token, the prefix goes at the front.
func injectPrefix(code, progName, prefix string) string {
	if i := firstToken(code, progName); i >= 0 {
		return code[:i] + prefix + code[i:]
	}
	return prefix + code
}

// replaceName rewrites the first standalone occurrence of the program name to the
// full binary path (for the setuid context, where the binary is run by its path).
func replaceName(code, progName, binPath string) string {
	if i := firstToken(code, progName); i >= 0 {
		return code[:i] + binPath + code[i+len(progName):]
	}
	return binPath + " " + code
}

// firstToken returns the byte index of the first standalone occurrence of tok in
// s (bounded by the start, a separator, or the end), or -1. Byte-based so it is
// safe for names containing regex-special characters (g++, ld.so).
func firstToken(s, tok string) int {
	for i := 0; i+len(tok) <= len(s); i++ {
		if s[i:i+len(tok)] != tok {
			continue
		}
		beforeOK := i == 0 || isSep(s[i-1])
		j := i + len(tok)
		afterOK := j == len(s) || isSep(s[j])
		if beforeOK && afterOK {
			return i
		}
	}
	return -1
}

func isSep(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '|', '(', ';', '&':
		return true
	}
	return false
}
