package probe

import (
	"regexp"
	"strings"
)

// Severity ranks a finding by how much power it hands an attacker, which also
// drives its colour in the report.
type Severity int

const (
	SevNone     Severity = iota
	SevLow               // hardening weakness, or read-only as a non-root user
	SevMedium            // read any file as root, or write/exec as another user
	SevHigh              // write any file as root, or code execution as another user
	SevCritical          // code execution / full escalation to root
)

// Label is the word shown next to a finding.
func (s Severity) Label() string {
	switch s {
	case SevCritical:
		return "CRITICAL"
	case SevHigh:
		return "HIGH"
	case SevMedium:
		return "MEDIUM"
	case SevLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// ansi is the 256-colour escape for each severity (bold red down to blue).
var ansi = map[Severity]string{
	SevCritical: "\033[1;38;5;196m", // bold red
	SevHigh:     "\033[38;5;208m",   // orange
	SevMedium:   "\033[38;5;178m",   // amber/yellow
	SevLow:      "\033[38;5;39m",    // blue
	SevNone:     "",
}

const (
	ansiReset = "\033[0m"
	ansiGreen = "\033[38;5;34m"  // "no finding"
	ansiGrey  = "\033[38;5;245m" // "could not check"
)

// EscGreen and EscGrey colour the "no finding" (false) and "could not check"
// (error) summary lines. SevEscape gives the colour for a severity.
const (
	EscGreen = ansiGreen
	EscGrey  = ansiGrey
)

// SevEscape returns the colour escape for a severity (for the summary line).
func SevEscape(s Severity) string { return ansi[s] }

// MaxSeverity reads back the worst severity recorded in a case's reason text, so
// the summary line can be coloured to match its findings.
func MaxSeverity(reason string) Severity {
	switch {
	case strings.Contains(reason, "severity: CRITICAL"):
		return SevCritical
	case strings.Contains(reason, "severity: HIGH"):
		return SevHigh
	case strings.Contains(reason, "severity: MEDIUM"):
		return SevMedium
	case strings.Contains(reason, "severity: LOW"):
		return SevLow
	default:
		return SevNone
	}
}

// Colorize wraps each non-empty line of s in the severity's colour, so colour
// survives line-by-line processing and paging. Callers that must not emit colour
// (a file, a non-terminal) strip it again with StripANSI.
func Colorize(s string, sev Severity) string {
	c := ansi[sev]
	if c == "" {
		return s
	}
	return wrapLines(s, c)
}

// Wrap colours a string in an explicit escape (for the summary line colours).
func Wrap(s, escape string) string {
	if escape == "" {
		return s
	}
	return wrapLines(s, escape)
}

func wrapLines(s, escape string) string {
	out := make([]byte, 0, len(s)+16)
	line := make([]byte, 0, 64)
	flush := func() {
		if len(line) > 0 {
			out = append(out, escape...)
			out = append(out, line...)
			out = append(out, ansiReset...)
			line = line[:0]
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			flush()
			out = append(out, '\n')
			continue
		}
		line = append(line, s[i])
	}
	flush()
	return string(out)
}

var ansiRe = regexp.MustCompile("\033\\[[0-9;]*m")

// StripANSI removes every colour escape, for file output and non-terminal stdout.
func StripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

// capability classes, worst (exec) to least (read).
const (
	capNone = iota
	capRead
	capWrite
	capExec
)

// capClass returns the strongest capability class among a finding's capabilities.
func (f Finding) capClass() int {
	best := capNone
	for _, c := range f.Capabilities {
		switch c.Kind {
		case "shell", "command", "privilege-escalation", "inherit",
			"library-load", "reverse-shell", "bind-shell":
			return capExec // nothing outranks code execution
		case "file-write", "upload":
			if best < capWrite {
				best = capWrite
			}
		case "file-read", "download":
			if best < capRead {
				best = capRead
			}
		}
	}
	return best
}

// Severity rates a finding from the identity it yields (root vs another user) and
// what it lets the attacker do (run code, write files, read files). An explicit
// Sev set by the check wins over the computed value.
func (f Finding) Severity() Severity {
	if f.Sev != SevNone {
		return f.Sev
	}
	root := f.GainsOrRoot() == "root"
	switch f.capClass() {
	case capExec:
		if root {
			return SevCritical
		}
		return SevHigh
	case capWrite:
		if root {
			return SevHigh
		}
		return SevMedium
	case capRead:
		if root {
			return SevMedium
		}
		return SevLow
	}
	// No GTFOBins capabilities: a writable file, a group membership, an export...
	// A finding with no actor and no victim is a host-hardening note (e.g. ASLR).
	if f.Actor == "" && f.Gains == "" {
		return SevLow
	}
	// Otherwise controlling the path yields code execution as the victim.
	if root {
		return SevCritical
	}
	return SevHigh
}
