package probe

import (
	"strings"
	"testing"
)

func TestSeverityByCapabilityAndVictim(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want Severity
	}{
		{"root shell", Finding{Gains: "root", Capabilities: []Capability{{Kind: "shell"}}}, SevCritical},
		{"user shell", Finding{Gains: "alice", Capabilities: []Capability{{Kind: "shell"}}}, SevHigh},
		{"root write", Finding{Gains: "root", Capabilities: []Capability{{Kind: "file-write"}}}, SevHigh},
		{"user write", Finding{Gains: "alice", Capabilities: []Capability{{Kind: "file-write"}}}, SevMedium},
		{"root read", Finding{Gains: "root", Capabilities: []Capability{{Kind: "file-read"}}}, SevMedium},
		{"user read", Finding{Gains: "alice", Capabilities: []Capability{{Kind: "file-read"}}}, SevLow},
		{"exec wins over read", Finding{Gains: "root", Capabilities: []Capability{{Kind: "file-read"}, {Kind: "shell"}}}, SevCritical},
		{"writable file -> root exec", Finding{Actor: "any user", Gains: "root", Command: "x"}, SevCritical},
		{"writable file -> user exec", Finding{Actor: "any user", Gains: "svc", Command: "x"}, SevHigh},
		{"hardening note (no actor/victim)", Finding{Command: "set it to 2"}, SevLow},
	}
	for _, c := range cases {
		if got := c.f.Severity(); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got.Label(), c.want.Label())
		}
	}
}

func TestColorizeAndStrip(t *testing.T) {
	colored := Colorize("line one\nline two", SevCritical)
	if !strings.Contains(colored, "\033[") {
		t.Fatal("Colorize should embed an ANSI escape")
	}
	if !strings.Contains(colored, "\033[0m") {
		t.Error("Colorize should reset colour")
	}
	// each non-empty line is wrapped independently
	if strings.Count(colored, "\033[0m") != 2 {
		t.Errorf("expected a reset per line, got %d", strings.Count(colored, "\033[0m"))
	}
	if got := StripANSI(colored); got != "line one\nline two" {
		t.Errorf("StripANSI did not restore the text: %q", got)
	}
}

func TestColorizeNoneIsNoop(t *testing.T) {
	if got := Colorize("plain", SevNone); got != "plain" {
		t.Errorf("SevNone should not colour: %q", got)
	}
}

func TestMaxSeverityFromReason(t *testing.T) {
	// The reason text carries "severity: <LABEL>" lines; the summary reads the worst.
	reason := Colorize("a\n    severity: MEDIUM", SevMedium) + "\n" + Colorize("b\n    severity: CRITICAL", SevCritical)
	if got := MaxSeverity(reason); got != SevCritical {
		t.Errorf("MaxSeverity: got %v, want CRITICAL", got.Label())
	}
	if got := MaxSeverity("nothing here"); got != SevNone {
		t.Errorf("MaxSeverity with no label should be none, got %v", got.Label())
	}
}
