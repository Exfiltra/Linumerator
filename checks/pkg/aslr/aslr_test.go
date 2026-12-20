package aslr

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func withValue(t *testing.T, v string) *probetest.Env {
	return probetest.New(t).Write("/proc/sys/kernel/randomize_va_space", 0o444, v)
}

func TestDisabled(t *testing.T) {
	ex, reason := scan(withValue(t, "0\n").Target())
	if !ex || !strings.Contains(reason, "disabled") {
		t.Fatalf("ASLR=0 not reported: %v %q", ex, reason)
	}
}

func TestPartial(t *testing.T) {
	if ex, _ := scan(withValue(t, "1\n").Target()); ex {
		t.Fatal("ASLR=1 is not a failure")
	}
}

func TestFull(t *testing.T) {
	if ex, _ := scan(withValue(t, "2\n").Target()); ex {
		t.Fatal("ASLR=2 is not a failure")
	}
}

func TestUnreadableIsUnavailableNotPass(t *testing.T) {
	_, reason := scan(probetest.New(t).Target())
	if !strings.Contains(reason, "unreadable") {
		t.Errorf("missing knob should be unavailable, got %q", reason)
	}
}
