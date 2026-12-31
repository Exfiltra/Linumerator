package probe

import (
	"testing"
	"time"
)

// A command that runs longer than CommandTimeout must be killed and return
// promptly, not stall the scan.
func TestHostCommandTimesOut(t *testing.T) {
	defer swapTimeout(300 * time.Millisecond)()

	start := time.Now()
	_, err := HostCommand("sleep", "30")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("a command that outlives the timeout must return an error")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("HostCommand did not honour the timeout: took %s", elapsed)
	}
}

// The real hang: the direct child exits but a backgrounded grandchild keeps the
// output pipe open. WaitDelay must force the read to return instead of blocking
// on the leaked descendant forever.
func TestHostCommandLeakedGrandchildDoesNotBlock(t *testing.T) {
	defer swapTimeout(300 * time.Millisecond)()

	start := time.Now()
	// sh exits immediately after echo; the backgrounded sleep inherits and holds
	// stdout. Before the fix, CombinedOutput blocked until the sleep finished.
	out, _ := HostCommand("sh", "-c", "( sleep 30 & ) ; echo done")
	elapsed := time.Since(start)

	if elapsed > 3*time.Second {
		t.Fatalf("a leaked grandchild blocked the read: took %s", elapsed)
	}
	if want := "done"; !contains(out, want) {
		t.Errorf("output %q should contain %q", out, want)
	}
}

// A quick command still returns its output and a nil error unchanged.
func TestHostCommandFastPathUnchanged(t *testing.T) {
	out, err := HostCommand("echo", "hello")
	if err != nil {
		t.Fatalf("echo failed: %v", err)
	}
	if !contains(out, "hello") {
		t.Errorf("output %q missing hello", out)
	}
}

func swapTimeout(d time.Duration) func() {
	old := CommandTimeout
	CommandTimeout = d
	return func() { CommandTimeout = old }
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
