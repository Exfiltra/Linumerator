package gtfobins

import (
	"strings"
	"testing"
)

func TestExploitableCoversTheFullSet(t *testing.T) {
	for _, bin := range []string{"find", "vim", "python3", "awk", "bash", "cat", "chmod", "gzip", "wget", "zip", "tar", "less"} {
		if !Exploitable(bin) {
			t.Errorf("%s should be exploitable", bin)
		}
	}
}

func TestExploitableResolvesPathAndCase(t *testing.T) {
	if !Exploitable("/usr/bin/find") {
		t.Error("a full path should resolve to its base name")
	}
	if !Exploitable("/usr/local/bin/FIND") {
		t.Error("matching should be case-insensitive")
	}
	if !Exploitable("find . -exec /bin/sh \\;") {
		t.Error("only the first word (the program) should be considered")
	}
}

func TestNonExploitableIsFalse(t *testing.T) {
	for _, bin := range []string{"nginx-custom-wrapper", "my-app", "coreutils-xyz"} {
		if Exploitable(bin) {
			t.Errorf("%s has no break-out and should not be exploitable", bin)
		}
	}
}

func TestCoverageIsBroad(t *testing.T) {
	// Guards against a regression that shrinks the generated data back to the
	// old hand-maintained ~210. The full GTFOBins sudo+suid set is ~470+.
	union := map[string]bool{}
	for n := range sudoCaps {
		union[n] = true
	}
	for n := range suidCaps {
		union[n] = true
	}
	if len(union) < 440 {
		t.Fatalf("GTFOBins coverage is only %d programs; expected the full set (~470+)", len(union))
	}
}

func TestSudoCapabilitiesClassifyAndCommand(t *testing.T) {
	caps := SudoCapabilities("/usr/bin/find", "root")
	kinds := map[string]string{}
	for _, c := range caps {
		kinds[c.Kind] = c.Command
	}
	// find grants a shell plus arbitrary file read/write via sudo.
	for _, want := range []string{"shell", "file-read", "file-write"} {
		if _, ok := kinds[want]; !ok {
			t.Errorf("find/sudo missing capability %q; got %v", want, kinds)
		}
	}
	// the shell command is sudo-prefixed and real.
	if !strings.HasPrefix(kinds["shell"], "sudo find ") || !strings.Contains(kinds["shell"], "/bin/sh") {
		t.Errorf("shell command not sudo-prefixed/real: %q", kinds["shell"])
	}
}

func TestSudoRunAsVictimAddsFlag(t *testing.T) {
	caps := SudoCapabilities("/usr/bin/vim", "alice")
	if len(caps) == 0 || !strings.Contains(caps[0].Command, "sudo -u alice ") {
		t.Fatalf("expected sudo -u alice prefix: %+v", caps)
	}
}

func TestSudoPrefixInsertedBeforePipedProgram(t *testing.T) {
	// cp's file-write template is "echo DATA | cp ..."; the sudo must land on cp,
	// not on echo.
	for _, c := range SudoCapabilities("/usr/bin/cp", "root") {
		if c.Kind == "file-write" {
			if !strings.Contains(c.Command, "| sudo cp ") {
				t.Errorf("sudo not inserted before cp: %q", c.Command)
			}
			return
		}
	}
}

func TestSuidCapabilitiesUseBinaryPath(t *testing.T) {
	caps := SuidCapabilities("/opt/evil/find")
	var shell string
	for _, c := range caps {
		if c.Kind == "shell" {
			shell = c.Command
		}
	}
	if shell == "" {
		t.Fatal("find setuid should grant a shell")
	}
	if !strings.HasPrefix(shell, "/opt/evil/find ") {
		t.Errorf("suid command should call the binary by its path: %q", shell)
	}
	if !strings.Contains(shell, "-p") {
		t.Errorf("suid shell should keep privileges with -p: %q", shell)
	}
}

func TestShellCommandAsAll(t *testing.T) {
	if c := ShellCommandAsAll("root"); c.Kind != "shell" || !strings.Contains(c.Command, "/bin/bash") {
		t.Errorf("ALL should yield a root shell: %+v", c)
	}
	if c := ShellCommandAsAll("alice"); !strings.Contains(c.Command, "-u alice") {
		t.Errorf("ALL as alice should add -u alice: %+v", c)
	}
}

func TestFirstTokenHandlesSpecialNames(t *testing.T) {
	// names with regex-special characters must still be located as tokens.
	if firstToken("g++ -x c /dev/stdin", "g++") != 0 {
		t.Error("g++ at start not found")
	}
	if firstToken("echo x | ld.so --help", "ld.so") < 0 {
		t.Error("ld.so after a pipe not found")
	}
	if firstToken("scripted thing", "script") != -1 {
		t.Error("substring should not match as a token")
	}
}
