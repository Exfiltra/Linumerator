package credexposure

import (
	"strconv"
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

// procEnv builds a sandbox with one process directory. cmdline is the
// NUL-separated argument vector; dirMode is the mode of /proc/<pid> (0555 models
// the default /proc, 0500 models hidepid, which drops the world-search bit).
func procEnv(t *testing.T, pid int, uid int, user, dirMode string, cmdline string) *probetest.Env {
	t.Helper()
	env := probetest.New(t).WithUsers(map[string]int{user: uid})
	base := "/proc/" + strconv.Itoa(pid)
	env.WriteOwned(base+"/cmdline", 0o444, uid, uid, cmdline).
		WriteOwned(base+"/comm", 0o444, uid, uid, "testproc\n").
		Chmod("/proc", 0o555).
		Chown(base, uid, uid)
	switch dirMode {
	case "exposed":
		env.Chmod(base, 0o555)
	case "hidepid":
		env.Chmod(base, 0o500)
	}
	return env
}

func TestProcCmdlineSecretExposedIsReportedHigh(t *testing.T) {
	env := procEnv(t, 4242, 1000, "alice", "exposed", "mysql\x00-pS3cr3tP4ss\x00-hdb\x00")
	findings := scanProcCmdlines(env.Target())
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Sev != probe.SevHigh {
		t.Fatalf("expected HIGH for a non-root process, got %v", f.Sev)
	}
	if f.Path != "/proc/4242/cmdline" {
		t.Fatalf("unexpected path %q", f.Path)
	}
	if !strings.Contains(f.Evidence, "S3cr3tP4ss") {
		t.Fatalf("evidence must carry the cleartext secret, got: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "owner alice") || !strings.Contains(f.Actor, "any user") {
		t.Fatalf("expected alice owner and any-user actor, got evidence %q actor %q", f.Evidence, f.Actor)
	}
}

func TestProcCmdlineRootOwnedIsCritical(t *testing.T) {
	env := procEnv(t, 7, 0, "root", "exposed", "curl\x00-u\x00admin:p@ssw0rd\x00https://api.internal\x00")
	findings := scanProcCmdlines(env.Target())
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(findings))
	}
	if findings[0].Sev != probe.SevCritical || findings[0].Gains != "root" {
		t.Fatalf("expected CRITICAL gaining root, got sev %v gains %q", findings[0].Sev, findings[0].Gains)
	}
	if !strings.Contains(findings[0].Evidence, "admin:p@ssw0rd") {
		t.Fatalf("expected basic-auth secret in evidence, got %q", findings[0].Evidence)
	}
}

func TestProcCmdlineHidePIDNotReported(t *testing.T) {
	// Same secret, but /proc/<pid> has no world-search bit: with hidepid the
	// kernel denies every other user, so probe.Reach finds no reader.
	env := procEnv(t, 4242, 1000, "alice", "hidepid", "mysql\x00-pS3cr3tP4ss\x00-hdb\x00")
	if findings := scanProcCmdlines(env.Target()); len(findings) != 0 {
		t.Fatalf("hidepid /proc/<pid> must hide the command line, got: %+v", findings)
	}
}

func TestProcCmdlineNoSecretIsClean(t *testing.T) {
	env := procEnv(t, 900, 0, "root", "exposed", "/usr/sbin/nginx\x00-g\x00daemon off;\x00")
	if findings := scanProcCmdlines(env.Target()); len(findings) != 0 {
		t.Fatalf("an ordinary command line must not be reported, got: %+v", findings)
	}
}

func TestProcCmdlineKernelThreadSkipped(t *testing.T) {
	// A kernel thread has an empty cmdline.
	env := probetest.New(t).
		WriteOwned("/proc/2/cmdline", 0o444, 0, 0, "").
		Chmod("/proc", 0o555)
	if findings := scanProcCmdlines(env.Target()); len(findings) != 0 {
		t.Fatalf("empty cmdline must be skipped, got: %+v", findings)
	}
}

func TestProcCmdlineDuplicateSecretReportedOnce(t *testing.T) {
	// Two workers share one credential; one finding is emitted.
	env := procEnv(t, 100, 1000, "alice", "exposed", "myapp\x00--token\x00AKIAABCDEFGHIJKLMNOP\x00")
	env.WriteOwned("/proc/101/cmdline", 0o444, 1000, 1000, "myapp\x00--token\x00AKIAABCDEFGHIJKLMNOP\x00").
		WriteOwned("/proc/101/comm", 0o444, 1000, 1000, "myapp\n").
		Chmod("/proc/101", 0o555).
		Chown("/proc/101", 1000, 1000)
	if findings := scanProcCmdlines(env.Target()); len(findings) != 1 {
		t.Fatalf("expected one deduped finding for a shared secret, got %d: %+v", len(findings), findings)
	}
}
