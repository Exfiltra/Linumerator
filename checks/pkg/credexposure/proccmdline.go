package credexposure

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// maxProcCmdlineBytes caps a single /proc/<pid>/cmdline read. Command lines are
// short; the kernel truncates most to a page, so this is generous.
const maxProcCmdlineBytes = 64 << 10

// maxProcCmdlineFindings caps how many process command-line findings are emitted
// so a host running many matching processes cannot flood the report.
const maxProcCmdlineFindings = 25

// scanProcCmdlines reports cleartext credentials left on other users' process
// command lines. The kernel exposes /proc/<pid>/cmdline as a world-readable
// (0444) regular file, so with the default /proc mount any local user can read
// every process's arguments with ps or cat. A password passed as an argv token
// (mysql -pSecret, curl -u user:pass, an app started with a token argument) is
// therefore visible across accounts for the whole life of the process.
//
// Exposure is decided by probe.Reach through readersOtherThan, exactly as for
// history files: it walks /, /proc and /proc/<pid>. When /proc is mounted with
// hidepid=1 or hidepid=2 the kernel drops the world-search bit on /proc/<pid>,
// Reach finds no non-owner reader, and nothing is reported. The finding is
// evidence-grounded: it fires only when a secret is actually visible.
func scanProcCmdlines(t probe.Target) []probe.Finding {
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

	var findings []probe.Finding
	seen := map[string]bool{}

	for _, pid := range pids {
		cmdPath := fmt.Sprintf("/proc/%d/cmdline", pid)
		raw, perm, ok := readBounded(t, cmdPath, maxProcCmdlineBytes)
		if !ok {
			continue
		}
		// cmdline separates arguments with NUL and ends with one; a kernel thread
		// has an empty cmdline.
		cmd := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", " "))
		if cmd == "" {
			continue
		}

		matches := findHistorySecrets(cmd)
		if len(matches) == 0 {
			continue
		}

		owner := perm.Owner
		if owner == "" {
			owner = t.UserName(perm.UID)
		}
		if owner == "" {
			owner = "uid " + strconv.Itoa(perm.UID)
		}

		// Only a credential visible to a different account is an exposure. With
		// hidepid off, cmdline is world-readable and this returns "any user on the
		// system"; with hidepid set, Reach finds no reader and ok is false.
		readers, exposedToOthers := readersOtherThan(t, perm, owner)
		if !exposedToOthers {
			continue
		}

		first := matches[0]
		// Dedupe by owner + secret kind + value so several processes sharing a
		// credential (a worker pool, a restart loop) produce one finding.
		dedupe := owner + "\x00" + first.kind + "\x00" + first.detail
		if seen[dedupe] {
			continue
		}
		seen[dedupe] = true
		if len(findings) >= maxProcCmdlineFindings {
			break
		}

		proc := processName(t, pid)
		summary := fmt.Sprintf("%s (%s)", first.kind, first.detail)
		if len(matches) > 1 {
			summary = fmt.Sprintf("%s (+%d more secret token(s))", summary, len(matches)-1)
		}

		sev := probe.SevHigh
		gains := owner + " (and the target service credentials)"
		if owner == "root" {
			sev = probe.SevCritical
			gains = "root"
		}

		findings = append(findings, probe.Finding{
			Path:     cmdPath,
			Evidence: fmt.Sprintf("exposes %s on the command line of %s (PID %d, owner %s), readable by %s", summary, proc, pid, owner, readers),
			Actor:    readers,
			Gains:    gains,
			Effect:   "read another account's process arguments with ps or /proc and harvest the cleartext credential",
			Command:  "pass credentials via a file, environment or stdin, not an argv token, and rotate the exposed secret",
			Confirm:  fmt.Sprintf("ps -o user=,args= -p %d   # the process exposing the secret in argv", pid),
			Exploit:  fmt.Sprintf("tr '\\0' ' ' < %s   # prints the cleartext credential from the running process's argv", cmdPath),
			Sev:      sev,
		})
	}

	return findings
}

// processName returns /proc/<pid>/comm (the short process name) for evidence, or
// "a process" when it cannot be read.
func processName(t probe.Target, pid int) string {
	if raw, err := t.Read(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		if name := strings.TrimSpace(raw); name != "" {
			return name
		}
	}
	return "a process"
}
