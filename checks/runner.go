package checks

import (
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"linumerator/checks/probe"
)

// runCheck executes one case, converting a missing tool, an unreadable input or a
// panic into an "error" result instead of a "false" or an aborted scan. A single
// bad file on the host can no longer take the whole run down with it.
func runCheck(entry Entry) (status Status, reason string) {
	defer func() {
		if r := recover(); r != nil {
			status = Unchecked
			reason = fmt.Sprintf("the check panicked: %v", r)
		}
	}()

	exploitable, raw := entry.Run()
	if msg, unavailable := probe.IsUnavailable(raw); unavailable {
		return Unchecked, msg
	}
	if exploitable {
		return Vulnerable, raw
	}
	return Clear, raw
}

// RunChecks runs every registered Linux check, in order, prints
// the evidence and the summary (coloured by severity), writes a plain-text copy to
// a report file, and returns the collected results.
func RunChecks() []Result {
	out, reportPath, closeReport := setupOutput()
	defer closeReport()
	probe.DefaultOut = out

	printBanner(out, len(registry))
	fmt.Fprintln(out, "\nStarting Test Cases Execution")

	results := make([]Result, 0, len(registry))
	for _, entry := range registry {
		fmt.Fprintf(out, "\n[+] %s - %s\n", entry.ID, entry.Name)

		status, reason := runCheck(entry)
		if status == Unchecked {
			fmt.Fprintln(out, probe.Wrap("[error] could not complete: "+reason, probe.EscGrey))
		}

		results = append(results, Result{
			ID:     entry.ID,
			Ref:    entry.Ref,
			Name:   entry.Name,
			Doc:    entry.Doc,
			Stat:   status,
			Reason: reason,
		})
	}

	printSummary(out, results)
	printFindings(out, results)

	if reportPath != "" {
		// A plain notice straight to the terminal; the file is about to close.
		fmt.Fprintf(os.Stdout, "\n[i] full report written to %s\n", reportPath)
	}
	return results
}

// printSummary prints one line per check plus the totals. Each status word
// ("true"/"false"/"error") is coloured: findings by their severity, "false" green,
// "error" grey.
func printSummary(out io.Writer, results []Result) {
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "=================== Summary ===================")

	findings, errors := 0, 0
	for _, result := range results {
		line := fmt.Sprintf("%-5s  %-5s  %s", result.Stat, result.ID, result.Name)
		switch result.Stat {
		case Vulnerable:
			findings++
			line = probe.Wrap(line, probe.SevEscape(probe.MaxSeverity(result.Reason)))
		case Unchecked:
			errors++
			line = probe.Wrap(line, probe.EscGrey)
		default:
			line = probe.Wrap(line, probe.EscGreen)
		}
		fmt.Fprintln(out, line)
	}

	fmt.Fprintf(out, "Total: %d  With findings: %d  Clear: %d  Errors: %d\n",
		len(results), findings, len(results)-findings-errors, errors)
	fmt.Fprintln(out, "===============================================")
}

// printFindings repeats the evidence of the cases that had findings, with a
// pointer to the document that explains the weakness and how it is exploited. The
// finding lines keep the colour they were rendered with.
func printFindings(out io.Writer, results []Result) {
	var lines []string

	for _, result := range results {
		if result.Stat != Vulnerable || strings.TrimSpace(result.Reason) == "" {
			continue
		}
		for _, reason := range strings.Split(result.Reason, "\n") {
			lines = append(lines, fmt.Sprintf("%s %s", result.ID, strings.TrimSpace(reason)))
		}
		if result.Doc != "" {
			lines = append(lines, fmt.Sprintf("     see %s", path.Join(DocDir, result.Doc)))
		}
	}

	if len(lines) == 0 {
		return
	}

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Confirmed findings:")
	for _, line := range lines {
		fmt.Fprintln(out, "  "+line)
	}
}

// setupOutput builds the writer the whole run prints through: colour to the
// terminal (unless redirected or NO_COLOR is set), plain text to a timestamped
// report file. It returns the writer, the report path, and a close function.
func setupOutput() (io.Writer, string, func()) {
	name := fmt.Sprintf("linumerator-report-%s.log", time.Now().Format("20060102-150405"))
	file, err := os.Create(name)
	reportPath := name
	if err != nil {
		if tmp, terr := os.CreateTemp("", "linumerator-report-*.log"); terr == nil {
			file, reportPath = tmp, tmp.Name()
		} else {
			file, reportPath = nil, ""
		}
	}

	w := &teeStrip{
		term:      os.Stdout,
		colorTerm: isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "",
	}
	if file != nil {
		w.file = file
	}

	closeReport := func() {
		if file != nil {
			file.Close()
		}
	}
	return w, reportPath, closeReport
}

// teeStrip fans one stream out to the terminal and the report file. Colour escapes
// are kept for the terminal only when it is a real terminal; the file always gets
// plain text.
type teeStrip struct {
	term      io.Writer
	file      io.Writer
	colorTerm bool
}

func (w *teeStrip) Write(p []byte) (int, error) {
	if w.colorTerm {
		w.term.Write(p)
	} else {
		io.WriteString(w.term, probe.StripANSI(string(p)))
	}
	if w.file != nil {
		io.WriteString(w.file, probe.StripANSI(string(p)))
	}
	return len(p), nil
}

// isTerminal reports whether f is attached to a terminal (so colour is wanted).
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
