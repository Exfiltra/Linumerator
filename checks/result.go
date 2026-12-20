package checks

// Status is the verdict of one check, printed verbatim: "true" when the
// weakness is present, "false" when it is not, "error" when the case could not
// tell.
type Status string

const (
	// Clear ("false") means the case looked for the weakness and did not find it.
	Clear Status = "false"
	// Vulnerable ("true") means at least one finding is present and exploitable.
	Vulnerable Status = "true"
	// Unchecked ("error") means the case could not complete its check: a required
	// tool was missing, an input could not be read, or it panicked. It is never a
	// "false" - the host may well be vulnerable, the scanner just could not tell.
	Unchecked Status = "error"
)

// DocDir is where the per-check documents live, relative to the module root.
const DocDir = "docs"

// Result is the outcome of one check run.
type Result struct {
	ID     string // "T-09"
	Ref    string // MITRE ATT&CK technique, may be empty
	Name   string // human readable check name
	Doc    string // document basename inside DocDir, empty while documentation is pending
	Stat   Status
	Reason string // what was found, or why nothing was
}
