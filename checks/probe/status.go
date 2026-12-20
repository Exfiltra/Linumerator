package probe

import (
	"fmt"
	"strings"
)

// unavailableMarker tags a reason string that means "this case could not run its
// check", so the runner can record it as "error" instead of "false". It is an
// in-band signal that keeps the simple (exploitable bool, reason string) case
// contract - and therefore the pure, easily-tested scan(Target) functions -
// unchanged. A case returns exploitable=false alongside it: nothing was
// confirmed, but absence of a finding here is "unknown", not "safe".
const unavailableMarker = "\x00unavailable\x00"

// Unavailable is returned by a case that cannot complete its check: a required
// tool is missing, or an input it must read is unreadable. The host may be
// vulnerable; the scanner simply cannot tell, which is never a "false".
func Unavailable(format string, a ...any) (bool, string) {
	return false, unavailableMarker + fmt.Sprintf(format, a...)
}

// IsUnavailable reports whether a reason came from Unavailable, returning the
// clean message with the marker stripped.
func IsUnavailable(reason string) (string, bool) {
	if strings.HasPrefix(reason, unavailableMarker) {
		return strings.TrimPrefix(reason, unavailableMarker), true
	}
	return reason, false
}
