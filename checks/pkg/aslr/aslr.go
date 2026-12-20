// Package aslr implements check T-14: whether address-space layout
// randomisation is disabled, which makes memory-corruption exploits far easier.
//
// This replaces a version that shelled out to "sysctl ... | awk", which returned
// awk's exit status and reported "Unknown" (and Pass) whenever sysctl was not on
// the caller's PATH. The value is read straight from procfs instead.
package aslr

import (
	"strings"

	"linumerator/checks/probe"
)

const knob = "/proc/sys/kernel/randomize_va_space"

// Check reports whether ASLR is disabled.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	value, err := t.Read(knob)
	if err != nil {
		return probe.Unavailable("%s is unreadable, cannot determine ASLR state", knob)
	}
	switch strings.TrimSpace(value) {
	case "0":
		return true, knob + " is 0: ASLR is disabled -> exploitation is far easier (set it to 2)"
	case "1":
		return false, knob + " is 1: ASLR covers shared libraries only (2 is stronger)"
	case "2":
		return false, "ASLR is fully enabled"
	default:
		return probe.Unavailable("unexpected ASLR value %q at %s", strings.TrimSpace(value), knob)
	}
}
