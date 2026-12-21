package sysconfig

import (
	"fmt"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

const loginDefsPath = "/etc/login.defs"

// checkLoginDefs reports a default UMASK that leaves new files world-writable.
// The second return reports whether /etc/login.defs could be read.
func checkLoginDefs(t probe.Target) ([]probe.Finding, bool) {
	raw, err := t.Read(loginDefsPath)
	if err != nil {
		return nil, false
	}

	defs := parseLoginDefs(raw)
	var findings []probe.Finding

	if umaskStr, ok := defs["UMASK"]; ok {
		cleaned := strings.TrimPrefix(strings.TrimPrefix(umaskStr, "0o"), "0O")
		// Only a mask that leaves the world-write bit open is reported; the stock
		// 022 (new files readable by others) is the distribution default.
		if val, err := strconv.ParseUint(cleaned, 8, 32); err == nil && val&0o002 == 0 {
			findings = append(findings, postureFinding(
				loginDefsPath,
				fmt.Sprintf("sets UMASK %s (leaves world-write bit unmasked; expected: 022 or stricter)", umaskStr),
				"newly created files and home directories default to world-writable, allowing modification by any local user",
				"grep -E '^[[:space:]]*UMASK' /etc/login.defs   # fix: set UMASK 022 (or 027) in /etc/login.defs",
				probe.SevHigh,
			))
		}
	}

	return findings, true
}

func parseLoginDefs(body string) map[string]string {
	defs := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(stripInlineComment(line))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		defs[fields[0]] = strings.Trim(fields[1], `"'`)
	}
	return defs
}
