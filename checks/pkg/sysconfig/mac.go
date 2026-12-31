package sysconfig

import (
	"strings"

	"linumerator/checks/probe"
)

const (
	selinuxEnforcePath   = "/sys/fs/selinux/enforce"
	selinuxConfigPath    = "/etc/selinux/config"
	apparmorEnabledPath  = "/sys/module/apparmor/parameters/enabled"
	apparmorProfilesPath = "/sys/kernel/security/apparmor/profiles"
	securityFSPath       = "/sys/kernel/security"
)

// checkMACPosture reports whether neither SELinux nor AppArmor is enforcing. The
// second return reports whether the MAC state could be inspected at all.
func checkMACPosture(t probe.Target) ([]probe.Finding, bool) {
	macInspectable := len(t.Entries("/sys")) > 0

	selinuxState := ""
	selinuxSource := ""
	if raw, err := t.Read(selinuxEnforcePath); err == nil {
		macInspectable = true
		selinuxSource = selinuxEnforcePath
		switch strings.TrimSpace(raw) {
		case "1":
			selinuxState = "enforcing"
		case "0":
			selinuxState = "permissive"
		}
	} else if cfg, err := t.Read(selinuxConfigPath); err == nil {
		macInspectable = true
		selinuxSource = selinuxConfigPath
		selinuxState = parseSELinuxConfig(cfg)
	}

	apparmorActive := false
	apparmorEmptyProfiles := false
	if raw, err := t.Read(apparmorEnabledPath); err == nil {
		macInspectable = true
		if strings.EqualFold(strings.TrimSpace(raw), "Y") {
			if profiles, profErr := t.Read(apparmorProfilesPath); profErr == nil {
				if strings.TrimSpace(profiles) == "" {
					apparmorEmptyProfiles = true
				} else {
					apparmorActive = true
				}
			} else {
				// /sys/kernel/security/apparmor/profiles is 0440 root:root on
				// standard distributions; an unprivileged caller seeing enabled=Y
				// treats AppArmor as active without false-flagging.
				apparmorActive = true
			}
		}
	}

	if selinuxState == "enforcing" || apparmorActive {
		return nil, macInspectable
	}
	if !macInspectable {
		return nil, false
	}

	if selinuxState == "permissive" {
		evidence := "is 0 (SELinux is in permissive mode, logging denials without blocking them)"
		if selinuxSource == selinuxConfigPath {
			evidence = "sets SELINUX=permissive (SELinux logs denials without blocking them)"
		}
		return []probe.Finding{postureFinding(
			selinuxSource,
			evidence,
			"SELinux logs policy violations without enforcing confinement on compromised services or root processes",
			"getenforce   # fix: setenforce 1 && sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
			probe.SevMedium,
		)}, true
	}

	if apparmorEmptyProfiles {
		return []probe.Finding{postureFinding(
			apparmorProfilesPath,
			"AppArmor is enabled in the kernel, but zero profiles are loaded",
			"compromised daemons and root processes run unconfined because no AppArmor profiles are loaded",
			"aa-status   # fix: systemctl enable --now apparmor && aa-enforce /etc/apparmor.d/*",
			probe.SevMedium,
		)}, true
	}

	f := postureFinding(
		securityFSPath,
		"neither SELinux nor AppArmor is enforcing",
		"compromised daemons and root processes run unconfined by Mandatory Access Control",
		"aa-status || sestatus   # fix: enable AppArmor or SELinux in enforcing mode",
		probe.SevMedium,
	)
	f.Confirm = "{ getenforce 2>/dev/null || true; }; { grep -H . /sys/module/apparmor/parameters/enabled 2>/dev/null || echo 'AppArmor not enabled'; }"
	return []probe.Finding{f}, true
}

func parseSELinuxConfig(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(stripInlineComment(line))
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "SELINUX" {
			continue
		}
		val = strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`))
		switch val {
		case "enforcing", "permissive", "disabled":
			return val
		}
	}
	return ""
}
