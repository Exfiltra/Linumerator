package sshdconfig

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe"
	"linumerator/checks/probe/probetest"
)

const secureBase = "PermitRootLogin no\nPasswordAuthentication no\n"

func TestAbsentSSHDConfigIsClean(t *testing.T) {
	env := probetest.New(t)

	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected clean host when sshd_config is absent, got hit=true:\n%s", probe.StripANSI(reason))
	}
	if _, unavail := probe.IsUnavailable(reason); unavail {
		t.Fatalf("absent sshd_config must be false (not installed), not Unavailable: %q", reason)
	}
}

func TestAbsentSSHDConfigStillReportsWritableDropInDir(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o755).
		Mkdir("/etc/ssh/sshd_config.d", 0o777)

	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit {
		t.Fatalf("expected writable /etc/ssh/sshd_config.d to be reported even without sshd_config, got false (%s)", plain)
	}
	if probe.MaxSeverity(plain) != probe.SevCritical {
		t.Fatalf("expected CRITICAL severity for writable /etc/ssh/sshd_config.d, got:\n%s", plain)
	}
	if !strings.Contains(plain, "/etc/ssh/sshd_config.d") {
		t.Fatalf("expected /etc/ssh/sshd_config.d in finding, got:\n%s", plain)
	}
}

func TestUnreadableSSHDConfigReturnsUnavailable(t *testing.T) {
	// Placing a directory at /etc/ssh/sshd_config causes Stat to succeed (it
	// exists) while reading it fails reliably regardless of whether tests run as
	// root or an unprivileged user.
	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o755).
		Mkdir("/etc/ssh/sshd_config", 0o700)

	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected hit=false on unreadable sshd_config, got true:\n%s", probe.StripANSI(reason))
	}
	msg, unavail := probe.IsUnavailable(reason)
	if !unavail {
		t.Fatalf("expected probe.Unavailable when sshd_config cannot be read, got regular false: %q", reason)
	}
	if !strings.Contains(msg, "/etc/ssh/sshd_config is not readable") {
		t.Fatalf("unexpected Unavailable message: %q", msg)
	}

	// When running as non-root, also verify a 0000 regular file triggers Unavailable.
	if os.Geteuid() != 0 {
		env2 := probetest.New(t).
			Write("/etc/ssh/sshd_config", 0o000, secureBase)
		t.Cleanup(func() { _ = os.Chmod(env2.Path("/etc/ssh/sshd_config"), 0o600) })

		hit2, reason2 := scan(env2.Target())
		if hit2 {
			t.Fatalf("expected hit=false on 0000 sshd_config, got true")
		}
		if _, ok := probe.IsUnavailable(reason2); !ok {
			t.Fatalf("expected probe.Unavailable on 0000 sshd_config, got: %q", reason2)
		}
	}
}

func TestUnreadableSSHDConfigStillReportsWritableParentDir(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o777).
		Mkdir("/etc/ssh/sshd_config", 0o700)

	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit {
		t.Fatalf("expected writable /etc/ssh to report CRITICAL even when sshd_config cannot be read, got: %q", plain)
	}
	if probe.MaxSeverity(plain) != probe.SevCritical {
		t.Fatalf("expected CRITICAL severity, got:\n%s", plain)
	}
}

func TestUnreadableIncludedDropInReturnsUnavailable(t *testing.T) {
	// A dangling symlink or symlink-to-directory matching *.conf is ignored cleanly.
	envClean := probetest.New(t).
		Mkdir("/etc/ssh/subdir", 0o755).
		Symlink("/etc/ssh/nonexistent", "/etc/ssh/sshd_config.d/00-dangling.conf").
		Symlink("/etc/ssh/subdir", "/etc/ssh/sshd_config.d/01-dirlink.conf").
		Write("/etc/ssh/sshd_config", 0o644, "Include /etc/ssh/sshd_config.d/*.conf\n"+secureBase)

	if hit, reason := scan(envClean.Target()); hit {
		t.Fatalf("expected dangling/dir symlinks to be ignored, got hit:\n%s", probe.StripANSI(reason))
	} else if _, unavail := probe.IsUnavailable(reason); unavail {
		t.Fatalf("expected clean false, not Unavailable: %q", reason)
	}

	// An existing matched entry that cannot be read as a regular file (e.g. a
	// Unix socket or 0600 file when non-root) returns Unavailable when no other
	// finding fired, rather than claiming the config is clean.
	envUnavail := probetest.New(t).
		Socket("/etc/ssh/d/1.conf", 0o600).
		Write("/etc/ssh/sshd_config", 0o644, "Include /etc/ssh/d/*.conf\n"+secureBase)

	hit, reason := scan(envUnavail.Target())
	if hit {
		t.Fatalf("expected hit=false on unreadable included drop-in, got:\n%s", probe.StripANSI(reason))
	}
	if _, unavail := probe.IsUnavailable(reason); !unavail {
		t.Fatalf("expected probe.Unavailable when included drop-in cannot be read, got: %q", reason)
	}
}

func TestSecureSSHDConfigIsClean(t *testing.T) {
	// Include PermitEmptyPasswords yes here to verify T-20 leaves it to T-17
	// without double-reporting.
	cfg := strings.Join([]string{
		"# Secure OpenSSH server config",
		"PermitRootLogin no",
		"PasswordAuthentication no",
		"PermitUserEnvironment no",
		"StrictModes yes",
		"X11Forwarding no",
		"AllowAgentForwarding no",
		"PermitEmptyPasswords yes",
	}, "\n") + "\n"

	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o755).
		Write("/etc/ssh/sshd_config", 0o600, cfg)

	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected secure sshd_config to pass cleanly, got:\n%s", probe.StripANSI(reason))
	}
	if reason != "Not exploitable" {
		t.Fatalf("expected 'Not exploitable', got %q", reason)
	}
}

func TestKeyEqualsValueSyntaxAndCaseInsensitivity(t *testing.T) {
	for _, line := range []string{
		`strictmodes=NO # inline trailing comment`,
		`STRICTMODES = "no"`,
		`StrictModes	no`,
	} {
		env := probetest.New(t).Write("/etc/ssh/sshd_config", 0o644, line+"\n")
		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || !strings.Contains(plain, "sets 'StrictModes no'") {
			t.Fatalf("%q: expected StrictModes no finding, got:\n%s", line, plain)
		}
	}
	env := probetest.New(t).Write("/etc/ssh/sshd_config", 0o644, "strictmodes=\"yes\"\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("StrictModes yes must be clean, got:\n%s", probe.StripANSI(reason))
	}
}

func TestIncludeFirstMatchWinsSecureDropInOverridesMain(t *testing.T) {
	// Include expands in place, so 00-secure.conf's StrictModes yes precedes and
	// overrides the later StrictModes no in sshd_config.
	mainCfg := "Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\nStrictModes no\n"
	env := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, mainCfg).
		Write("/etc/ssh/sshd_config.d/00-secure.conf", 0o644, "StrictModes yes\n")
	if hit, reason := scan(env.Target()); hit {
		t.Fatalf("expected earlier drop-in to win (first-match-wins), got:\n%s", probe.StripANSI(reason))
	}
}

func TestIncludeFirstMatchWinsWeakDropInOverridesMain(t *testing.T) {
	// Relative Include pattern resolves against /etc/ssh. 10-weak.conf sets
	// StrictModes no BEFORE main sshd_config sets yes, so OpenSSH honours it.
	mainCfg := "Port 22\nInclude sshd_config.d/*.conf\nStrictModes yes\n"
	env := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, mainCfg).
		Write("/etc/ssh/sshd_config.d/10-weak.conf", 0o644, "StrictModes no\n").
		Write("/etc/ssh/sshd_config.d/20-later.conf", 0o644, "StrictModes yes\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit || !strings.Contains(plain, "/etc/ssh/sshd_config.d/10-weak.conf sets 'StrictModes no'") {
		t.Fatalf("expected finding attributed to 10-weak.conf, got:\n%s", plain)
	}
}

func TestUnincludedDropInDirectoryIsIgnored(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, secureBase).
		Write("/etc/ssh/sshd_config.d/99-bad.conf", 0o644, "PermitRootLogin yes\nPermitUserEnvironment yes\nStrictModes no\n")

	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected unincluded sshd_config.d/99-bad.conf to be ignored, got:\n%s", probe.StripANSI(reason))
	}
}

func TestIncludeCycleGuardDoesNotHang(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, "Include /etc/ssh/sshd_config.d/a.conf\n"+secureBase).
		Write("/etc/ssh/sshd_config.d/a.conf", 0o644, "Include /etc/ssh/sshd_config.d/b.conf\n").
		Write("/etc/ssh/sshd_config.d/b.conf", 0o644, "Include /etc/ssh/sshd_config.d/a.conf\n")

	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected cyclic include with secure base to terminate cleanly, got:\n%s", probe.StripANSI(reason))
	}
}

func TestStrictModesNoIsMedium(t *testing.T) {
	env := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, secureBase+"StrictModes no\n")

	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit {
		t.Fatalf("expected StrictModes no to be reported")
	}
	if probe.MaxSeverity(plain) != probe.SevMedium {
		t.Fatalf("expected MEDIUM severity, got:\n%s", plain)
	}
	if !strings.Contains(plain, "sets 'StrictModes no'") {
		t.Fatalf("unexpected evidence:\n%s", plain)
	}
}

func TestMatchBlockScopingAndMatchAllReset(t *testing.T) {
	t.Run("match_block_override_is_reported_with_match_condition", func(t *testing.T) {
		cfg := "StrictModes yes\nMatch User deploy\n    StrictModes no\n    StrictModes yes\n"
		env := probetest.New(t).Write("/etc/ssh/sshd_config", 0o644, cfg)
		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || probe.MaxSeverity(plain) != probe.SevMedium ||
			!strings.Contains(plain, "sets 'StrictModes no' inside 'Match User deploy'") {
			t.Fatalf("expected MEDIUM Match-scoped StrictModes finding, got:\n%s", plain)
		}
		if strings.Count(plain, "StrictModes no") != 1 {
			t.Fatalf("expected exactly one finding, got:\n%s", plain)
		}
	})

	t.Run("match_block_yes_does_not_hide_global_no", func(t *testing.T) {
		cfg := "StrictModes no\nMatch Address 127.0.0.1\n    StrictModes yes\n"
		env := probetest.New(t).Write("/etc/ssh/sshd_config", 0o644, cfg)
		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || !strings.Contains(plain, "/etc/ssh/sshd_config sets 'StrictModes no'") {
			t.Fatalf("expected global StrictModes no finding, got:\n%s", plain)
		}
		if strings.Contains(plain, "inside 'Match") {
			t.Fatalf("Match StrictModes yes must not be reported, got:\n%s", plain)
		}
	})

	t.Run("match_all_resets_to_global_and_dropin_match_does_not_leak", func(t *testing.T) {
		// The drop-in's Match must end at the end of the included file, and
		// "Match all" returns to global scope, so the final StrictModes yes is a
		// global line; the Match-scoped "no" lines are reported only as scoped.
		dropIn := "Match Address 10.0.0.0/8\n    StrictModes yes\n"
		mainCfg := strings.Join([]string{
			"Include /etc/ssh/sshd_config.d/*.conf",
			"StrictModes yes",
			"Match User bob",
			"    X11Forwarding no",
			"Match all",
			"StrictModes no",
		}, "\n") + "\n"
		env := probetest.New(t).
			Write("/etc/ssh/sshd_config", 0o644, mainCfg).
			Write("/etc/ssh/sshd_config.d/05-internal.conf", 0o644, dropIn)
		if hit, reason := scan(env.Target()); hit {
			t.Fatalf("expected global StrictModes yes (first match) after the drop-in Match ended, got:\n%s", probe.StripANSI(reason))
		}
	})
}

func TestRemoteLoginPolicyNotReported(t *testing.T) {
	// Every removed directive at its weakest value, globally and inside a Match
	// block, with root keys present. None of these gives a local user a path.
	cfg := strings.Join([]string{
		"PermitRootLogin yes",
		"PasswordAuthentication yes",
		"PermitUserEnvironment yes",
		"X11Forwarding yes",
		"AllowAgentForwarding yes",
		"Match User deploy",
		"    PermitRootLogin prohibit-password",
		"    PasswordAuthentication yes",
		"    PermitUserEnvironment yes",
		"    X11Forwarding yes",
		"    AllowAgentForwarding yes",
	}, "\n") + "\n"
	for _, body := range []string{cfg, "Port 22\n"} { // explicit and all-defaults
		env := probetest.New(t).
			Write("/etc/ssh/sshd_config", 0o644, body).
			Write("/root/.ssh/authorized_keys", 0o600, "ssh-ed25519 AAAAC3Nza root@host\n")
		if hit, reason := scan(env.Target()); hit {
			t.Fatalf("remote-login policy must not be reported, got:\n%s", probe.StripANSI(reason))
		}
	}
}

func TestWritableSSHDConfigAndDropInsAreCritical(t *testing.T) {
	t.Run("world_writable_sshd_config", func(t *testing.T) {
		env := probetest.New(t).
			Write("/etc/ssh/sshd_config", 0o666, secureBase)

		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || probe.MaxSeverity(plain) != probe.SevCritical {
			t.Fatalf("expected CRITICAL finding for 0666 sshd_config, got hit=%v:\n%s", hit, plain)
		}
		if !strings.Contains(plain, "any user on the system -> root") {
			t.Fatalf("expected escalation to root in finding:\n%s", plain)
		}
	})

	t.Run("world_writable_included_dropin_dir_suppresses_duplicate_replaceable", func(t *testing.T) {
		env := probetest.New(t).
			Mkdir("/etc/ssh", 0o755).
			Mkdir("/etc/ssh/sshd_config.d", 0o777).
			Write("/etc/ssh/sshd_config", 0o600, "Include /etc/ssh/sshd_config.d/*.conf\n"+secureBase).
			Write("/etc/ssh/sshd_config.d/10-base.conf", 0o644, "# read-only drop-in inside writable dir\n")

		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || probe.MaxSeverity(plain) != probe.SevCritical {
			t.Fatalf("expected CRITICAL finding for 0777 sshd_config.d, got hit=%v:\n%s", hit, plain)
		}
		if !strings.Contains(plain, "/etc/ssh/sshd_config.d is writable by any user on the system") {
			t.Fatalf("expected writable sshd_config.d finding, got:\n%s", plain)
		}
		if strings.Contains(plain, "10-base.conf sits in directory") {
			t.Fatalf("expected duplicate ReplaceableFor on 10-base.conf to be suppressed when sshd_config.d is already reported:\n%s", plain)
		}
	})

	t.Run("world_writable_included_dropin_file", func(t *testing.T) {
		env := probetest.New(t).
			Mkdir("/etc/ssh", 0o755).
			Mkdir("/etc/ssh/sshd_config.d", 0o755).
			Write("/etc/ssh/sshd_config", 0o600, "Include /etc/ssh/sshd_config.d/*.conf\n"+secureBase).
			Write("/etc/ssh/sshd_config.d/50-cloud-init.conf", 0o666, "PasswordAuthentication no\n")

		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || probe.MaxSeverity(plain) != probe.SevCritical {
			t.Fatalf("expected CRITICAL finding for 0666 included drop-in, got hit=%v:\n%s", hit, plain)
		}
		if !strings.Contains(plain, "/etc/ssh/sshd_config.d/50-cloud-init.conf is writable by any user on the system") {
			t.Fatalf("expected writable drop-in finding, got:\n%s", plain)
		}
	})

	t.Run("non_root_owned_sshd_config", func(t *testing.T) {
		env := probetest.New(t).
			WithUsers(map[string]int{"alice": 1000}).
			WithGroups(map[string]int{"alice": 1000}).
			WriteOwned("/etc/ssh/sshd_config", 0o600, 1000, 1000, secureBase)

		hit, reason := scan(env.Target())
		plain := probe.StripANSI(reason)
		if !hit || probe.MaxSeverity(plain) != probe.SevCritical {
			t.Fatalf("expected CRITICAL finding when alice owns sshd_config, got hit=%v:\n%s", hit, plain)
		}
		if !strings.Contains(plain, "is owned by alice") || !strings.Contains(plain, "its owner alice -> root") {
			t.Fatalf("expected owner escalation finding for alice, got:\n%s", plain)
		}
	})
}

// Regression (VM-verified on CentOS Stream 10, 2026-12-21): with sshd_config
// 0600 root:root, a non-root scan returned "error" and hid a world-writable
// /etc/ssh/sshd_config.d/*.conf drop-in. A read failure on sshd_config is
// simulated here by making it a directory (the tests run as root).
func TestUnreadableSSHDConfigStillReportsWritableDropInFile(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o755).
		Mkdir("/etc/ssh/sshd_config", 0o700).
		Mkdir("/etc/ssh/sshd_config.d", 0o755).
		Write("/etc/ssh/sshd_config.d/50-redhat.conf", 0o644, "X11Forwarding yes\n").
		Write("/etc/ssh/sshd_config.d/zz-local.conf", 0o666, "# local\n").
		Write("/etc/ssh/sshd_config.d/README", 0o666, "not a .conf: never included\n")

	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit || probe.MaxSeverity(plain) != probe.SevCritical {
		t.Fatalf("expected CRITICAL for world-writable drop-in behind unreadable sshd_config, got hit=%v:\n%s", hit, plain)
	}
	if !strings.Contains(plain, "zz-local.conf is writable by any user on the system") ||
		!strings.Contains(plain, "not confirmed") {
		t.Fatalf("expected writable drop-in finding with unconfirmed-Include note:\n%s", plain)
	}
	if strings.Contains(plain, "50-redhat.conf") || strings.Contains(plain, "README") {
		t.Fatalf("read-only drop-ins and non-.conf files must not be reported:\n%s", plain)
	}
}

func TestUnreadableSSHDConfigWithSafeDropInsStaysUnavailable(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o755).
		Mkdir("/etc/ssh/sshd_config", 0o700).
		Mkdir("/etc/ssh/sshd_config.d", 0o755).
		Write("/etc/ssh/sshd_config.d/50-redhat.conf", 0o644, "X11Forwarding yes\n")

	hit, reason := scan(env.Target())
	if hit {
		t.Fatalf("expected no finding, got:\n%s", probe.StripANSI(reason))
	}
	if _, ok := probe.IsUnavailable(reason); !ok {
		t.Fatalf("unreadable sshd_config with no writable path must stay error, not false: %q", reason)
	}
}

func TestStrictModesConfirmAndWritableEtcSshExploit(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/etc/ssh", 0o777).
		Write("/etc/ssh/sshd_config", 0o600, "StrictModes no\n")
	hit, reason := scan(env.Target())
	plain := probe.StripANSI(reason)
	if !hit {
		t.Fatalf("expected findings, got clean")
	}
	if !strings.Contains(plain, "2>/dev/null || {") {
		t.Errorf("writable /etc/ssh exploit must guard cp against 0600 sshd_config:\n%s", plain)
	}
	if !strings.Contains(plain, "grep -nEi '^[[:space:]]*StrictModes' '/etc/ssh/sshd_config'") {
		t.Errorf("StrictModes finding must use grep confirm rather than namei -l:\n%s", plain)
	}
}
