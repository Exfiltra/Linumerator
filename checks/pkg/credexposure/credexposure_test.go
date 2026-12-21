package credexposure

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// buildFakeOpenSSHKey builds a syntactically valid OpenSSH v1 key header with
// the requested cipher ("none" for unencrypted, "aes256-ctr" for encrypted).
func buildFakeOpenSSHKey(cipher string) string {
	var raw []byte
	raw = append(raw, []byte("openssh-key-v1\x00")...)
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(cipher)))
	raw = append(raw, lenBuf...)
	raw = append(raw, []byte(cipher)...)
	raw = append(raw, make([]byte, 32)...) // padding bytes
	b64 := base64.StdEncoding.EncodeToString(raw)
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + b64 + "\n-----END OPENSSH PRIVATE KEY-----\n"
}

func TestCleanHostIsClear(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"alice": 1000}).
		Mkdir("/root", 0o700).
		Mkdir("/home/alice", 0o750).
		// Normal commands + bare "mysql -u root -p" (interactive prompt, no inline secret)
		Write("/home/alice/.bash_history", 0o600, "ls -la\nmysql -u root -p\nmysql -u root -p -h 127.0.0.1\ngit status\n").
		// Standard 0600 host SSH private key + 0644 public key
		Write("/etc/ssh/ssh_host_ed25519_key", 0o600, buildFakeOpenSSHKey("none")).
		Write("/etc/ssh/ssh_host_ed25519_key.pub", 0o644, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI root@host\n").
		Write("/etc/ssh/sshd_config", 0o644, "#PermitEmptyPasswords yes\nPermitEmptyPasswords no\n").
		// Safe fstab referencing external 0600 credentials file
		Write("/etc/fstab", 0o644, "//nas/data /mnt/nas cifs credentials=/etc/samba/creds 0 0\n").
		// Safe Docker config using credsStore (no inline base64 auth token)
		Write("/home/alice/.docker/config.json", 0o644, `{"credsStore":"secretservice","auths":{}}`).
		// Template .env.example should never fire
		Write("/var/www/app/.env.example", 0o644, "DB_PASSWORD=SuperRealLookingButTemplate123!\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("clean host must be clear, got: %s", reason)
	}
}

func TestWorldReadableBashHistorySecretIsHighAndRedacted(t *testing.T) {
	const rawSecret = "UltraS3cretMysqlPw99"
	env := probetest.New(t).
		WithUsers(map[string]int{"alice": 1000}).
		Mkdir("/home/alice", 0o755).
		WriteOwned("/home/alice/.bash_history", 0o644, 1000, 1000, "cd /var/www\nmysql -u dbadmin -p"+rawSecret+" prod\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("expected world-readable .bash_history with mysql -pSecret to be flagged")
	}
	if !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "any user on the system") {
		t.Errorf("expected HIGH world-readable finding: %s", reason)
	}
	if !strings.Contains(reason, rawSecret) {
		t.Fatalf("secret MUST be shown in clear text, got: %s", reason)
	}
	if strings.Contains(reason, "<REDACTED>") {
		t.Errorf("no <REDACTED> marker expected in cleartext mode: %s", reason)
	}
}

func TestHistoryInside0700HomeIsMediumNotWorldReadable(t *testing.T) {
	// Even if .bash_history is 0644, a 0700 parent directory blocks other users
	// from traversing to it — so it must be graded MEDIUM (foothold hygiene),
	// never falsely reported as readable by any user on the system.
	env := probetest.New(t).
		Mkdir("/root", 0o700).
		Write("/root/.bash_history", 0o644, "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYz999\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("expected cleartext AWS key in root history to be reported for defender hygiene")
	}
	if !strings.Contains(reason, "severity: MEDIUM") {
		t.Errorf("0700 parent dir must cap history finding at MEDIUM: %s", reason)
	}
	if strings.Contains(reason, "any user on the system") {
		t.Errorf("must not claim world readability through 0700 /root: %s", reason)
	}
	if !strings.Contains(reason, "wJalrXUtnFEMI") {
		t.Fatalf("AWS secret key should be shown in clear text: %s", reason)
	}
}

func TestZshAndMysqlHistoryFormats(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"alice": 1000}).
		Mkdir("/home/alice", 0o755).
		WriteOwned("/home/alice/.zsh_history", 0o644, 1000, 1000, ": 1702680000:0;curl -u deploy:ZshP@ss88 https://registry.local/v2/\n").
		WriteOwned("/home/alice/.mysql_history", 0o600, 1000, 1000, `ALTER\040USER\040'svc'\040IDENTIFIED\040BY\040'MySqlHist77!';`+"\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("expected zsh and mysql history secrets to be detected")
	}
	if !strings.Contains(reason, ".zsh_history") || !strings.Contains(reason, ".mysql_history") {
		t.Errorf("both history files should be reported: %s", reason)
	}
	if !strings.Contains(reason, "ZshP@ss88") || !strings.Contains(reason, "MySqlHist77!") {
		t.Fatalf("history secrets should be shown in clear text: %s", reason)
	}
}

func TestSudoStdinPipeInExposedHistoryIsCritical(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"alice": 1000}).
		Mkdir("/home/alice", 0o755).
		WriteOwned("/home/alice/.bash_history", 0o644, 1000, 1000, "echo 'MySudoPass42!' | sudo -S systemctl restart nginx\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") {
		t.Fatalf("exposed sudo -S password should be CRITICAL: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "MySudoPass42!") {
		t.Fatalf("sudo password should be shown in clear text: %s", reason)
	}
}

func TestPlaceholdersAndVariableRefsIgnored(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/root", 0o755).
		Write("/root/.bash_history", 0o644, strings.Join([]string{
			"export API_KEY=changeme",
			"export DB_PASSWORD=$SECRET_FROM_VAULT",
			"export GITHUB_TOKEN=<your_token_here>",
			"export AUTH_TOKEN=xxxxxxxx",
		}, "\n")+"\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("placeholder values must not fire: %s", reason)
	}
}

func TestExposedUnencryptedVsEncryptedSSHKeys(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"alice": 1000, "bob": 1001}).
		Mkdir("/home/alice/.ssh", 0o755).
		Mkdir("/home/bob/.ssh", 0o755).
		WriteOwned("/home/alice/.ssh/id_ed25519", 0o644, 1000, 1000, buildFakeOpenSSHKey("none")).
		WriteOwned("/home/bob/.ssh/id_ed25519", 0o644, 1001, 1001, buildFakeOpenSSHKey("aes256-ctr"))

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("expected exposed SSH private keys to be reported")
	}
	if !strings.Contains(reason, "/home/alice/.ssh/id_ed25519 unencrypted private key") || !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("unencrypted user key should be HIGH: %s", reason)
	}
	if !strings.Contains(reason, "/home/bob/.ssh/id_ed25519 passphrase-encrypted private key") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Errorf("encrypted user key should be MEDIUM: %s", reason)
	}
}

func TestStrayKeyUsesUserEnumerationAndIsNotRoot(t *testing.T) {
	// A world-readable unencrypted key under /opt is root-OWNED, but we do not know
	// which account it authenticates as. The finding must NOT claim root; it must be
	// HIGH (not CRITICAL) and ship the user-enumeration verification command.
	env := probetest.New(t).
		WithUsers(map[string]int{"deploy": 1001}).
		Mkdir("/opt", 0o755).
		Mkdir("/opt/app", 0o755).
		Write("/opt/app/id_ed25519", 0o644, buildFakeOpenSSHKey("none"))

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/opt/app/id_ed25519 unencrypted private key") {
		t.Fatalf("stray exposed key should be reported: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "severity: HIGH") {
		t.Errorf("stray key identity is unknown, grade HIGH not CRITICAL: %s", reason)
	}
	if strings.Contains(reason, "/opt/app/id_ed25519 unencrypted private key is readable by any user on the system (0644 root:root) -> authenticate directly") {
		t.Errorf("stray key must not use the targeted root-attributed wording: %s", reason)
	}
	if !strings.Contains(reason, "the account it authenticates as is unknown") ||
		!strings.Contains(reason, "key authenticates as $u") ||
		!strings.Contains(reason, "/etc/passwd") {
		t.Errorf("stray key finding must ship the user-enumeration verification command: %s", reason)
	}
}

func TestKeyInside0700HomeNotReported(t *testing.T) {
	env := probetest.New(t).
		Mkdir("/root", 0o700).
		Mkdir("/root/.ssh", 0o755).
		Write("/root/.ssh/id_rsa", 0o644, buildFakeOpenSSHKey("none"))

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0644 key inside 0700 /root is unreachable by others and must stay clean: %s", reason)
	}
}

func TestWritableAuthorizedKeysIsCriticalForRoot(t *testing.T) {
	// /root and /root/.ssh are searchable (0711), so any user can reach the file.
	env := probetest.New(t).
		Mkdir("/root", 0o711).
		Mkdir("/root/.ssh", 0o711).
		Write("/root/.ssh/authorized_keys", 0o666, "ssh-ed25519 AAAAC3... admin\n")

	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "-> root") {
		t.Fatalf("world-writable root authorized_keys must be CRITICAL: %v %s", ex, reason)
	}
}

func TestWritableAuthorizedKeysInPrivateDirNotReported(t *testing.T) {
	// A 0666 file inside a 0700 root directory cannot be opened by anyone else
	// (kernel-verified on Ubuntu 16.04 and CentOS Stream 10).
	env := probetest.New(t).
		Mkdir("/root", 0o700).
		Mkdir("/root/.ssh", 0o700).
		Write("/root/.ssh/authorized_keys", 0o666, "ssh-ed25519 AAAAC3... admin\n")

	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0666 authorized_keys behind 0700 /root is unreachable and must stay clean: %s", reason)
	}
}

func TestSSHDConfigPermitEmptyPasswords(t *testing.T) {
	// #11: a config/hardening finding, not a confirmed hole - a low-privilege scan
	// cannot read /etc/shadow to prove a login-capable empty-password account exists.
	// So it must fire at MEDIUM, not CRITICAL.
	env := probetest.New(t).Write("/etc/ssh/sshd_config", 0o644, "Port 22\nPermitEmptyPasswords yes\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "PermitEmptyPasswords yes") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("PermitEmptyPasswords yes must be MEDIUM (config finding): %v %s", ex, reason)
	}
}

func TestSSHDConfigDropInRequiresInclude(t *testing.T) {
	// A PermitEmptyPasswords in sshd_config.d is only effective if an Include pulls
	// it in. Without Include (e.g. OpenSSH < 7.3 on Ubuntu 16.04) sshd ignores the
	// directory, so the scanner must not report it.
	noInclude := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, "Port 22\n").
		Write("/etc/ssh/sshd_config.d/10-x.conf", 0o644, "PermitEmptyPasswords yes\n")
	if ex, reason := scan(noInclude.Target()); ex && strings.Contains(reason, "PermitEmptyPasswords") {
		t.Fatalf("drop-in without Include must NOT be flagged: %s", reason)
	}

	// With the Include directive present, the drop-in is live and must be flagged.
	withInclude := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n").
		Write("/etc/ssh/sshd_config.d/10-x.conf", 0o644, "PermitEmptyPasswords yes\n")
	ex, reason := scan(withInclude.Target())
	if !ex || !strings.Contains(reason, "PermitEmptyPasswords yes") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("Included drop-in with PermitEmptyPasswords yes must be MEDIUM: %v %s", ex, reason)
	}

	// Main-file "no" before the Include wins (first-match-wins): drop-in "yes" ignored.
	overridden := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, "PermitEmptyPasswords no\nInclude /etc/ssh/sshd_config.d/*.conf\n").
		Write("/etc/ssh/sshd_config.d/10-x.conf", 0o644, "PermitEmptyPasswords yes\n")
	if ex, reason := scan(overridden.Target()); ex && strings.Contains(reason, "PermitEmptyPasswords") {
		t.Fatalf("earlier 'no' in main file must win over a later Included 'yes': %s", reason)
	}
}

func TestFstabAndCredentialStores(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"alice": 1000}).
		Mkdir("/home/alice", 0o755).
		Write("/etc/fstab", 0o644, "//10.0.0.5/backups /mnt/bk cifs username=backup,password=CifsSecret88! 0 0\n").
		WriteOwned("/home/alice/.netrc", 0o644, 1000, 1000, "machine git.internal login alice password NetrcSecret77!\n").
		WriteOwned("/home/alice/.pgpass", 0o644, 1000, 1000, "db.internal:5432:prod:alice:PgSecret66!\n")

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("expected fstab, .netrc, and .pgpass findings")
	}
	for _, want := range []string{"/etc/fstab", ".netrc", ".pgpass"} {
		if !strings.Contains(reason, want) {
			t.Errorf("missing expected finding for %s in:\n%s", want, reason)
		}
	}
	for _, secret := range []string{"CifsSecret88!", "NetrcSecret77!", "PgSecret66!"} {
		if !strings.Contains(reason, secret) {
			t.Fatalf("secret %q should be shown in clear text in:\n%s", secret, reason)
		}
	}
}

func TestSystemdInlineEnvironmentAndAppSecrets(t *testing.T) {
	env := probetest.New(t).
		// Safe unit: PASSWORD_FILE is a path, not a password value
		Write("/etc/systemd/system/safe.service", 0o644, "[Service]\nEnvironment=\"DB_PASSWORD_FILE=/run/secrets/db\"\nExecStart=/usr/bin/app\n").
		// Vulnerable unit: literal DB_PASSWORD in world-readable 0644 unit
		Write("/etc/systemd/system/leaky.service", 0o644, "[Service]\nEnvironment=\"APP_ENV=prod\" \"DB_PASSWORD=SystemdSecret55!\"\nExecStart=/usr/bin/app\n").
		// World-readable .env and terraform.tfstate
		Write("/var/www/shop/.env", 0o644, "PORT=8080\nSTRIPE_SECRET_KEY=sk_live_RealStripeKey123456789\n").
		Write("/opt/iac/terraform.tfstate", 0o644, `{"version":4,"resources":[{"instances":[{"attributes":{"master_password":"TfStateDbPassword44!"}}]}]}`)

	ex, reason := scan(env.Target())
	if !ex {
		t.Fatal("expected systemd Environment=, .env, and terraform.tfstate findings")
	}
	if strings.Contains(reason, "safe.service") {
		t.Errorf("DB_PASSWORD_FILE must not trigger a false positive: %s", reason)
	}
	for _, want := range []string{"leaky.service", "/var/www/shop/.env", "/opt/iac/terraform.tfstate"} {
		if !strings.Contains(reason, want) {
			t.Errorf("missing finding for %s in:\n%s", want, reason)
		}
	}
	for _, secret := range []string{"SystemdSecret55!", "RealStripeKey123456789", "TfStateDbPassword44!"} {
		if !strings.Contains(reason, secret) {
			t.Fatalf("secret %q should be shown in clear text in:\n%s", secret, reason)
		}
	}
}

func TestHostKeyWithEmptyGroupIsNotFlagged(t *testing.T) {
	// #10: RHEL/CentOS host keys ship 0640 root:ssh_keys; ssh_keys is empty on a
	// stock install, so no non-root user can read the key - it must not fire.
	env := probetest.New(t).
		WithGroups(map[string]int{"ssh_keys": 950}).
		Write("/etc/ssh/sshd_config", 0o644, "PermitEmptyPasswords no\n")
	env.WriteOwned("/etc/ssh/ssh_host_rsa_key", 0o640, 0, 950, buildFakeOpenSSHKey("none"))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("host key owned by empty ssh_keys group must not fire, got: %s", reason)
	}
}

func TestExposedHostKeyIsImpersonationNotRootLogin(t *testing.T) {
	// #10: a world-readable host key IS a finding, but it is server impersonation /
	// MITM, not a root login: no root-login command, no "gains root by login".
	env := probetest.New(t).
		Write("/etc/ssh/sshd_config", 0o644, "PermitEmptyPasswords no\n").
		Write("/etc/ssh/ssh_host_rsa_key", 0o644, buildFakeOpenSSHKey("none"))
	ex, reason := scan(env.Target())
	if !ex {
		t.Fatalf("world-readable host key must fire, got clean")
	}
	for _, want := range []string{"host", "impersonate"} {
		if !strings.Contains(strings.ToLower(reason), want) {
			t.Errorf("host-key finding missing %q, got: %s", want, reason)
		}
	}
	if strings.Contains(reason, "root@localhost") {
		t.Errorf("host-key finding must not suggest a root login, got: %s", reason)
	}
}

func TestHostKeyReadableByRealGroupMemberFires(t *testing.T) {
	// If the owning group actually has a non-root member (here svc via primary GID),
	// the host key IS exposed and must fire - membership-awareness only suppresses
	// genuinely empty groups.
	env := probetest.New(t).
		WithUsers(map[string]int{"svc": 108}).
		WithGroups(map[string]int{"keyreaders": 108}).
		Write("/etc/ssh/sshd_config", 0o644, "PermitEmptyPasswords no\n")
	env.WriteOwned("/etc/ssh/ssh_host_rsa_key", 0o640, 0, 108, buildFakeOpenSSHKey("none"))
	if ex, _ := scan(env.Target()); !ex {
		t.Fatalf("host key readable by a real group member must fire")
	}
}
