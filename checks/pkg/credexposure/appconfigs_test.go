package credexposure

import (
	"encoding/base64"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func acEnv(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001, "www-data": 33}).
		WithGroups(map[string]int{"root": 0, "bob": 1001, "www-data": 33})
}

// --- A. web/CMS/app configs ---

func TestWpConfigDbPasswordWorldReadable(t *testing.T) {
	env := acEnv(t).Write("/var/www/html/wp-config.php", 0o644,
		"<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'Sup3rSecretPw');\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "Sup3rSecretPw") || !strings.Contains(reason, "any user on the system") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("world-readable wp-config DB_PASSWORD must be HIGH: %v %q", ex, reason)
	}
}

func TestWpConfig0600Quiet(t *testing.T) {
	env := acEnv(t).Write("/var/www/html/wp-config.php", 0o600,
		"<?php\ndefine('DB_PASSWORD', 'Sup3rSecretPw');\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 wp-config must be quiet: %s", reason)
	}
}

func TestWpConfigPlaceholderQuiet(t *testing.T) {
	env := acEnv(t).Write("/var/www/html/wp-config.php", 0o644,
		"<?php\ndefine('DB_PASSWORD', 'password_here');\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("placeholder DB_PASSWORD must be quiet: %s", reason)
	}
}

func TestConfigPhpArrayPassword(t *testing.T) {
	env := acEnv(t).Write("/var/www/config.php", 0o644,
		"<?php\n$cfg = array('host' => 'db', 'user' => 'root', 'password' => 'r00tDBpw');\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "r00tDBpw") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("config.php array password must be HIGH: %v %q", ex, reason)
	}
}

func TestConfigurationPhpJoomla(t *testing.T) {
	env := acEnv(t).Write("/var/www/configuration.php", 0o644,
		"<?php\nclass JConfig {\n public $user = 'joomla';\n public $password = 'J00mlaPw';\n}\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "J00mlaPw") {
		t.Fatalf("Joomla configuration.php password must be reported: %v %q", ex, reason)
	}
}

func TestSettingsPyDjango(t *testing.T) {
	env := acEnv(t).Write("/srv/app/settings.py", 0o644,
		"DATABASES = {\n 'default': {\n  'ENGINE': 'django.db.backends.postgresql',\n  'USER': 'app',\n  'PASSWORD': 'djAngoPw',\n }\n}\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "djAngoPw") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("Django settings.py PASSWORD must be HIGH: %v %q", ex, reason)
	}
}

func TestDatabaseYmlRails(t *testing.T) {
	env := acEnv(t).Write("/var/www/app/config/database.yml", 0o644,
		"production:\n  adapter: mysql2\n  username: app\n  password: railsSecret\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "railsSecret") {
		t.Fatalf("Rails database.yml password must be reported: %v %q", ex, reason)
	}
}

func TestApplicationProperties(t *testing.T) {
	env := acEnv(t).Write("/opt/svc/application.properties", 0o644,
		"server.port=8080\nspring.datasource.username=app\nspring.datasource.password=SpringPw1\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "SpringPw1") {
		t.Fatalf("Spring application.properties password must be reported: %v %q", ex, reason)
	}
}

func TestConfigJsonNode(t *testing.T) {
	env := acEnv(t).Write("/opt/node/config.json", 0o644,
		`{"db":{"host":"localhost","user":"node","password":"NodeDbPw"}}`)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "NodeDbPw") {
		t.Fatalf("Node config.json password must be reported: %v %q", ex, reason)
	}
}

func TestGitlabRb(t *testing.T) {
	env := acEnv(t).Write("/opt/backup/gitlab.rb", 0o644,
		"external_url 'http://gitlab'\ngitlab_rails['smtp_password'] = 'SmtpPw123'\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "SmtpPw123") {
		t.Fatalf("gitlab.rb *_password must be reported: %v %q", ex, reason)
	}
}

func TestDockerComposeListForm(t *testing.T) {
	env := acEnv(t).Write("/opt/app/docker-compose.yml", 0o644,
		"services:\n  db:\n    image: mysql\n    environment:\n      - MYSQL_ROOT_PASSWORD=composeSecret\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "composeSecret") {
		t.Fatalf("docker-compose list-form password must be reported: %v %q", ex, reason)
	}
}

func TestDockerComposeMappingForm(t *testing.T) {
	env := acEnv(t).Write("/opt/app/docker-compose.yaml", 0o644,
		"services:\n  db:\n    environment:\n      MYSQL_PASSWORD: mapSecret\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "mapSecret") {
		t.Fatalf("docker-compose mapping-form password must be reported: %v %q", ex, reason)
	}
}

func TestEntrypointShell(t *testing.T) {
	env := acEnv(t).Write("/opt/app/entrypoint.sh", 0o644,
		"#!/bin/sh\nexport DB_PASSWORD=entrySecret\nexec \"$@\"\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "entrySecret") {
		t.Fatalf("entrypoint.sh literal password must be reported: %v %q", ex, reason)
	}
}

func TestEntrypointVariableRefQuiet(t *testing.T) {
	env := acEnv(t).Write("/opt/app/entrypoint.sh", 0o644,
		"#!/bin/sh\nexport DB_PASSWORD=$MYSQL_PW\nexec \"$@\"\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("entrypoint.sh with a variable reference (not a literal) must be quiet: %s", reason)
	}
}

// --- A. hash flat-file DBs (MEDIUM) ---

func TestHtpasswdHashReadable(t *testing.T) {
	env := acEnv(t).Write("/var/www/html/.htpasswd", 0o644,
		"admin:$apr1$x9kqm1p7$Qd9p6h2lKQ8bq0eU6wVtl0\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "crackable") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf(".htpasswd hash must be MEDIUM crackable: %v %q", ex, reason)
	}
	if strings.Contains(reason, "severity: HIGH") && strings.Contains(reason, ".htpasswd") {
		t.Fatalf(".htpasswd is a hash, must not be HIGH: %q", reason)
	}
}

func TestBluditUsersPhpHash(t *testing.T) {
	env := acEnv(t).Write("/var/www/bludit/bl-content/databases/users.php", 0o644,
		`<?php defined('BLUDIT') or die('Bludit'); ?>`+"\n"+
			`{"admin":{"nickname":"Admin","password":"be456e336bfd3cd7c25fb4833b7baf1a4f260c67","salt":"71dd087a","role":"admin"}}`)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "crackable") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("Bludit users.php hash must be MEDIUM: %v %q", ex, reason)
	}
}

func TestCuteNewsLinesHash(t *testing.T) {
	sha256 := "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
	token := base64.StdEncoding.EncodeToString([]byte(`a:5:{s:2:"id";s:2:"11";s:4:"name";s:4:"paul";s:4:"pass";s:64:"` + sha256 + `";}`))
	env := acEnv(t).Write("/var/www/cutenews/cdata/users/lines", 0o644, token+"\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "crackable") || !strings.Contains(reason, "SHA-256") {
		t.Fatalf("CuteNews lines hash must be reported MEDIUM SHA-256: %v %q", ex, reason)
	}
}

// --- C. service configs ---

func TestServiceZabbix(t *testing.T) {
	env := acEnv(t).Write("/etc/zabbix/zabbix_server.conf", 0o644,
		"DBName=zabbix\nDBUser=zabbix\nDBPassword=ZbxDbPw9\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "ZbxDbPw9") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("zabbix DBPassword must be HIGH: %v %q", ex, reason)
	}
}

func TestServiceAmportal(t *testing.T) {
	env := acEnv(t).Write("/etc/amportal.conf", 0o644,
		"AMPDBHOST=localhost\nAMPDBPASS=amp0rtalPw\nAMPMGRPASS=mgrPw1\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "amp0rtalPw") {
		t.Fatalf("amportal.conf AMPDBPASS must be reported: %v %q", ex, reason)
	}
}

func TestServiceAsteriskManager(t *testing.T) {
	env := acEnv(t).Write("/etc/asterisk/manager.conf", 0o644,
		"[admin]\nsecret = AmiSecret1\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "AmiSecret1") {
		t.Fatalf("asterisk manager.conf secret must be reported: %v %q", ex, reason)
	}
}

func TestServiceZmConf(t *testing.T) {
	env := acEnv(t).Write("/etc/zm/zm.conf", 0o644,
		"ZM_DB_HOST=localhost\nZM_DB_PASS=zmDbPass2\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "zmDbPass2") {
		t.Fatalf("zm.conf ZM_DB_PASS must be reported: %v %q", ex, reason)
	}
}

func TestServiceConfig0600Quiet(t *testing.T) {
	env := acEnv(t).Write("/etc/zabbix/zabbix_server.conf", 0o600,
		"DBPassword=ZbxDbPw9\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 service config must be quiet: %s", reason)
	}
}

// knockd.conf is a port-knock sequence, not a credential: rejected by design.
func TestKnockdNotReported(t *testing.T) {
	env := acEnv(t).Write("/etc/knockd.conf", 0o644,
		"[openSSH]\n sequence = 7000,8000,9000\n seq_timeout = 5\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("knockd.conf port sequence must not be reported: %s", reason)
	}
}

// --- B. developer credential files ---

func TestNpmrcAuthToken(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.npmrc", 0o644, "//registry.npmjs.org/:_authToken=npm_AbCdEf123456\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "npm_AbCdEf123456") || !strings.Contains(reason, "npm registry auth token") {
		t.Fatalf(".npmrc token must be reported: %v %q", ex, reason)
	}
}

func TestPypirc(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.pypirc", 0o644, "[pypi]\nusername = bob\npassword = PyPiUpl0ad\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "PyPiUpl0ad") {
		t.Fatalf(".pypirc password must be reported: %v %q", ex, reason)
	}
}

func TestGemCredentials(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.gem/credentials", 0o644, "---\n:rubygems_api_key: rubygems_abc123def456\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "rubygems_abc123def456") {
		t.Fatalf(".gem/credentials api key must be reported: %v %q", ex, reason)
	}
}

func TestMavenSettings(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.m2/settings.xml", 0o644,
			"<settings>\n <servers>\n  <server>\n   <id>nexus</id>\n   <username>deploy</username>\n   <password>MavenSecret</password>\n  </server>\n </servers>\n</settings>\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "MavenSecret") {
		t.Fatalf(".m2/settings.xml password must be reported: %v %q", ex, reason)
	}
}

func TestMavenEncryptedQuiet(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.m2/settings.xml", 0o644,
			"<settings><servers><server><password>{COQLCE6DU6GtcS5P=}</password></server></servers></settings>\n")
	if ex, reason := scan(env.Target()); ex && strings.Contains(reason, "Maven") {
		t.Fatalf("Maven-encrypted {..} password is not cleartext and must be quiet: %s", reason)
	}
}

func TestGradleProperties(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.gradle/gradle.properties", 0o644,
			"org.gradle.jvmargs=-Xmx2g\nmavenPassword=GradlePw99\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "GradlePw99") {
		t.Fatalf(".gradle/gradle.properties password must be reported: %v %q", ex, reason)
	}
}

func TestBundleConfig(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.bundle/config", 0o644,
			"---\nBUNDLE_GEMS__EXAMPLE__COM: \"deploy:BundlePass1\"\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "deploy:BundlePass1") {
		t.Fatalf(".bundle/config inline credential must be reported: %v %q", ex, reason)
	}
}

func TestDevFile0600Quiet(t *testing.T) {
	env := acEnv(t).
		Mkdir("/home/bob", 0o755).
		Write("/home/bob/.npmrc", 0o600, "//registry.npmjs.org/:_authToken=npm_secret\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 .npmrc must be quiet: %s", reason)
	}
}

func TestAppConfigForgotPasswordQuiet(t *testing.T) {
	env := acEnv(t).Write("/opt/svc/application.properties", 0o644,
		"forgot_password=/auth/forgot\nreset_password=/auth/reset\nconfirm_password=Confirm\nmin_password_length=12\npassword_validator=strict\npassword_reset=/reset\npassword_route=/pw\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("non-secret UI/route/policy password keys must be quiet: %s", reason)
	}
}

func TestAppConfigForgotPasswordDoesNotShadowRealPassword(t *testing.T) {
	env := acEnv(t).Write("/opt/svc/application.properties", 0o644,
		"forgot_password=/auth/forgot\ndb_password=RealSecretPassword123\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "db_password=RealSecretPassword123") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("db_password must be reported HIGH without being shadowed by forgot_password: %v %q", ex, reason)
	}
	if strings.Contains(reason, "forgot_password") {
		t.Fatalf("forgot_password must not appear in finding: %q", reason)
	}
}

func TestIsPasswordKey(t *testing.T) {
	wantTrue := []string{
		"password", "db_password", "DB_PASS", "smtp_password",
		"MYSQL_PASSWORD", "auth_password", "admin_pass", "mavenPassword",
	}
	for _, k := range wantTrue {
		if !isPasswordKey(k) {
			t.Errorf("isPasswordKey(%q) = false, want true", k)
		}
	}
	wantFalse := []string{
		"forgot_password", "reset_password", "change_password", "confirm_password",
		"min_password_length", "max_password_age", "allow_empty_password",
		"enable_password_auth", "require_password",
		"password_reset", "password_forgot", "password_recovery",
		"password_validator", "AUTH_PASSWORD_VALIDATORS",
		"password_hasher", "PASSWORD_HASHERS",
		"password_label", "password_text", "password_msg", "password_message",
		"password_hint", "password_prompt", "password_placeholder",
		"password_route", "password_uri", "password_endpoint",
		"password_page", "password_view", "password_template",
		"password_regex", "password_pattern", "password_policy",
		"password_age", "password_history", "password_count", "password_attempts",
	}
	for _, k := range wantFalse {
		if isPasswordKey(k) {
			t.Errorf("isPasswordKey(%q) = true, want false", k)
		}
	}
}

func TestIsRecognisedAppConfig(t *testing.T) {
	cases := []struct {
		low    string
		parent string
		want   bool
	}{
		{"wp-config.php", "html", true},
		{"configuration.php", "www", true},
		{"config.php", "app", true},
		{"settings.php", "default", true},
		{"db.inc.php", "inc", true},
		{"settings.py", "app", true},
		{"gitlab.rb", "gitlab", true},
		{"database.yml", "config", true},
		{"database.yaml", "config", true},
		{"application.yml", "config", true},
		{"application.yaml", "config", true},
		{"application.properties", "svc", true},
		{"config.json", "node", true},
		{".htpasswd", "html", true},
		{"users.php", "databases", true},
		{"users.php", "html", false},
		{"lines", "users", true},
		{"lines", "logs", false},
		{"docker-compose.yml", "app", true},
		{"docker-compose.prod.yaml", "app", true},
		{"docker-compose.txt", "app", false},
		{"entrypoint.sh", "app", true},
		{"docker-entrypoint.sh", "app", true},
		{"blob.bin", "data", false},
		{"readme.md", "app", false},
		{"index.php", "html", false},
	}
	for _, c := range cases {
		if got := isRecognisedAppConfig(c.low, c.parent); got != c.want {
			t.Errorf("isRecognisedAppConfig(%q, %q) = %v, want %v", c.low, c.parent, got, c.want)
		}
	}
}
