package credexposure

import (
	"strings"
	"testing"
)

func TestURLCredentialValues(t *testing.T) {
	cases := []struct {
		val  string
		want string // "" = no credential
	}{
		{"postgres://appadmin:S3cr3tUrlPass@db.internal:5432/appdb", "S3cr3tUrlPass"},
		{"redis://:CacheP4ss@cache:6379/0", "CacheP4ss"},
		{"'mysql://root:R00tPw!@127.0.0.1/shop'", "R00tPw!"},
		{"amqp://guest:RabbitPw9@mq", "RabbitPw9"},
		{"postgres://db:5432/app", ""},            // no userinfo
		{"https://user@host/path", ""},            // user without password
		{"redis://:${REDIS_PASS}@cache:6379", ""}, // unexpanded reference
		{"postgres://app:%s@db/app", ""},          // format verb
		{"postgres://app:<password>@db/app", ""},  // documentation placeholder
		{"postgres://app:changeme@db/app", ""},    // known placeholder
		{"http://localhost:8080/health", ""},      // port, not a password
		{"http://localhost:8080/a@b", ""},         // '@' after the path
	}
	for _, c := range cases {
		got, ok := urlCredential(c.val)
		if c.want == "" && ok {
			t.Errorf("%q: unexpected credential %q", c.val, got)
		}
		if c.want != "" && (!ok || got != c.want) {
			t.Errorf("%q: want %q, got %q (%v)", c.val, c.want, got, ok)
		}
	}
}

func TestDotEnvDatabaseURLWithInlinePassword(t *testing.T) {
	// VM-verified miss (CentOS Stream 10): a .env whose ONLY secret is the password
	// inside DATABASE_URL was not reported, because *_URL keys are not secret names.
	env := acEnv(t).Write("/var/www/app/.env", 0o644,
		"APP_ENV=prod\nDATABASE_URL=postgres://appadmin:OnlyUrlSecret@db.internal:5432/appdb\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "/var/www/app/.env") || !strings.Contains(reason, "OnlyUrlSecret") {
		t.Fatalf("DATABASE_URL inline password missed: %v %q", ex, reason)
	}
}

func TestDotEnvURLWithoutPasswordQuiet(t *testing.T) {
	env := acEnv(t).Write("/var/www/app/.env", 0o644,
		"DATABASE_URL=postgres://db.internal:5432/appdb\nREDIS_URL=redis://:${REDIS_PASS}@cache:6379\nAPI_URL=https://api.example.com/v1\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf(".env URLs without a usable password must be quiet: %q", reason)
	}
}

func TestDotEnvURLPrivateFileQuiet(t *testing.T) {
	env := acEnv(t).Write("/var/www/app/.env", 0o600,
		"DATABASE_URL=postgres://appadmin:OnlyUrlSecret@db.internal:5432/appdb\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0600 .env must be quiet: %q", reason)
	}
}

func TestSystemdEnvironmentURLWithInlinePassword(t *testing.T) {
	env := acEnv(t).Write("/etc/systemd/system/app.service", 0o644,
		"[Service]\nEnvironment=\"DATABASE_URL=postgres://svc:UnitUrlPw77@db/app\"\nExecStart=/usr/bin/app\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "app.service") || !strings.Contains(reason, "UnitUrlPw77") {
		t.Fatalf("systemd Environment= DATABASE_URL inline password missed: %v %q", ex, reason)
	}
}
