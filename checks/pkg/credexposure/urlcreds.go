package credexposure

import (
	"regexp"
	"strings"
)

// reURLCredential matches a URL that embeds a password in its userinfo,
// scheme://[user]:password@host, e.g. postgres://app:S3cret@db:5432/app or
// redis://:S3cret@cache:6379. The password stops at '@', '/' or whitespace.
var reURLCredential = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://([^:/@\s"']*):([^@/\s"']+)@[^\s"'/@]`)

// urlCredential reports the password embedded in a connection-string value. A key
// name such as DATABASE_URL or url: is deliberately not a secret name (most *_URL
// values hold no credential), so this looks at the VALUE instead: the form
// scheme://user:password@host is the default for Rails, Django (dj-database-url),
// Prisma, Node, Heroku-style DATABASE_URL/REDIS_URL/AMQP_URL settings. A password
// that is a placeholder or an unexpanded reference (${DB_PASS}, %s, <pass>) is not
// a credential.
func urlCredential(val string) (password string, ok bool) {
	m := reURLCredential.FindStringSubmatch(val)
	if m == nil {
		return "", false
	}
	pw := m[2]
	if isPlaceholder(pw) || strings.ContainsAny(pw, "${}%") {
		return "", false
	}
	return pw, true
}

// isSecretPair reports whether KEY=VAL exposes a secret: a secret-named key with a
// real value, or any key whose value is a URL with an embedded password.
func isSecretPair(key, val string) bool {
	if isSecretVarName(key) && !isPlaceholder(val) {
		return true
	}
	_, ok := urlCredential(val)
	return ok
}

// isPasswordPair is isSecretPair for application config files, whose password keys
// are matched by the broader isPasswordKey.
func isPasswordPair(key, val string) bool {
	if isPasswordKey(key) && !isPlaceholder(val) {
		return true
	}
	_, ok := urlCredential(val)
	return ok
}
