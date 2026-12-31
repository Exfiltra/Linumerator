package dbconfig

import (
	"fmt"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func env(t *testing.T) *probetest.Env {
	t.Helper()
	return probetest.New(t).WithUsers(map[string]int{"root": 0, "bob": 1001})
}

// withProc fakes a running process in the sandbox /proc (owned by the test
// process: uid 0 when the tests run as root, which the root-server cases need).
func withProc(e *probetest.Env, pid int, comm string, args ...string) *probetest.Env {
	e.Write(fmt.Sprintf("/proc/%d/comm", pid), 0o444, comm+"\n")
	e.Write(fmt.Sprintf("/proc/%d/cmdline", pid), 0o444, strings.Join(append([]string{comm}, args...), "\x00")+"\x00")
	return e
}

// myProc fakes a mysqld/mariadbd running as the mysql service user (non-root),
// the normal case. Running as root (uid 0) is the anomaly the root-UDF posture
// reports, so the skip-grant and option-file tests use a non-root proc and the
// dedicated uid-0 tests use rootMyProc. The proc's uid is the owner of its
// /proc/<pid> directory, which listProcs stats.
func myProc(e *probetest.Env, pid int, comm string, args ...string) *probetest.Env {
	withProc(e, pid, comm, args...)
	return e.Chown(fmt.Sprintf("/proc/%d", pid), 1001, 1001)
}

// rootMyProc fakes a mysqld/mariadbd running as root (uid 0).
func rootMyProc(e *probetest.Env, pid int, comm string, args ...string) *probetest.Env {
	return withProc(e, pid, comm, args...) // sandbox /proc dirs are root-owned
}

const pgHba = "/etc/postgresql/14/main/pg_hba.conf"

func pg(t *testing.T, hba string) (bool, string) {
	e := withProc(env(t), 200, "postgres").Write(pgHba, 0o640, hba)
	return scan(e.Target())
}

// ------------------------------------------------------------- PostgreSQL

func TestPgHbaTrustSuperuser(t *testing.T) {
	ex, reason := pg(t, "local all all trust\nhost all all 127.0.0.1/32 scram-sha-256\n")
	if !ex || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "superuser") {
		t.Fatalf("reachable trust for all must be HIGH superuser: %v %q", ex, reason)
	}
}

func TestPgHbaNoTrustQuiet(t *testing.T) {
	if ex, reason := pg(t, "local all postgres peer\nlocal all all peer\nhost all all 127.0.0.1/32 scram-sha-256\n"); ex {
		t.Fatalf("no trust rule must be quiet: %s", reason)
	}
}

// pg_hba is first-match-wins: a trust rule after "local all all peer" is never used.
func TestPgHbaTrustShadowedByEarlierRuleQuiet(t *testing.T) {
	if ex, reason := pg(t, "local all postgres peer\nlocal all all peer\nlocal all all trust\n"); ex {
		t.Fatalf("a trust rule fully shadowed by an earlier local all all rule must be quiet: %s", reason)
	}
}

// Stock Ubuntu keeps "local all postgres peer" first; trust for all below it
// reaches every role except postgres: MEDIUM, not superuser.
func TestPgHbaTrustWithPostgresShadowedIsMedium(t *testing.T) {
	ex, reason := pg(t, "local all postgres peer\nlocal all all trust\n")
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || strings.Contains(reason, "superuser") {
		t.Fatalf("trust for all with postgres matched earlier must be MEDIUM, not superuser: %v %q", ex, reason)
	}
}

func TestPgHbaHostAddressWithNetmaskParsed(t *testing.T) {
	ex, reason := pg(t, "host all postgres 127.0.0.1 255.255.255.255 trust\n")
	if !ex || !strings.Contains(reason, "superuser") {
		t.Fatalf("address+netmask form must be parsed and trust found: %v %q", ex, reason)
	}
}

func TestPgHbaUserListWithPostgresIsSuperuser(t *testing.T) {
	ex, reason := pg(t, "local all app,postgres trust\n")
	if !ex || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("a user list naming postgres is superuser: %v %q", ex, reason)
	}
}

func TestPgHbaReplicationOnlyIsMedium(t *testing.T) {
	ex, reason := pg(t, "local replication all trust\nlocal all all peer\n")
	if !ex || !strings.Contains(reason, "replication") || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("replication-only trust must be MEDIUM replication access: %v %q", ex, reason)
	}
}

// "local all all peer" does not match replication connections, so a later
// replication trust rule is still reachable.
func TestPgHbaAllDoesNotShadowReplication(t *testing.T) {
	ex, reason := pg(t, "local all all peer\nlocal replication all trust\n")
	if !ex || !strings.Contains(reason, "replication") {
		t.Fatalf("db 'all' does not cover replication: %v %q", ex, reason)
	}
}

func TestPgHbaTrustServerNotRunningIsLow(t *testing.T) {
	e := env(t).Write(pgHba, 0o640, "local all all trust\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "inert") {
		t.Fatalf("trust with no PostgreSQL running must be LOW and inert: %v %q", ex, reason)
	}
}

// ------------------------------------------------------------------ Redis

func redis(t *testing.T, conf string, extra func(*probetest.Env)) (bool, string) {
	e := withProc(env(t), 300, "redis-server").Write("/etc/redis/redis.conf", 0o640, conf)
	if extra != nil {
		extra(e)
	}
	return scan(e.Target())
}

// debRedis6 makes PID 300 the Debian package's redis-server 6.0 binary.
func debRedis6(e *probetest.Env) {
	e.Write("/var/lib/dpkg/status", 0o644, "Package: redis-server\nStatus: install ok installed\nVersion: 5:6.0.16-1+deb11u2\n\nPackage: other\nStatus: install ok installed\nVersion: 1.0\n")
	e.Symlink("/usr/bin/redis-server", "/proc/300/exe")
}

func TestRedisNoRequirepassRootIsHigh(t *testing.T) {
	ex, reason := redis(t, "bind 127.0.0.1\nport 6379\n", debRedis6)
	if !ex || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "running as root") {
		t.Fatalf("unauthenticated Redis running as root must be HIGH: %v %q", ex, reason)
	}
}

func TestRedisWithRequirepassQuiet(t *testing.T) {
	if ex, reason := redis(t, "requirepass S3cret\n", nil); ex {
		t.Fatalf("requirepass set must be quiet: %s", reason)
	}
}

func TestRedisEmptyRequirepassReported(t *testing.T) {
	if ex, reason := redis(t, "requirepass \"\"\n", nil); !ex {
		t.Fatalf("requirepass \"\" is no password: %s", reason)
	}
}

// The coarse spot from the verification run: a nopass default user next to a
// password-protected named user is still unauthenticated.
func TestRedisDefaultNopassBesideNamedUserReported(t *testing.T) {
	ex, reason := redis(t, "user default on nopass ~* +@all\nuser admin on >secretpass ~* +@all\n", nil)
	if !ex || !strings.Contains(reason, "default user enabled with no password") {
		t.Fatalf("default nopass user must be reported regardless of other users: %v %q", ex, reason)
	}
}

func TestRedisDefaultUserWithPasswordQuiet(t *testing.T) {
	if ex, reason := redis(t, "user default on >S3cret ~* +@all\n", nil); ex {
		t.Fatalf("default user with a password must be quiet: %s", reason)
	}
}

func TestRedisDefaultUserOffQuiet(t *testing.T) {
	if ex, reason := redis(t, "user default off\nuser admin on >pw ~* +@all\n", nil); ex {
		t.Fatalf("disabled default user must be quiet: %s", reason)
	}
}

func TestRedisDefaultUserNoCommandsQuiet(t *testing.T) {
	if ex, reason := redis(t, "user default on nopass -@all\n", nil); ex {
		t.Fatalf("default user with no commands must be quiet: %s", reason)
	}
}

func TestRedisAclfileDefaultPasswordQuiet(t *testing.T) {
	ex, reason := redis(t, "aclfile /etc/redis/users.acl\n", func(e *probetest.Env) {
		e.Write("/etc/redis/users.acl", 0o640, "user default on #9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 ~* &* +@all\n")
	})
	if ex {
		t.Fatalf("aclfile giving the default user a password must be quiet: %s", reason)
	}
}

func TestRedisAclfileUnreadableIsLowUnconfirmed(t *testing.T) {
	ex, reason := redis(t, "aclfile /etc/redis/missing.acl\n", nil)
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "unconfirmed") {
		t.Fatalf("unreadable aclfile must be LOW unconfirmed: %v %q", ex, reason)
	}
}

func TestRedisIncludeWithRequirepassQuiet(t *testing.T) {
	ex, reason := redis(t, "include /etc/redis/local.conf\n", func(e *probetest.Env) {
		e.Write("/etc/redis/local.conf", 0o640, "requirepass S3cret\n")
	})
	if ex {
		t.Fatalf("requirepass in an included file must be honoured: %s", reason)
	}
}

func TestValkeyConfigChecked(t *testing.T) {
	e := withProc(env(t), 301, "valkey-server").Write("/etc/valkey/valkey.conf", 0o640, "bind 127.0.0.1 -::1\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/etc/valkey/valkey.conf") {
		t.Fatalf("unauthenticated Valkey must be reported: %v %q", ex, reason)
	}
}

func TestRedisNotRunningIsLow(t *testing.T) {
	e := env(t).Write("/etc/redis/redis.conf", 0o640, "port 6379\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "inert") {
		t.Fatalf("unauthenticated Redis config with no server running must be LOW: %v %q", ex, reason)
	}
}

// ------------------------------------------------------------ MySQL/MariaDB

// debianMyCnf is Debian/Ubuntu's /etc/mysql/my.cnf: the conf.d directories are
// read only because it includes them.
const debianMyCnf = "[mysqld]\n!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mysql.conf.d/\n!includedir /etc/mysql/mariadb.conf.d/\n"

func TestMySQLSkipGrantTables(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").Write("/etc/mysql/my.cnf", 0o644, debianMyCnf).Write("/etc/mysql/conf.d/x.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "skip-grant-tables") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("skip-grant-tables in [mysqld] must be HIGH: %v %q", ex, reason)
	}
}

func TestMySQLSkipGrantTablesInClientGroupQuiet(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").Write("/etc/mysql/my.cnf", 0o644, debianMyCnf).Write("/etc/mysql/conf.d/x.cnf", 0o644, "[client]\nskip-grant-tables\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("skip-grant-tables under [client] is not read by the server: %s", reason)
	}
}

func TestMariaDBConfDirAndUnderscoreForm(t *testing.T) {
	e := myProc(env(t), 401, "mariadbd").Write("/etc/mysql/my.cnf", 0o644, debianMyCnf).Write("/etc/mysql/mariadb.conf.d/50-server.cnf", 0o644, "[mariadb]\nskip_grant_tables=1\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "mariadb.conf.d") {
		t.Fatalf("skip_grant_tables in mariadb.conf.d [mariadb] must be reported: %v %q", ex, reason)
	}
}

func TestMySQLIncludedirFollowed(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").
		Write("/etc/my.cnf", 0o644, "[mysqld]\ndatadir=/var/lib/mysql\n!includedir /etc/custom.d\n").
		Write("/etc/custom.d/z.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/etc/custom.d/z.cnf") {
		t.Fatalf("!includedir must be followed: %v %q", ex, reason)
	}
}

func TestMySQLRunningWithSkipGrantTablesFlag(t *testing.T) {
	e := myProc(env(t), 402, "mysqld", "--user=mysql", "--skip-grant-tables", "--skip-networking")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/proc/402/cmdline") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("a running mysqld with --skip-grant-tables must be HIGH: %v %q", ex, reason)
	}
}

func TestMySQLCleanQuiet(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").Write("/etc/mysql/my.cnf", 0o644, "[mysqld]\nbind-address=127.0.0.1\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("clean my.cnf must be quiet: %s", reason)
	}
}

func TestNoDatabasesQuiet(t *testing.T) {
	if ex, reason := scan(env(t).Target()); ex {
		t.Fatalf("no database config must be quiet: %s", reason)
	}
}

// A packaged non-root Valkey (lower PID) and a second instance running as root:
// the root instance decides the severity.
func TestRedisRootInstancePreferredOverNonRoot(t *testing.T) {
	e := env(t).Write("/etc/valkey/valkey.conf", 0o640, "bind 127.0.0.1\nenable-protected-configs local\n")
	withProc(e, 100, "valkey-server")
	e.Chown("/proc/100", 1001, 1001)  // non-root service instance
	withProc(e, 900, "valkey-server") // root instance (sandbox dirs are root-owned)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "PID 900") {
		t.Fatalf("the root-owned instance must decide: want HIGH naming PID 900: %v %q", ex, reason)
	}
}

func TestRedisOnlyNonRootInstanceIsMedium(t *testing.T) {
	e := env(t).Write("/etc/valkey/valkey.conf", 0o640, "bind 127.0.0.1\n")
	withProc(e, 100, "valkey-server")
	e.Chown("/proc/100", 1001, 1001)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("a non-root server only must be MEDIUM: %v %q", ex, reason)
	}
}

// ------------------------------------------------- S-04: option-file semantics

func mysqlConf(t *testing.T, conf string) (bool, string) {
	e := myProc(env(t), 400, "mysqld").Write("/etc/my.cnf", 0o644, "[mysqld]\n!includedir /etc/my.cnf.d\n").Write("/etc/my.cnf.d/x.cnf", 0o644, conf)
	return scan(e.Target())
}

// skip-grant-tables is a boolean: OFF/0/FALSE (any case, quoted or not, with a
// trailing comment) and any unrecognised value ("no") leave it disabled.
func TestMySQLSkipGrantTablesDisabledValuesQuiet(t *testing.T) {
	for _, conf := range []string{
		"[mysqld]\nskip-grant-tables = OFF\n",
		"[mysqld]\nskip-grant-tables=0\n",
		"[mysqld]\nskip-grant-tables = FALSE\n",
		"[mysqld]\nskip-grant-tables = no\n",
		"[mysqld]\nskip_grant_tables = off\n",
		"[mysqld]\nskip-grant-tables = \"OFF\"\n",
		"[mysqld]\nskip-grant-tables = 0 # recovery done\n",
		"[mysqld]\nloose-skip-grant-tables = OFF\n",
		"[mysqld]\nloose_skip_grant_tables=0\n",
		"[mysqld]\ndisable-skip-grant-tables\n",
		"[mysqld]\nskip-skip-grant-tables\n",
		"[embedded]\nskip-grant-tables\n",
		"[mysqld_safe]\nskip-grant-tables\n",
	} {
		if ex, reason := mysqlConf(t, conf); ex {
			t.Fatalf("%q does not enable skip-grant-tables for the server: %s", conf, reason)
		}
	}
}

// Every enabling spelling still fires (true positives kept).
func TestMySQLSkipGrantTablesEnabledValuesReported(t *testing.T) {
	for _, conf := range []string{
		"[mysqld]\nskip-grant-tables\n",
		"[mysqld]\nskip-grant-tables = ON\n",
		"[mysqld]\nskip-grant-tables=1\n",
		"[mysqld]\nskip-grant-tables = true\n",
		"[mysqld]\nskip_grant_tables\n",
		"[mysqld]\nloose-skip-grant-tables\n",
		"[mysqld]\nskip-grant-tables # temporary\n",
		"[mysqld] # server\nskip-grant-tables = 'on'\n",
		"[server]\nenable-skip-grant-tables\n",
		"[client-server]\nskip-grant-tables\n",
	} {
		ex, reason := mysqlConf(t, conf)
		if !ex || !strings.Contains(reason, "enables skip-grant-tables") || !strings.Contains(reason, "severity: HIGH") {
			t.Fatalf("%q enables skip-grant-tables and must be HIGH: %v %q", conf, ex, reason)
		}
	}
}

// The S-04 layout: /etc/my.cnf.d on a host with no my.cnf that includes it (stock
// Debian/Ubuntu, or no MySQL at all) is never read by the server.
func TestMySQLUnincludedConfDirQuiet(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").Write("/etc/my.cnf.d/x.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a .cnf in a directory no option file includes is not read: %s", reason)
	}
	e = myProc(env(t), 400, "mysqld").
		Write("/etc/mysql/my.cnf", 0o644, "[mysqld]\n!includedir /etc/mysql/conf.d/\n").
		Write("/etc/my.cnf.d/x.cnf", 0o644, "[mysqld]\nskip-grant-tables\n").
		Write("/etc/mysql/mysql.conf.d/y.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("directories /etc/mysql/my.cnf does not include are not read: %s", reason)
	}
}

// RHEL layout: /etc/my.cnf includes /etc/my.cnf.d, so the setting is read.
func TestMySQLRHELConfDirIncludedReported(t *testing.T) {
	ex, reason := mysqlConf(t, "[mysqld]\nskip-grant-tables\n")
	if !ex || !strings.Contains(reason, "/etc/my.cnf.d/x.cnf enables skip-grant-tables in [mysqld]") {
		t.Fatalf("/etc/my.cnf.d included by /etc/my.cnf must be read: %v %q", ex, reason)
	}
}

// The last setting in read order wins, across files.
func TestMySQLLaterSettingWins(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").
		Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\n!includedir /etc/my.cnf.d\n").
		Write("/etc/my.cnf.d/z.cnf", 0o644, "[mysqld]\nskip-grant-tables = OFF\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a later OFF overrides an earlier enable: %s", reason)
	}
	e = myProc(env(t), 400, "mysqld").
		Write("/etc/my.cnf", 0o644, "[mysqld]\n!includedir /etc/my.cnf.d\n").
		Write("/etc/my.cnf.d/a.cnf", 0o644, "[mysqld]\nskip-grant-tables = OFF\n").
		Write("/etc/my.cnf.d/b.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/etc/my.cnf.d/b.cnf") {
		t.Fatalf("a later enable (b.cnf after a.cnf) must be reported: %v %q", ex, reason)
	}
}

// A directory at /etc/my.cnf is not an option file the server reads, so nothing
// includes /etc/my.cnf.d. (The unreadable-file fallback - stock includes assumed,
// LOW unconfirmed - needs a non-root reader and is verified on the lab VMs.)
func TestMySQLDirectoryAtMyCnfQuiet(t *testing.T) {
	e := myProc(env(t), 400, "mysqld").
		Mkdir("/etc/my.cnf", 0o755). // exists, cannot be read as a file
		Write("/etc/my.cnf.d/x.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	ex, reason := scan(e.Target())
	if ex {
		t.Fatalf("a directory at /etc/my.cnf is not an option file: %s", reason)
	}
}

func TestMySQLRunningWithSkipGrantTablesOffQuiet(t *testing.T) {
	for _, arg := range []string{"--skip-grant-tables=OFF", "--skip_grant_tables=0", "--disable-skip-grant-tables"} {
		e := myProc(env(t), 402, "mysqld", "--user=mysql", arg)
		if ex, reason := scan(e.Target()); ex {
			t.Fatalf("%s does not enable skip-grant-tables: %s", arg, reason)
		}
	}
	e := myProc(env(t), 402, "mysqld", "--user=mysql", "--loose-skip-grant-tables")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "/proc/402/cmdline") {
		t.Fatalf("--loose-skip-grant-tables enables it: %v %q", ex, reason)
	}
}

func TestMySQLSkipGrantNotRunningIsLow(t *testing.T) {
	e := env(t).Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "inert while no mysqld/mariadbd is running") {
		t.Fatalf("skip-grant-tables with no server running must be LOW and inert: %v %q", ex, reason)
	}
}

// ------------------------------------------- S-06: who can connect to Redis

func TestRedisTCPDisabledSocketOwnerOnlyQuiet(t *testing.T) {
	for _, conf := range []string{
		"port 0\nunixsocket /run/redis/redis.sock\nunixsocketperm 700\n",
		"port 0\nunixsocket /run/redis/redis.sock\nunixsocketperm 770\n", // group-only, no live socket
		"port 0\nunixsocket /run/redis/redis.sock\n",                     // umask default
		"port 0\n", // nothing listens
		"port 0\ntls-port 6380\nunixsocket /run/redis/redis.sock\nunixsocketperm 700\n", // TLS needs a client cert
	} {
		if ex, reason := redis(t, conf, nil); ex {
			t.Fatalf("%q: no other local user can connect: %s", conf, reason)
		}
	}
}

func TestRedisTCPDisabledWorldSocketReported(t *testing.T) {
	ex, reason := redis(t, "port 0\nunixsocket /run/redis/redis.sock\nunixsocketperm 777\n", nil)
	if !ex || !strings.Contains(reason, "Unix socket /run/redis/redis.sock") || !strings.Contains(reason, "any user on the system") {
		t.Fatalf("a world-connectable socket must be reported: %v %q", ex, reason)
	}
}

// A world-writable socket mode is useless behind a directory others cannot search.
func TestRedisSocketInPrivateDirQuiet(t *testing.T) {
	ex, reason := redis(t, "port 0\nunixsocket /run/redis/redis.sock\nunixsocketperm 777\n", func(e *probetest.Env) {
		e.Mkdir("/run/redis", 0o700)
	})
	if ex {
		t.Fatalf("socket in a 0700 root directory is not reachable: %s", reason)
	}
}

// The live socket's real mode decides over the configured unixsocketperm.
func TestRedisLiveSocketModeDecides(t *testing.T) {
	ex, reason := redis(t, "port 0\nunixsocket /run/rs/r.sock\nunixsocketperm 777\n", func(e *probetest.Env) {
		e.Socket("/run/rs/r.sock", 0o700)
	})
	if ex {
		t.Fatalf("live socket 0700 is owner-only: %s", reason)
	}
	ex, reason = redis(t, "port 0\nunixsocket /run/rs/r.sock\nunixsocketperm 700\n", func(e *probetest.Env) {
		e.Socket("/run/rs/r.sock", 0o777)
	})
	if !ex || !strings.Contains(reason, "Unix socket /run/rs/r.sock") {
		t.Fatalf("live socket 0777 is connectable by everyone: %v %q", ex, reason)
	}
}

func TestRedisTLSWithoutClientCertReported(t *testing.T) {
	ex, reason := redis(t, "port 0\ntls-port 6380\ntls-auth-clients no\n", nil)
	if !ex || !strings.Contains(reason, "any local user") {
		t.Fatalf("TLS without client certificates is open to local users: %v %q", ex, reason)
	}
}

// TCP on (default port) with protected-mode yes still lets loopback clients in.
func TestRedisDefaultPortProtectedModeStillReported(t *testing.T) {
	ex, reason := redis(t, "protected-mode yes\nunixsocket /run/redis/redis.sock\nunixsocketperm 700\n", nil)
	if !ex || !strings.Contains(reason, "any local user -> ") {
		t.Fatalf("default TCP port is reachable over loopback: %v %q", ex, reason)
	}
}

// ---------------------------------------- S-07: pg_hba address containment

func TestPgHbaTrustShadowedBySupernetQuiet(t *testing.T) {
	for _, hba := range []string{
		"host all all 127.0.0.0/8 scram-sha-256\nhost all all 127.0.0.1/32 trust\n",
		"host all all 127.0.0.0 255.0.0.0 scram-sha-256\nhost all all 127.0.0.1/32 trust\n",
		"host all all 127.0.0.0/8 scram-sha-256\nhost all all 127.0.0.1 255.255.255.255 trust\n",
		"host all all 127.0.0.1/8 scram-sha-256\nhost all all 127.0.0.1/32 trust\n", // host bits masked
		"host all all ::/0 scram-sha-256\nhost all all ::1/128 trust\n",
		"host all all samehost scram-sha-256\nhost all all 127.0.0.1/32 trust\n",
		"host all all samenet scram-sha-256\nhost all all 127.0.0.0/8 trust\n",
		"host all all samenet scram-sha-256\nhost all all samehost trust\n",
		"host all all all scram-sha-256\nhost all all db.example.com trust\n",
		"host all all db.example.com scram-sha-256\nhost all all DB.example.com trust\n",
		"host all all 0.0.0.0/0 scram-sha-256\nhostssl all all 10.1.2.0/24 trust\n",
	} {
		if ex, reason := pg(t, hba); ex {
			t.Fatalf("%q: the trust rule is shadowed by an earlier rule: %s", hba, reason)
		}
	}
}

// Conservative: an earlier rule that does not certainly cover the trust rule's
// addresses leaves it reachable.
func TestPgHbaTrustNotCoveredStillReported(t *testing.T) {
	for _, hba := range []string{
		"host all all 127.0.0.1/32 scram-sha-256\nhost all all 127.0.0.0/8 trust\n",       // narrower first
		"host all all 10.0.0.0/8 scram-sha-256\nhost all all 127.0.0.1/32 trust\n",        // disjoint
		"host all all 0.0.0.0/0 scram-sha-256\nhost all all ::1/128 trust\n",              // other family
		"host all all ::ffff:0.0.0.0/96 scram-sha-256\nhost all all 127.0.0.1/32 trust\n", // v4-mapped is IPv6
		"host all all samehost scram-sha-256\nhost all all 127.0.0.0/8 trust\n",           // 127.0.0.2 is not a host address
		"host all all samehost scram-sha-256\nhost all all samenet trust\n",
		"host all all 127.0.0.0/8 scram-sha-256\nhost all all samehost trust\n", // samehost may be non-loopback
		"host all all 127.0.0.0/8 scram-sha-256\nhost all all all trust\n",
		"host all all 127.0.0.0/8 scram-sha-256\nhost all all localhost trust\n",              // host name: undecidable
		"host all all 127.0.0.0 255.0.255.0 scram-sha-256\nhost all all 127.0.0.1/32 trust\n", // non-contiguous mask
		"hostssl all all 127.0.0.0/8 scram-sha-256\nhost all all 127.0.0.1/32 trust\n",        // non-SSL still reaches it
	} {
		ex, reason := pg(t, hba)
		if !ex || !strings.Contains(reason, "reachable passwordless trust rule") {
			t.Fatalf("%q: the trust rule is still reachable: %v %q", hba, ex, reason)
		}
	}
}

// ------------------------------------------- round 2: Redis >= 7 protected configs

// Unknown version, defaults: CONFIG SET dir / MODULE LOAD may be refused (Redis
// >= 7), so root is not claimed - MEDIUM unauthenticated access.
func TestRedisRootUnknownVersionNotRoot(t *testing.T) {
	ex, reason := redis(t, "port 6379\n", nil)
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || strings.Contains(reason, "-> root") || !strings.Contains(reason, "root code execution is not claimed") {
		t.Fatalf("root Redis of unknown version must be MEDIUM, not root: %v %q", ex, reason)
	}
}

func TestRedis7PackageNotRoot(t *testing.T) {
	ex, reason := redis(t, "port 6379\n", func(e *probetest.Env) {
		e.Write("/var/lib/dpkg/status", 0o644, "Package: redis-server\nStatus: install ok installed\nVersion: 5:7.0.15-1\n")
		e.Symlink("/usr/bin/redis-server", "/proc/300/exe")
	})
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "Redis 7 refuses") {
		t.Fatalf("Redis 7 with default protected configs must be MEDIUM: %v %q", ex, reason)
	}
}

// The package version only counts for the package's own binary.
func TestRedisOldPackageOtherBinaryNotRoot(t *testing.T) {
	ex, reason := redis(t, "port 6379\n", func(e *probetest.Env) {
		e.Write("/var/lib/dpkg/status", 0o644, "Package: redis-server\nStatus: install ok installed\nVersion: 5:6.0.16-1\n")
		e.Symlink("/usr/local/bin/redis-server", "/proc/300/exe")
	})
	if !ex || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("a non-package binary is of unknown version: %v %q", ex, reason)
	}
}

func TestRedisProtectedConfigsEnabledIsRoot(t *testing.T) {
	for _, conf := range []string{"enable-protected-configs yes\n", "enable-protected-configs local\n", "enable-module-command local\n"} {
		ex, reason := redis(t, "port 6379\n"+conf, nil)
		if !ex || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "-> root") {
			t.Fatalf("%q reopens root code execution: %v %q", conf, ex, reason)
		}
	}
}

func TestValkeyRootDefaultsNotRoot(t *testing.T) {
	e := withProc(env(t), 301, "valkey-server").Write("/etc/valkey/valkey.conf", 0o640, "bind 127.0.0.1\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "Valkey (based on Redis 7.2) refuses") {
		t.Fatalf("Valkey with defaults is not root: %v %q", ex, reason)
	}
}

// ------------------------------------------- round 2: pg_hba reachability

// A typical fib_trie: loopback plus one interface address 192.168.15.147.
const fibTrie = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     +-- 192.168.15.0/24 2 0 1
        |-- 192.168.15.0
           /24 link UNICAST
        |-- 192.168.15.147
           /32 host LOCAL
`

func pgNet(t *testing.T, hba string) (bool, string) {
	e := withProc(env(t), 200, "postgres").Write(pgHba, 0o640, hba).
		Write("/proc/net/fib_trie", 0o444, fibTrie).
		Write("/proc/net/if_inet6", 0o444, "00000000000000000000000000000001 01 80 10 80       lo\nfe800000000000000a0027fffe123456 02 40 20 80     eth0\n")
	return scan(e.Target())
}

func TestPgHbaRemoteSubnetTrustQuiet(t *testing.T) {
	for _, hba := range []string{
		"local all all peer\nhost all all 10.50.0.0/16 trust\n",
		"host all all 10.50.0.1 255.255.0.0 trust\n",
		"host all all 2001:db8::/32 trust\n",
	} {
		if ex, reason := pgNet(t, hba); ex {
			t.Fatalf("%q: no local address is in the subnet: %s", hba, reason)
		}
	}
}

func TestPgHbaLocalAddressTrustReported(t *testing.T) {
	for _, hba := range []string{
		"host all all 192.168.15.0/24 trust\n", // contains the interface address
		"host all all 127.0.0.2/32 trust\n",    // inside the local 127/8 route
		"host all all 0.0.0.0/0 trust\n",
		"host all all ::1/128 trust\n",
		"host all all fe80::a00:27ff:fe12:3456/128 trust\n",
		"host all all samenet trust\n",
		"host all all db.example.com trust\n", // host names stay reachable
	} {
		ex, reason := pgNet(t, hba)
		if !ex || !strings.Contains(reason, "reachable passwordless trust rule") {
			t.Fatalf("%q is reachable from a local address: %v %q", hba, ex, reason)
		}
	}
}

// Without readable address tables every address is kept (conservative).
func TestPgHbaRemoteSubnetNoAddressTablesReported(t *testing.T) {
	if ex, _ := pg(t, "host all all 10.50.0.0/16 trust\n"); !ex {
		t.Fatalf("unknown local addresses must keep the rule")
	}
}

func TestPgHbaHostgssencAndClientCertQuiet(t *testing.T) {
	for _, hba := range []string{
		"hostgssenc all all 127.0.0.1/32 trust\n",
		"hostssl all all 127.0.0.1/32 trust clientcert=verify-full\n",
		"host all all 127.0.0.1/32 trust clientcert=verify-ca\n",
	} {
		if ex, reason := pg(t, hba); ex {
			t.Fatalf("%q needs a Kerberos ticket or client certificate: %s", hba, reason)
		}
	}
}

func TestPgHbaHostsslNeedsSSL(t *testing.T) {
	const dir = "/etc/postgresql/14/main/"
	hba := "hostssl all all 127.0.0.1/32 trust\n"
	run := func(conf map[string]string) (bool, string) {
		e := withProc(env(t), 200, "postgres").Write(pgHba, 0o640, hba)
		for p, c := range conf {
			e.Write(p, 0o644, c)
		}
		return scan(e.Target())
	}
	if ex, reason := run(map[string]string{dir + "postgresql.conf": "port = 5432\n"}); ex {
		t.Fatalf("ssl defaults to off: hostssl cannot match: %s", reason)
	}
	if ex, reason := run(map[string]string{dir + "postgresql.conf": "ssl = off\ninclude_dir = 'conf.d'\n", dir + "conf.d/ssl.conf": "ssl = on\n"}); !ex || strings.Contains(reason, "could not be confirmed") {
		t.Fatalf("ssl = on in an included file: reported without note: %v %q", ex, reason)
	}
	if ex, reason := run(map[string]string{dir + "postgresql.conf": "ssl = off\ndata_directory = '/var/lib/postgresql/14/main'\n", "/var/lib/postgresql/14/main/postgresql.auto.conf": "ssl = 'on'\n"}); !ex {
		t.Fatalf("ALTER SYSTEM ssl = on overrides: %v %q", ex, reason)
	}
	if ex, reason := run(nil); !ex || !strings.Contains(reason, "ssl = on could not be confirmed") {
		t.Fatalf("unreadable postgresql.conf: keep reporting with a note: %v %q", ex, reason)
	}
}

// Quoted "all" is a database (or role) literally named all, not the keyword.
func TestPgHbaQuotedAllIsLiteral(t *testing.T) {
	ex, reason := pg(t, "local \"all\" all peer\nlocal all all trust\n")
	if !ex || !strings.Contains(reason, "superuser") {
		t.Fatalf("quoted \"all\" must not shadow the trust rule: %v %q", ex, reason)
	}
	ex, reason = pg(t, "local all \"all\" trust\n")
	if !ex || strings.Contains(reason, "superuser") {
		t.Fatalf("a role literally named all is not the postgres superuser: %v %q", ex, reason)
	}
}

// ------------------------------------------- round 2: MySQL versions and flavours

func mysqlConfWith(t *testing.T, conf string, extra func(*probetest.Env)) (bool, string) {
	e := myProc(env(t), 400, "mysqld").Write("/etc/my.cnf", 0o644, "[mysqld]\n!includedir /etc/my.cnf.d\n").Write("/etc/my.cnf.d/x.cnf", 0o644, conf)
	if extra != nil {
		extra(e)
	}
	return scan(e.Target())
}

func mysqlPkg(ver string) func(*probetest.Env) {
	return func(e *probetest.Env) {
		e.Write("/var/lib/dpkg/status", 0o644, "Package: mysql-server-core-"+ver+"\nStatus: install ok installed\nVersion: "+ver+".33-0ubuntu1\n")
	}
}

func mariaPkg(ver string) func(*probetest.Env) {
	return func(e *probetest.Env) {
		e.Write("/var/lib/dpkg/status", 0o644, "Package: mariadb-server-core\nStatus: install ok installed\nVersion: 1:"+ver+".6-0+deb12u1\n")
	}
}

func TestMySQLVersionGroups(t *testing.T) {
	cases := []struct {
		conf  string
		extra func(*probetest.Env)
		want  string // "" quiet, else severity
	}{
		{"[mysqld-5.7]\nskip-grant-tables\n", mysqlPkg("8.0"), ""},
		{"[mysqld-8.0]\nskip-grant-tables\n", mysqlPkg("8.0"), "HIGH"},
		{"[mysqld-5.7]\nskip-grant-tables\n", nil, "LOW"}, // version unknown
		{"[mariadb-10.6]\nskip-grant-tables\n", mariaPkg("10.11"), ""},
		{"[mariadb-10.11]\nskip-grant-tables\n", mariaPkg("10.11"), "HIGH"},
		{"[mysqld-10.11]\nskip-grant-tables\n", mariaPkg("10.11"), "HIGH"},
		{"[mariadb-8.0]\nskip-grant-tables\n", mysqlPkg("8.0"), ""}, // MySQL reads no mariadb groups
		{"[mariadb]\nskip-grant-tables\n", mysqlPkg("8.0"), ""},
		{"[mysqld]\nskip-grant-tables\n[mysqld-5.7]\nskip-grant-tables=0\n", mysqlPkg("8.0"), "HIGH"},
		{"[mysqld]\nskip-grant-tables\n[mysqld-8.0]\nskip-grant-tables=0\n", mysqlPkg("8.0"), ""},
		{"[mysqld]\nskip-grant-tables\n[mysqld-5.7]\nskip-grant-tables=0\n", nil, "LOW"},
	}
	for _, c := range cases {
		ex, reason := mysqlConfWith(t, c.conf, c.extra)
		switch {
		case c.want == "" && ex:
			t.Fatalf("%q must be quiet: %s", c.conf, reason)
		case c.want != "" && (!ex || !strings.Contains(reason, "severity: "+c.want)):
			t.Fatalf("%q must be %s: %v %q", c.conf, c.want, ex, reason)
		case c.want == "LOW" && !strings.Contains(reason, "unconfirmed"):
			t.Fatalf("%q must be unconfirmed: %q", c.conf, reason)
		}
	}
}

func TestMySQLInvalidBooleanByFlavour(t *testing.T) {
	conf := "[mysqld]\nskip-grant-tables\nskip-grant-tables=yes\n"
	if ex, reason := mysqlConfWith(t, conf, mysqlPkg("8.0")); !ex || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("MySQL ignores an invalid value: stays ON: %v %q", ex, reason)
	}
	if ex, reason := mysqlConfWith(t, conf, mariaPkg("10.11")); ex {
		t.Fatalf("MariaDB turns it OFF on an invalid value: %s", reason)
	}
	if ex, reason := mysqlConfWith(t, conf, nil); !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "flavour is unknown") {
		t.Fatalf("unknown flavour: LOW unconfirmed: %v %q", ex, reason)
	}
	if ex, reason := mysqlConfWith(t, "[mysqld]\nskip-grant-tables=yes\n", nil); ex {
		t.Fatalf("an invalid value with nothing earlier is OFF everywhere: %s", reason)
	}
	e := myProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, conf)
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a running mariadbd settles the flavour: %s", reason)
	}
}

func TestMySQLDefaultsFileFromCmdline(t *testing.T) {
	e := myProc(env(t), 402, "mysqld", "--defaults-file=/opt/db/my.cnf", "--user=mysql").
		Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\n").
		Write("/opt/db/my.cnf", 0o644, "[mysqld]\nport=3307\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("--defaults-file: /etc/my.cnf is not read: %s", reason)
	}
	e = myProc(env(t), 402, "mysqld", "--defaults-file=/opt/db/my.cnf").
		Write("/opt/db/my.cnf", 0o644, "[mysqld]\n!include /opt/db/extra.cnf\n").
		Write("/opt/db/extra.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	if ex, reason := scan(e.Target()); !ex || !strings.Contains(reason, "/opt/db/extra.cnf enables skip-grant-tables") || !strings.Contains(reason, "severity: HIGH") {
		t.Fatalf("--defaults-file target and its includes are read: %v %q", ex, reason)
	}
	e = myProc(env(t), 402, "mysqld", "--defaults-extra-file=/opt/db/extra.cnf").
		Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\n").
		Write("/opt/db/extra.cnf", 0o644, "[mysqld]\nskip-grant-tables=OFF\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("--defaults-extra-file is read after /etc/my.cnf and wins: %s", reason)
	}
	e = myProc(env(t), 402, "mysqld", "--skip-grant-tables=0").Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("the command line overrides option files: %s", reason)
	}
}

// ------------------------------------- root mysqld -> OS root via UDF (T-24)

// A root-run server (uid 0) with an explicit empty secure_file_priv is a
// UDF-to-OS-root primitive for a FILE-privileged DB account: MEDIUM, and the
// actor is that DB account, NOT any local user (the check never connects).
func TestMySQLRootServerUDFPostureMedium(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") ||
		!strings.Contains(reason, "runs as root (uid 0) and secure_file_priv is empty") ||
		!strings.Contains(reason, "FILE and CREATE FUNCTION") {
		t.Fatalf("root server + empty secure_file_priv must be MEDIUM UDF posture: %v %q", ex, reason)
	}
	if strings.Contains(reason, "any local user") {
		t.Fatalf("the actor is a FILE-privileged DB account, not any local user: %q", reason)
	}
}

// MariaDB's compiled default secure_file_priv is build-dependent (RHEL empty,
// Debian NULL), so an unset value on a root server is LOW, unconfirmed - never a
// false MEDIUM.
func TestMySQLRootServerMariaDBDefaultLowUnconfirmed(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nbind-address=127.0.0.1\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "unconfirmed") ||
		!strings.Contains(reason, "build-dependent") {
		t.Fatalf("root MariaDB with the default secure_file_priv must be LOW unconfirmed: %v %q", ex, reason)
	}
}

// secure_file_priv set to a directory outside the plugin dir blocks the FILE
// write: no UDF path, quiet. MySQL >= 5.7's package default does the same.
func TestMySQLRootServerSecureFilePrivRestrictedQuiet(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=/var/lib/mysql-files\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a restricting secure_file_priv blocks the UDF path: %s", reason)
	}
	e = rootMyProc(env(t), 400, "mysqld").Write("/etc/my.cnf", 0o644, "[mysqld]\n")
	mysqlPkg("8.0")(e)
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("MySQL 8.0 default secure_file_priv is restricted: %s", reason)
	}
	// secure_file_priv = NULL disables FILE operations entirely.
	e = rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=NULL\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("secure_file_priv = NULL blocks FILE operations: %s", reason)
	}
}

// MySQL <= 5.5 defaulted to an empty secure_file_priv (open), so a root server of
// that version is MEDIUM without any config setting.
func TestMySQLRootServerOldMySQLDefaultOpenMedium(t *testing.T) {
	e := rootMyProc(env(t), 400, "mysqld").Write("/etc/my.cnf", 0o644, "[mysqld]\n")
	mysqlPkg("5.5")(e)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "secure_file_priv is empty") {
		t.Fatalf("MySQL 5.5 default secure_file_priv is empty (open): %v %q", ex, reason)
	}
}

// Unknown flavour and version: LOW, unconfirmed (never a false CRITICAL/MEDIUM).
func TestMySQLRootServerUnknownVersionLowUnconfirmed(t *testing.T) {
	e := rootMyProc(env(t), 400, "mysqld").Write("/etc/my.cnf", 0o644, "[mysqld]\nbind-address=127.0.0.1\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "unconfirmed") {
		t.Fatalf("root mysqld of unknown version must be LOW unconfirmed: %v %q", ex, reason)
	}
}

// A non-root mysqld (the mysql service user) is not a UDF-to-OS-root primitive.
func TestMySQLNonRootServerNoUDFPosture(t *testing.T) {
	e := myProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("a non-root mariadbd must not report the UDF posture: %s", reason)
	}
}

// skip-grant-tables on a root-run server with an open FILE path = any local user
// to OS root via a UDF: CRITICAL.
func TestMySQLRootSkipGrantCritical(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\nsecure_file_priv=\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: CRITICAL") || !strings.Contains(reason, "any local user") ||
		!strings.Contains(reason, "code execution as root") {
		t.Fatalf("root skip-grant + open FILE path must be CRITICAL any-local-user->root: %v %q", ex, reason)
	}
}

// skip-grant on a root server whose secure_file_priv blocks the plugin dir stays
// HIGH (full DB control) - the UDF path to OS root is blocked, not CRITICAL.
func TestMySQLRootSkipGrantRestrictedStaysHigh(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\nsecure_file_priv=/var/lib/mysql-files\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") || strings.Contains(reason, "CRITICAL") ||
		!strings.Contains(reason, "blocking the UDF path") {
		t.Fatalf("restricted secure_file_priv blocks the UDF escalation: %v %q", ex, reason)
	}
}

// skip-grant on a root server whose default secure_file_priv is unknown stays
// HIGH (skip-grant itself is confirmed) with an unconfirmed UDF note, not CRITICAL.
func TestMySQLRootSkipGrantUnknownSFPStaysHigh(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nskip-grant-tables\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") || strings.Contains(reason, "CRITICAL") ||
		!strings.Contains(reason, "build-dependent") {
		t.Fatalf("unknown secure_file_priv keeps skip-grant HIGH with an unconfirmed note: %v %q", ex, reason)
	}
}

// secure_file_priv pointed at a directory that contains the plugin dir is still
// open to the UDF write.
func TestMySQLRootServerSecureFilePrivCoversPluginDir(t *testing.T) {
	e := rootMyProc(env(t), 401, "mariadbd").Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=/usr/lib64/mariadb\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") {
		t.Fatalf("secure_file_priv containing the plugin dir is open: %v %q", ex, reason)
	}
}

// No running server (config only): no uid to read, so no UDF posture at all.
func TestMySQLRootUDFNeedsRunningServer(t *testing.T) {
	e := env(t).Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("no running server: no UDF posture: %s", reason)
	}
}

// --- review round 3: connect target / role correctness in the exploit line ---

// A non-default TCP port must appear in the redis-cli command, not a bare -h.
func TestRedisNonDefaultPortInExploit(t *testing.T) {
	ex, reason := redis(t, "bind 127.0.0.1\nport 6380\n", debRedis6)
	if !ex || !strings.Contains(reason, "-p 6380") {
		t.Fatalf("non-default port must be carried into the client command: %v %q", ex, reason)
	}
}

// With plain TCP disabled (port 0) the client must target the Unix socket (-s),
// not -h 127.0.0.1 (which would fail with Connection refused).
func TestRedisUnixSocketInExploit(t *testing.T) {
	ex, reason := redis(t, "port 0\nunixsocket redis.sock\n", debRedis6)
	if !ex || !strings.Contains(reason, "-s 'redis.sock'") || strings.Contains(reason, "-h 127.0.0.1 ping") {
		t.Fatalf("socket-only Redis must connect via -s <socket>, not -h: %v %q", ex, reason)
	}
}

// A local trust rule that trusts a non-postgres role must drive psql with that
// role and no -h (local = Unix-domain socket); COPY ... TO PROGRAM is superuser-only.
func TestPgHbaLocalNonSuperuserRoleInExploit(t *testing.T) {
	ex, reason := pg(t, "local all postgres peer\nlocal appdb appuser trust\n")
	if !ex || !strings.Contains(reason, "-U appuser") {
		t.Fatalf("exploit must use the actually-trusted role: %v %q", ex, reason)
	}
	if strings.Contains(reason, "-h 127.0.0.1 -U appuser") {
		t.Fatalf("a local (socket) rule must not print -h: %q", reason)
	}
	if strings.Contains(reason, "TO PROGRAM") {
		t.Fatalf("non-superuser exploit must not claim COPY ... TO PROGRAM: %q", reason)
	}
}

// A superuser host trust rule keeps -h 127.0.0.1 -U postgres and the COPY note.
func TestPgHbaSuperuserHostExploitUnchanged(t *testing.T) {
	ex, reason := pg(t, "host all all 127.0.0.1/32 trust\n")
	if !ex || !strings.Contains(reason, "psql -h 127.0.0.1 -U postgres") || !strings.Contains(reason, "TO PROGRAM") {
		t.Fatalf("superuser host trust must keep -h/-U postgres and the COPY note: %v %q", ex, reason)
	}
}

// A replication-only trust rule must emit pg_basebackup, not a regular SQL psql query.
func TestPgHbaReplicationOnlyUsesPgBasebackup(t *testing.T) {
	ex, reason := pg(t, "host replication repluser 127.0.0.1/32 trust\n")
	if !ex || !strings.Contains(reason, "pg_basebackup -h 127.0.0.1 -U repluser") || strings.Contains(reason, "select current_user") {
		t.Fatalf("replication-only trust rule must use pg_basebackup, not psql select: %v %q", ex, reason)
	}
}

// Stopped Redis confirm must exit 0 even when requirepass is absent/commented, and
// running root-UDF confirm must verify the daemon PID's uid 0 via ps.
func TestStoppedRedisAndRootUDFConfirms(t *testing.T) {
	e := env(t).Write("/etc/redis/redis.conf", 0o644, "# requirepass foobared\nport 6379\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "|| echo 'no active requirepass/ACL line") {
		t.Fatalf("stopped Redis confirm must handle absent requirepass cleanly: %v %q", ex, reason)
	}

	e2 := rootMyProc(env(t), 401, "mariadbd").
		Mkdir("/usr/lib/mysql/plugin", 0o755).
		Write("/etc/my.cnf", 0o644, "[mysqld]\nsecure_file_priv=\n")
	ex2, reason2 := scan(e2.Target())
	if !ex2 || !strings.Contains(reason2, "ps -o uid=,user=,comm= -p 401") || !strings.Contains(reason2, "'/usr/lib/mysql/plugin'") {
		t.Fatalf("root-UDF confirm must check ps uid for PID 401 and detect Debian/Ubuntu plugin dir: %v %q", ex2, reason2)
	}
}
