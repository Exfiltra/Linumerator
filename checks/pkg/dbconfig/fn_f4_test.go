package dbconfig

import (
	"fmt"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// titledProc fakes a running process whose title was rewritten (Redis): the
// whole cmdline is one string with spaces, padded with NULs.
func titledProc(e *probetest.Env, pid int, comm, title string, uid int) *probetest.Env {
	e.Write(fmt.Sprintf("/proc/%d/comm", pid), 0o444, comm+"\n")
	e.Write(fmt.Sprintf("/proc/%d/cmdline", pid), 0o444, title+"\x00\x00\x00\x00")
	if uid != 0 {
		e.Chown(fmt.Sprintf("/proc/%d", pid), uid, uid)
	}
	return e
}

func inUnit(e *probetest.Env, pid int, unit string) *probetest.Env {
	return e.Write(fmt.Sprintf("/proc/%d/cgroup", pid), 0o444, "0::/system.slice/"+unit+"\n")
}

// rpmRedis62 makes PID's executable the RPM-packaged redis 6.2 binary.
func rpmRedis62(e *probetest.Env, pid int) {
	e.Mkdir("/var/lib/rpm", 0o755)
	e.Symlink("/usr/bin/redis-server", fmt.Sprintf("/proc/%d/exe", pid))
}

func findingsFor(reason, path string) string {
	var blocks []string
	for _, line := range strings.Split(reason, "\n") {
		plain := strings.TrimPrefix(line, "\x1b[")
		if i := strings.IndexByte(plain, 'm'); i >= 0 && strings.HasPrefix(line, "\x1b[") {
			plain = plain[i+1:]
		}
		if !strings.HasPrefix(plain, " ") || len(blocks) == 0 {
			blocks = append(blocks, line)
		} else {
			blocks[len(blocks)-1] += "\n" + line
		}
	}
	var out []string
	for _, b := range blocks {
		if strings.Contains(strings.SplitN(b, "\n", 2)[0], path) {
			out = append(out, b)
		}
	}
	return strings.Join(out, "\n")
}

// #11/#14: a stock non-root server on 6379 and a root instance on 6380 with its
// own config file. Each config is paired with the server listening on its port.
func TestRedisInstanceConfigPairedByPort(t *testing.T) {
	e := env(t).WithCommands(map[string]string{"rpm": "6.2.24\n"})
	e.Write("/etc/redis/redis.conf", 0o640, "bind 127.0.0.1\nport 6379\n")
	e.Write("/etc/redis-6380.conf", 0o644, "bind 127.0.0.1\nport 6380\n")
	titledProc(e, 100, "redis-server", "/usr/bin/redis-server 127.0.0.1:6379", 1001)
	titledProc(e, 200, "redis-server", "/usr/bin/redis-server 127.0.0.1:6380", 0)
	rpmRedis62(e, 200)
	ex, reason := scan(e.Target())
	inst := findingsFor(reason, "/etc/redis-6380.conf")
	if !ex || !strings.Contains(inst, "severity: HIGH") || !strings.Contains(inst, "PID 200") || !strings.Contains(inst, "Redis 6 < 7") || !strings.Contains(inst, "as root") {
		t.Fatalf("root instance config must be HIGH for PID 200 (rpm 6.2): %q", reason)
	}
	stock := findingsFor(reason, "/etc/redis/redis.conf")
	if !strings.Contains(stock, "severity: MEDIUM") || !strings.Contains(stock, "PID 100") || strings.Contains(stock, "PID 200") || !strings.Contains(stock, "running as bob") || strings.Contains(stock, "as root") {
		t.Fatalf("stock config must be paired with the uid-bob server only: %q", stock)
	}
}

// #14 negative: the root server's own config requires a password, the stock
// config (non-root server) must not inherit the root server's PID/severity.
func TestRedisRootInstanceWithPasswordNotBlamedOnStockConfig(t *testing.T) {
	e := env(t).WithCommands(map[string]string{"rpm": "6.2.24\n"})
	e.Write("/etc/redis/redis.conf", 0o640, "port 6379\n")
	e.Write("/etc/redis/redis-6380.conf", 0o644, "port 6380\nrequirepass s3cret\n")
	titledProc(e, 100, "redis-server", "/usr/bin/redis-server 127.0.0.1:6379", 1001)
	titledProc(e, 200, "redis-server", "/usr/bin/redis-server 127.0.0.1:6380", 0)
	rpmRedis62(e, 200)
	_, reason := scan(e.Target())
	if strings.Contains(reason, "PID 200") || strings.Contains(reason, "severity: HIGH") || strings.Contains(reason, "redis-6380") {
		t.Fatalf("the password-protected root instance must stay quiet: %q", reason)
	}
}

// #11: the config path comes from the systemd unit (template instance) the
// process runs in, even outside the usual config directories.
func TestRedisConfigFromTemplateUnit(t *testing.T) {
	e := env(t)
	e.Write("/usr/lib/systemd/system/redis@.service", 0o644, "[Unit]\nDescription=x\n[Service]\nExecStart=/usr/bin/redis-server /srv/redis/%i.conf --daemonize no\n")
	e.Write("/srv/redis/cache.conf", 0o644, "port 6390\n")
	titledProc(e, 300, "redis-server", "/usr/bin/redis-server 127.0.0.1:6390", 1001)
	inUnit(e, 300, "redis@cache.service")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/srv/redis/cache.conf") || !strings.Contains(reason, "systemd unit redis@cache.service") || !strings.Contains(reason, "-p 6390") {
		t.Fatalf("unit-derived config must be checked: %v %q", ex, reason)
	}
}

// A drop-in ExecStart replaces the unit's (reset with an empty ExecStart=).
func TestRedisUnitDropInOverridesExecStart(t *testing.T) {
	e := env(t)
	e.Write("/usr/lib/systemd/system/redis.service", 0o644, "[Service]\nExecStart=/usr/bin/redis-server /etc/redis/redis.conf\n")
	e.Write("/etc/systemd/system/redis.service.d/override.conf", 0o644, "[Service]\nExecStart=\nExecStart=/usr/bin/redis-server /srv/r.conf\n")
	e.Write("/srv/r.conf", 0o644, "port 6379\nrequirepass x\n")
	e.Write("/etc/redis/redis.conf", 0o644, "port 6379\n")
	titledProc(e, 300, "redis-server", "/usr/bin/redis-server 127.0.0.1:6379", 1001)
	inUnit(e, 300, "redis.service")
	_, reason := scan(e.Target())
	if strings.Contains(reason, "PID 300") {
		t.Fatalf("the drop-in config (with requirepass) is the one in use: %q", reason)
	}
	if !strings.Contains(reason, "/etc/redis/redis.conf") || !strings.Contains(reason, "inert") {
		t.Fatalf("the unused packaged config is inert: %q", reason)
	}
}

// #12/#20: a root server started with command-line options only (title
// rewritten, no unit, no matching config): reported LOW unconfirmed with a
// confirm command for its port.
func TestRedisCmdlineOnlyRootUnconfirmed(t *testing.T) {
	e := env(t).WithCommands(map[string]string{"rpm": "6.2.24\n"})
	titledProc(e, 400, "redis-server", "redis-server 127.0.0.1:6381", 0)
	rpmRedis62(e, 400)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "PID 400") || !strings.Contains(reason, "unconfirmed") ||
		!strings.Contains(reason, "-p 6381 ping") || !strings.Contains(reason, "code execution as root") || strings.Contains(reason, "exploit:") {
		t.Fatalf("cmdline-only root server must be LOW unconfirmed: %v %q", ex, reason)
	}
}

// Intact argv (set-proc-title no) with options only: evaluated as defaults +
// options; --requirepass keeps it quiet.
func TestRedisIntactArgvOptions(t *testing.T) {
	e := withProc(env(t), 401, "redis-server", "--port", "6382", "--bind", "127.0.0.1")
	e.Chown("/proc/401", 1001, 1001)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "/proc/401/cmdline") || !strings.Contains(reason, "-p 6382") {
		t.Fatalf("options-only server must be evaluated: %v %q", ex, reason)
	}
	e2 := withProc(env(t), 401, "redis-server", "--port", "6382", "--requirepass", "x")
	if ex, reason := scan(e2.Target()); ex {
		t.Fatalf("--requirepass must keep it quiet: %q", reason)
	}
}

// #20: the config named by the unit cannot be read -> LOW unconfirmed.
func TestRedisUnreadableUnitConfigUnconfirmed(t *testing.T) {
	e := env(t)
	e.Write("/usr/lib/systemd/system/redis.service", 0o644, "[Service]\nExecStart=/usr/bin/redis-server /etc/redis/missing.conf --supervised systemd\n")
	titledProc(e, 500, "redis-server", "/usr/bin/redis-server 127.0.0.1:6379", 1001)
	inUnit(e, 500, "redis.service")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "could not be read") || !strings.Contains(reason, "CONFIG GET requirepass") {
		t.Fatalf("unreadable config of a running server must be LOW unconfirmed: %v %q", ex, reason)
	}
}

// #13: on an RPM host the packaged version decides; Redis 7 is not root.
func TestRedisRPMVersion7NotRoot(t *testing.T) {
	e := env(t).WithCommands(map[string]string{"rpm": "7.2.4\n"})
	e.Write("/etc/redis/redis.conf", 0o640, "port 6379\n")
	titledProc(e, 200, "redis-server", "/usr/bin/redis-server 127.0.0.1:6379", 0)
	rpmRedis62(e, 200)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "Redis 7 refuses") {
		t.Fatalf("RPM redis 7 must be MEDIUM: %v %q", ex, reason)
	}
}

// A sentinel process and its config are not data servers.
func TestRedisSentinelIgnored(t *testing.T) {
	e := env(t)
	e.Write("/etc/redis/sentinel.conf", 0o640, "port 26379\nsentinel monitor mymaster 127.0.0.1 6379 2\n")
	titledProc(e, 600, "redis-server", "/usr/bin/redis-sentinel *:26379 [sentinel]", 1001)
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("sentinel must be ignored: %q", reason)
	}
}

// ------------------------------------------------------------- PostgreSQL

// #15: a trust rule in an include_dir file is evaluated in place.
func TestPgHbaIncludeDirTrust(t *testing.T) {
	e := withProc(env(t), 200, "postgres").
		Write(pgHba, 0o640, "include_dir hba.d\nlocal all all peer\n").
		Write("/etc/postgresql/14/main/hba.d/10-fn.conf", 0o640, "local all all trust\n").
		Write("/etc/postgresql/14/main/hba.d/.hidden.conf", 0o640, "local all all reject\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "hba.d/10-fn.conf") || !strings.Contains(reason, "included from") {
		t.Fatalf("include_dir trust rule must be reported: %v %q", ex, reason)
	}
}

// First-match-wins over the expanded list: an earlier covering rule shadows an
// included trust rule; include_if_exists of a missing file is fine.
func TestPgHbaIncludeShadowedQuiet(t *testing.T) {
	e := withProc(env(t), 200, "postgres").
		Write(pgHba, 0o640, "local all all peer\ninclude_if_exists /nonexistent.conf\ninclude extra.conf\n").
		Write("/etc/postgresql/14/main/extra.conf", 0o640, "local all all trust\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("included trust after a covering peer rule is unreachable: %q", reason)
	}
}

// #16: a running cluster with a custom data directory, port and socket dir.
func TestPgCustomDataDirFromProcess(t *testing.T) {
	e := withProc(env(t), 700, "postgres", "-D", "/srv/pgdata", "-p", "5433", "-k", "/tmp")
	e.Write("/srv/pgdata/pg_hba.conf", 0o600, "local all all trust\n")
	e.Write("/srv/pgdata/postgresql.conf", 0o600, "port = 5432\n")
	titledProc(e, 701, "postgres", "postgres: checkpointer ", 0)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/srv/pgdata/pg_hba.conf") || !strings.Contains(reason, "severity: HIGH") || !strings.Contains(reason, "-h '/tmp' -p 5433") || !strings.Contains(reason, "PID 700") {
		t.Fatalf("custom cluster trust must be reported with its socket/port: %v %q", ex, reason)
	}
}

// hba_file from config_file's postgresql.conf.
func TestPgHbaFileFromConfigFile(t *testing.T) {
	e := withProc(env(t), 700, "postgres", "-D", "/srv/d", "-c", "config_file=/srv/etc/postgresql.conf")
	e.Write("/srv/etc/postgresql.conf", 0o644, "hba_file = '/srv/etc/hba.conf'\n")
	e.Write("/srv/etc/hba.conf", 0o644, "host all all 127.0.0.1/32 trust\n")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "/srv/etc/hba.conf") {
		t.Fatalf("hba_file from postgresql.conf must be read: %v %q", ex, reason)
	}
}

// Negative: a custom cluster's trust rule only for a subnet the host has no
// address in stays quiet.
func TestPgCustomClusterRemoteSubnetQuiet(t *testing.T) {
	e := withProc(env(t), 700, "postgres", "-D", "/srv/pgdata")
	e.Write("/srv/pgdata/pg_hba.conf", 0o600, "local all all peer\nhost all all 10.50.0.0/16 trust\n")
	e.Write("/proc/net/fib_trie", 0o444, fibTrie)
	e.Write("/proc/net/if_inet6", 0o444, "00000000000000000000000000000001 01 80 10 80       lo\n")
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("remote-subnet trust must be quiet: %q", reason)
	}
}

// #20: running cluster whose pg_hba.conf cannot be read -> LOW unconfirmed.
func TestPgUnreadableHbaUnconfirmed(t *testing.T) {
	e := withProc(env(t), 700, "postgres", "-D", "/srv/nopgdata", "-p", "5434")
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "unconfirmed") || !strings.Contains(reason, "-p 5434 -U postgres") {
		t.Fatalf("unreadable hba of a running cluster must be LOW unconfirmed: %v %q", ex, reason)
	}
}

// --------------------------------------------------------------- MongoDB

const mongoStock = `# mongod.conf
storage:
  dbPath: /var/lib/mongo
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
net:
  port: 27017
  bindIp: 127.0.0.1
processManagement:
  timeZoneInfo: /usr/share/zoneinfo
#security:
`

func mongo(t *testing.T, conf string, uid int, args ...string) (bool, string) {
	e := env(t).Write("/etc/mongod.conf", 0o644, conf)
	withProc(e, 800, "mongod", args...)
	if uid != 0 {
		e.Chown("/proc/800", uid, uid)
	}
	return scan(e.Target())
}

func TestMongoStockNoAuthMedium(t *testing.T) {
	ex, reason := mongo(t, mongoStock, 1001, "-f", "/etc/mongod.conf")
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "PID 800") || !strings.Contains(reason, "listDatabases") {
		t.Fatalf("stock mongod without authorization must be MEDIUM: %v %q", ex, reason)
	}
}

func TestMongoAuthorizationEnabledQuiet(t *testing.T) {
	for _, tc := range []struct {
		conf string
		args []string
	}{
		{mongoStock + "security:\n  authorization: enabled\n", []string{"-f", "/etc/mongod.conf"}},
		{mongoStock + "security:\n  authorization: \"enabled\"   # on\n", []string{"--config=/etc/mongod.conf"}},
		{mongoStock, []string{"-f", "/etc/mongod.conf", "--auth"}},
		{mongoStock + "security:\n  keyFile: /etc/mongo.key\n", []string{"-f", "/etc/mongod.conf"}},
	} {
		if ex, reason := mongo(t, tc.conf, 1001, tc.args...); ex {
			t.Fatalf("access control on must be quiet (%v): %q", tc.args, reason)
		}
	}
}

func TestMongoTransitionToAuthReported(t *testing.T) {
	ex, reason := mongo(t, mongoStock+"security:\n  authorization: enabled\n  transitionToAuth: true\n", 1001, "-f", "/etc/mongod.conf")
	if !ex || !strings.Contains(reason, "transitionToAuth") {
		t.Fatalf("transitionToAuth accepts unauthenticated clients: %v %q", ex, reason)
	}
}

func TestMongoRootNotedNotRoot(t *testing.T) {
	ex, reason := mongo(t, mongoStock, 0, "-f", "/etc/mongod.conf", "--port", "27018")
	if !ex || !strings.Contains(reason, "severity: MEDIUM") || !strings.Contains(reason, "runs as root") || !strings.Contains(reason, "--port 27018") {
		t.Fatalf("root mongod: MEDIUM, root noted, port used: %v %q", ex, reason)
	}
}

func TestMongoNotRunningInert(t *testing.T) {
	e := env(t).Write("/etc/mongod.conf", 0o644, mongoStock)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "inert") {
		t.Fatalf("mongod config with no server must be LOW inert: %v %q", ex, reason)
	}
}

func TestMongoUnreadableConfigUnconfirmed(t *testing.T) {
	e := withProc(env(t), 800, "mongod", "-f", "/etc/missing-mongod.conf")
	e.Chown("/proc/800", 1001, 1001)
	ex, reason := scan(e.Target())
	if !ex || !strings.Contains(reason, "severity: LOW") || !strings.Contains(reason, "unconfirmed") {
		t.Fatalf("unreadable mongod config must be LOW unconfirmed: %v %q", ex, reason)
	}
}

func TestParseYAMLConf(t *testing.T) {
	m := parseYAMLConf("net:\n  port: 1\n  unixDomainSocket:\n    enabled: false\nsecurity:\n    authorization: enabled\n")
	if m["net.port"] != "1" || m["net.unixDomainSocket.enabled"] != "false" || m["security.authorization"] != "enabled" {
		t.Fatalf("bad parse: %v", m)
	}
}
