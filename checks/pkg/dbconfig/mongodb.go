package dbconfig

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// MongoDB: mongod starts with access control disabled unless
// security.authorization is "enabled" (or --auth is given, or a keyFile is set,
// which turns it on). Without it any client that can connect - every local user
// over loopback TCP - is a database administrator (listDatabases, read/write
// every collection, create users) with no credentials.

const mongodDefaultConf = "/etc/mongod.conf"

// parseYAMLConf flattens the block-mapping subset of YAML used by mongod config
// files into dotted keys ("security.authorization" -> "enabled"). Lists, flow
// collections and multi-line scalars are not interpreted; dotted keys written
// inline ("security.authorization: enabled" is not valid for mongod) are kept as
// written.
func parseYAMLConf(content string) map[string]string {
	out := map[string]string{}
	type level struct {
		indent int
		key    string
	}
	var stack []level
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, " \t\r")
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") || trimmed == "---" {
			continue
		}
		indent := len(line) - len(trimmed)
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		k = strings.Trim(strings.TrimSpace(k), `"'`)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		full := k
		if len(stack) > 0 {
			full = stack[len(stack)-1].key + "." + k
		}
		if v == "" {
			stack = append(stack, level{indent, full})
			continue
		}
		out[full] = v
	}
	return out
}

// mongodArgs reads a mongod command line: the config file (-f/--config) and the
// options that bear on access control and listeners.
type mongodArgs struct {
	conf                string
	auth, noauth        bool
	keyFile             bool
	port                int
	bindIP              string
	bindAll, noUnixSock bool
}

func parseMongodArgs(argv []string) mongodArgs {
	var m mongodArgs
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		name, val, hasVal := strings.Cut(a, "=")
		next := func() string {
			if hasVal {
				return val
			}
			if i+1 < len(argv) {
				i++
				return argv[i]
			}
			return ""
		}
		switch name {
		case "-f", "--config":
			m.conf = next()
		case "--auth":
			m.auth = true
		case "--noauth":
			m.noauth = true
		case "--keyFile":
			m.keyFile = next() != ""
		case "--port":
			m.port, _ = strconv.Atoi(next())
		case "--bind_ip":
			m.bindIP = next()
		case "--bind_ip_all":
			m.bindAll = true
		case "--nounixsocket":
			m.noUnixSock = true
		}
	}
	return m
}

// mongoAuth decides whether access control is on from the config and command
// line. why names what decided it.
func mongoAuth(conf map[string]string, a mongodArgs) (on bool, why string) {
	transition := strings.EqualFold(conf["security.transitionToAuth"], "true")
	switch {
	case a.noauth:
		return false, "started with --noauth"
	case a.auth:
		return true, "--auth"
	case strings.EqualFold(conf["security.authorization"], "enabled"):
		if transition {
			return false, "security.transitionToAuth: true accepts unauthenticated connections"
		}
		return true, "security.authorization: enabled"
	case conf["security.keyFile"] != "" || a.keyFile || strings.EqualFold(conf["security.clusterAuthMode"], "x509"):
		if transition {
			return false, "security.transitionToAuth: true accepts unauthenticated connections"
		}
		return true, "a keyFile/x509 cluster auth enables access control"
	case strings.EqualFold(conf["security.authorization"], "disabled"):
		return false, "security.authorization: disabled"
	}
	return false, "no security.authorization: enabled (access control is off by default)"
}

func scanMongo(t probe.Target, procs []proc) []probe.Finding {
	var findings []probe.Finding
	seenConf := map[string]bool{}
	running := false
	for _, p := range procs {
		if p.comm != "mongod" || len(p.args) == 0 {
			continue
		}
		running = true
		a := parseMongodArgs(p.args)
		user := "root"
		if p.uid != 0 {
			if user = t.UserName(p.uid); user == "" {
				user = fmt.Sprintf("uid %d", p.uid)
			}
		}
		conf := map[string]string{}
		where := fmt.Sprintf("/proc/%d/cmdline", p.pid)
		if a.conf != "" {
			cf := a.conf
			if !strings.HasPrefix(cf, "/") {
				cf = path.Join("/", cf) // relative to an unknown cwd; best effort
			}
			seenConf[cf] = true
			where = cf
			content, err := t.Read(cf)
			if err != nil && !a.auth && !a.noauth {
				findings = append(findings, mongoUnconfirmed(p, user, cf, a))
				continue
			}
			conf = parseYAMLConf(content)
		}
		on, why := mongoAuth(conf, a)
		if on {
			continue
		}
		port := a.port
		if port == 0 {
			port, _ = strconv.Atoi(conf["net.port"])
		}
		if port == 0 {
			port = 27017
		}
		findings = append(findings, mongoFinding(t, where, why, port, &p, user))
	}
	// A config no running mongod uses (or with none running): inert.
	if !seenConf[mongodDefaultConf] {
		if content, err := t.Read(mongodDefaultConf); err == nil {
			conf := parseYAMLConf(content)
			if on, why := mongoAuth(conf, mongodArgs{}); !on {
				port, _ := strconv.Atoi(conf["net.port"])
				if port == 0 {
					port = 27017
				}
				f := mongoFinding(t, mongodDefaultConf, why, port, nil, "")
				if running {
					f.Sev = probe.SevLow
					f.Effect += " - inert: no running mongod was started with this config"
					f.Exploit = ""
				} else {
					f = inert(f, "mongod")
				}
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func mongoFinding(t probe.Target, where, why string, port int, p *proc, user string) probe.Finding {
	conn := ""
	if port != 27017 {
		conn = fmt.Sprintf(" --port %d", port)
	}
	effect := "connect to MongoDB with no credentials as a database administrator: read/alter every database and create users"
	evidence := "runs MongoDB with access control off: " + why
	if p != nil {
		evidence = fmt.Sprintf("mongod PID %d (running as %s, port %d) has access control off: %s", p.pid, user, port, why)
		effect = fmt.Sprintf("connect to the mongod (PID %d, running as %s) with no credentials as a database administrator: read/alter every database and create users", p.pid, user)
		if p.uid == 0 {
			effect += "; the server runs as root (no known MongoDB command turns this into code execution, so root is not claimed)"
		}
	}
	confirm := "mongosh --quiet" + conn + " --eval 'db.adminCommand({listDatabases:1}).ok'   # 1 with no credentials = no access control"
	if !strings.HasPrefix(where, "/proc/") {
		confirm = "grep -nA3 '^security:' " + probe.ShellQuote(where) + " || echo 'no security section (authorization off by default)'; " + confirm
	}
	return probe.Finding{
		Path:     where,
		Evidence: evidence,
		Actor:    "any local user",
		Gains:    "MongoDB database administrator (no authentication)",
		Effect:   effect,
		Command:  "create an admin user, then set 'security: authorization: enabled' in the mongod config and restart mongod",
		Confirm:  confirm,
		Exploit:  "mongosh --quiet" + conn + " --eval 'db.adminCommand({listDatabases:1})'   # lists every database with no credentials",
		Sev:      probe.SevMedium,
	}
}

// mongoUnconfirmed reports a running mongod whose config cannot be read.
func mongoUnconfirmed(p proc, user, conf string, a mongodArgs) probe.Finding {
	port := a.port
	if port == 0 {
		port = 27017
	}
	conn := ""
	if port != 27017 {
		conn = fmt.Sprintf(" --port %d", port)
	}
	return probe.Finding{
		Path:     conf,
		Evidence: fmt.Sprintf("mongod PID %d (running as %s) is running, but its config %s could not be read; whether access control (security.authorization) is on is unconfirmed", p.pid, user, conf),
		Actor:    "any local user",
		Gains:    "MongoDB database administrator (unconfirmed)",
		Effect:   "if access control is off: connect with no credentials and read/alter every database",
		Command:  "make sure the mongod config sets 'security: authorization: enabled'",
		Confirm:  "mongosh --quiet" + conn + " --eval 'db.adminCommand({listDatabases:1}).ok'   # 1 with no credentials = no access control",
		Sev:      probe.SevLow,
	}
}
