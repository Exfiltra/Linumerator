package dbconfig

import (
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// redisServer is one running redis-server/valkey-server and what can be learned
// about its configuration without connecting to it.
//
// Redis rewrites its process title ("/usr/bin/redis-server 127.0.0.1:6380"), so
// the config path and command-line options are usually gone from
// /proc/<pid>/cmdline; what remains is the listen address. The config is then
// recovered from the systemd service the process belongs to (its ExecStart),
// or matched to a candidate config file by port.
type redisServer struct {
	p        proc
	argv0    string // the executable as shown in the title or argv
	ports    []int  // TCP ports shown in the rewritten title
	titled   bool   // the title was rewritten (it shows the listen address)
	conf     string // config file the server was started with, "" if none/unknown
	confFrom string // where conf was learned: "command line" or "systemd unit X"
	opts     string // command-line options as config lines ("port 6381\n...")
	// argvKnown: the full start command is known (intact argv, or the unit's
	// ExecStart), so a server with no config file runs on defaults + opts.
	argvKnown bool
}

// redisArgv splits a redis-server argv into the config file (the first argument
// when it is not an option) and the --option value... list as config lines.
func redisArgv(argv []string) (conf, opts string) {
	i := 1
	if len(argv) > 1 && !strings.HasPrefix(argv[1], "-") {
		conf, i = argv[1], 2
	}
	var lines []string
	for _, a := range argv[i:] {
		if strings.HasPrefix(a, "--") {
			lines = append(lines, strings.TrimPrefix(a, "--"))
		} else if len(lines) > 0 {
			lines[len(lines)-1] += " " + a
		}
	}
	if len(lines) > 0 {
		opts = strings.Join(lines, "\n") + "\n"
	}
	return conf, opts
}

func isRedisBinary(argv0 string) bool {
	b := path.Base(argv0)
	return b == "redis-server" || b == "valkey-server"
}

func redisServers(t probe.Target, procs []proc) []redisServer {
	var out []redisServer
	for _, p := range procs {
		if p.comm != "redis-server" && p.comm != "valkey-server" {
			continue
		}
		s := redisServer{p: p}
		var argv []string
		if len(p.args) > 0 && strings.Contains(p.args[0], " ") {
			// Rewritten title: "<exe> <addr>:<port> [mode]".
			f := strings.Fields(p.args[0])
			s.argv0, s.titled = f[0], true
			sentinel := false
			for _, w := range f[1:] {
				if w == "[sentinel]" {
					sentinel = true
				}
				if i := strings.LastIndex(w, ":"); i >= 0 {
					if n, err := strconv.Atoi(w[i+1:]); err == nil {
						s.ports = append(s.ports, n)
					}
				}
			}
			if sentinel {
				continue // Sentinel is not a data server (no CONFIG SET dir/keys)
			}
		} else if len(p.args) > 0 {
			argv = p.args
			s.argv0 = argv[0]
			if path.Base(argv[0]) == "redis-sentinel" || has(argv, "--sentinel") {
				continue
			}
			if len(argv) > 1 {
				s.conf, s.opts = redisArgv(argv)
				s.argvKnown = true
				if s.conf != "" {
					s.confFrom = "command line"
				}
			}
		}
		if s.conf == "" && !s.argvKnown {
			unit := unitOf(t, p.pid)
			if ua := unitExecStart(t, unit); len(ua) > 0 && isRedisBinary(ua[0]) {
				s.conf, s.opts = redisArgv(ua)
				s.argvKnown = true
				if s.conf != "" {
					s.confFrom = "systemd unit " + unit
				}
			}
		}
		if s.conf == "-" {
			s.conf = "" // config read from stdin: unknown
			s.argvKnown = false
		}
		if s.conf != "" && !strings.HasPrefix(s.conf, "/") {
			if cwd, err := os.Readlink(t.Path(fmt.Sprintf("/proc/%d/cwd", p.pid))); err == nil {
				s.conf = path.Join(cwd, s.conf)
			}
		}
		out = append(out, s)
	}
	return out
}

// identified reports whether anything ties the server to a configuration: a
// config path, a known command line, or the listen ports in its title. A server
// with none of these (an unrewritten bare "redis-server" title) may be using any
// candidate config.
func (s redisServer) identified() bool {
	return s.conf != "" || s.argvKnown || len(s.ports) > 0
}

func (s redisServer) listens(port int) bool {
	for _, p := range s.ports {
		if p == port {
			return true
		}
	}
	return false
}

func (s redisServer) user(t probe.Target) string {
	if s.p.uid == 0 {
		return "root"
	}
	if n := t.UserName(s.p.uid); n != "" {
		return n
	}
	return fmt.Sprintf("uid %d", s.p.uid)
}

// redisCandidateConfigs are config files that may belong to a running server
// with no recorded config path: the packaged paths and the usual per-instance
// layouts (/etc/redis/<name>.conf, /etc/redis-<name>.conf, /etc/valkey/*.conf).
// Sentinel configs are left out.
func redisCandidateConfigs(t probe.Target) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if seen[p] {
			return
		}
		seen[p] = true
		if _, ok, _ := t.StatFile(p); ok {
			out = append(out, p)
		}
	}
	for _, p := range []string{"/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf"} {
		add(p)
	}
	for _, d := range []string{"/etc/redis", "/etc/valkey"} {
		var names []string
		for _, e := range t.Entries(d) {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			add(path.Join(d, n))
		}
	}
	var names []string
	for _, e := range t.Entries("/etc") {
		n := e.Name()
		if !e.IsDir() && (strings.HasPrefix(n, "redis-") || strings.HasPrefix(n, "valkey-")) && strings.HasSuffix(n, ".conf") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		add(path.Join("/etc", n))
	}
	return out
}

// isSentinelConfig reports a Redis Sentinel config (it has sentinel directives).
func isSentinelConfig(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		if f := strings.Fields(raw); len(f) > 0 && strings.EqualFold(f[0], "sentinel") {
			return true
		}
	}
	return false
}

// redisPair is a config (file contents plus command-line options) and the
// running server that uses it; server is nil for a config no server uses.
type redisPair struct {
	path   string
	c      redisConfig
	server *redisServer
}

func scanRedis(t probe.Target, procs []proc) []probe.Finding {
	servers := redisServers(t, procs)
	var findings []probe.Finding
	var pairs []redisPair
	claimed := map[string]bool{}
	paired := make([]bool, len(servers))

	// 1. Servers whose config is known from their command line or service unit.
	for i := range servers {
		s := &servers[i]
		switch {
		case s.conf != "":
			claimed[s.conf] = true
			content, err := t.Read(s.conf)
			if err != nil {
				findings = append(findings, redisUnconfirmed(t, *s, s.conf, "its config "+s.conf+" (from the "+s.confFrom+") could not be read"))
				paired[i] = true
				continue
			}
			pairs = append(pairs, redisPair{path: s.conf, c: evalRedis(t, content+"\n"+s.opts), server: s})
			paired[i] = true
		case s.argvKnown:
			// Started without a config file: defaults plus the command-line options.
			pairs = append(pairs, redisPair{path: fmt.Sprintf("/proc/%d/cmdline", s.p.pid), c: evalRedis(t, s.opts), server: s})
			paired[i] = true
		}
	}

	// 2. Candidate config files, matched to the remaining servers by port.
	for _, p := range redisCandidateConfigs(t) {
		if claimed[p] {
			continue
		}
		content, err := t.Read(p)
		if err != nil || isSentinelConfig(content) {
			continue
		}
		c := evalRedis(t, content)
		var match *redisServer
		for i := range servers {
			s := &servers[i]
			if s.conf != "" || s.argvKnown {
				continue
			}
			if len(s.ports) > 0 && !s.listens(c.port) {
				continue
			}
			// Prefer the most privileged server among those that may use it.
			if match == nil || (s.p.uid == 0 && match.p.uid != 0) {
				match = s
			}
			if len(s.ports) > 0 {
				paired[i] = true
			}
		}
		if match != nil {
			for i := range servers {
				if &servers[i] == match {
					paired[i] = true
				}
			}
		}
		pairs = append(pairs, redisPair{path: p, c: c, server: match})
	}

	// 3. Servers with no config this user can read: unconfirmed.
	for i, s := range servers {
		if !paired[i] {
			findings = append(findings, redisUnconfirmed(t, s, "", "no config file it uses could be found or read (it may run with command-line options only)"))
		}
	}

	for _, pr := range pairs {
		if f, ok := redisFinding(t, pr, len(servers) > 0); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

func redisClient(s *redisServer) string {
	if s != nil && strings.HasSuffix(s.p.comm, "-server") {
		return strings.TrimSuffix(s.p.comm, "-server") + "-cli"
	}
	return "redis-cli"
}

// redisFinding evaluates one config against the server that uses it.
func redisFinding(t probe.Target, pr redisPair, anyRunning bool) (probe.Finding, bool) {
	c, server, p := pr.c, pr.server, pr.path
	if c.aclUnread == "" && (!c.def.on || !c.def.nopass || c.def.cmds == "none") {
		return probe.Finding{}, false // authentication required, or the default user can do nothing
	}
	who, listenNote, reachable := redisWho(t, c)
	if !reachable {
		return probe.Finding{}, false // no other local user can connect to the server at all
	}
	sev := probe.SevMedium
	gains := "unauthenticated Redis access"
	effect := "connect to Redis with no password and read/alter all keys"
	evidence := "leaves the default user enabled with no password (no requirepass, no ACL password)"
	rootPath := false
	if server != nil && server.p.uid == 0 && c.def.cmds == "all" && c.aclUnread == "" {
		if how, ok := redisRootPath(t, c, server.p); ok {
			sev = probe.SevHigh
			rootPath = true
			gains = "root (via the Redis server)"
			effect = fmt.Sprintf("connect to the unauthenticated server (PID %d, %s running as root) and use %s for code execution as root", server.p.pid, server.p.comm, how)
		} else {
			effect = fmt.Sprintf("connect to the unauthenticated server (PID %d, %s running as root) with no password and read/alter all keys; %s", server.p.pid, server.p.comm, how)
		}
	} else if server != nil {
		effect = fmt.Sprintf("connect to the unauthenticated server (PID %d, %s running as %s) with no password and read/alter all keys", server.p.pid, server.p.comm, server.user(t))
	}
	if server != nil && server.confFrom != "" {
		evidence += "; used by PID " + strconv.Itoa(server.p.pid) + " (config from its " + server.confFrom + ")"
	} else if server != nil && len(server.ports) > 0 {
		evidence += fmt.Sprintf("; used by PID %d (listening on port %d)", server.p.pid, c.port)
	} else if server != nil && server.argvKnown {
		evidence = "PID " + strconv.Itoa(server.p.pid) + " runs with no config file; its default user is enabled with no password (no --requirepass)"
	}
	if c.def.cmds == "some" {
		evidence += "; the default user's commands are restricted (verify whether CONFIG/MODULE are allowed)"
	}
	if c.aclUnread != "" {
		evidence = "uses aclfile " + c.aclUnread + ", which could not be read; the default user may be unauthenticated - unconfirmed"
		sev = probe.SevLow
	}
	if listenNote != "" {
		evidence += "; " + listenNote
	}
	if c.exposed && (c.port != 0 || c.tlsPort != 0) {
		evidence += "; protected-mode/bind also exposes it beyond localhost"
	}
	client := redisClient(server)
	conn := "-h 127.0.0.1"
	switch {
	case c.port != 0 && c.port != 6379:
		conn = fmt.Sprintf("-h 127.0.0.1 -p %d", c.port)
	case c.port == 0 && c.unixsocket != "":
		conn = "-s " + probe.ShellQuote(c.unixsocket)
	}
	as := "the server's user"
	switch {
	case server != nil && rootPath:
		as = "root"
	case server != nil:
		as = server.user(t)
	}
	exploit := client + " " + conn + " ping   # PONG with no AUTH"
	if server == nil || server.p.uid != 0 || rootPath {
		exploit += "; then CONFIG SET dir / dbfilename writes an SSH key or cron job as " + as
	}
	fixIn := p
	if strings.HasPrefix(p, "/proc/") {
		fixIn = "the server's config (it runs with command-line options only)"
	}
	f := probe.Finding{
		Path:     p,
		Evidence: evidence,
		Actor:    who,
		Gains:    gains,
		Effect:   effect,
		Command:  "set a strong requirepass (or an ACL password for the default user) in " + fixIn + " and run the server as a non-root user",
		Confirm:  client + " " + conn + " CONFIG GET requirepass   # empty value = no auth",
		Exploit:  exploit,
		Sev:      sev,
	}
	if server == nil {
		if anyRunning {
			f.Sev = probe.SevLow
			f.Effect += fmt.Sprintf(" - inert: no running redis-server/valkey-server uses this config (none listens on port %d or was started with it)", c.port)
			f.Exploit = ""
		} else {
			f = inert(f, "redis-server/valkey-server")
		}
		f.Confirm = "grep -nE '^[[:space:]]*(requirepass|user[[:space:]]+default|aclfile)' " + probe.ShellQuote(p) + " || echo 'no active requirepass/ACL line (unauthenticated default)'"
	}
	return f, true
}

// redisUnconfirmed reports a running server whose configuration the scanning user
// cannot read (EL9 keeps /etc/redis 0750 redis:root) or that was started with
// command-line options only (the title rewrite hides them). The scanner does not
// connect, so whether the default user needs a password is left to the confirm.
func redisUnconfirmed(t probe.Target, s redisServer, conf, reason string) probe.Finding {
	port := 6379
	if len(s.ports) > 0 {
		port = s.ports[0]
	}
	client := redisClient(&s)
	conn := fmt.Sprintf("-h 127.0.0.1 -p %d", port)
	listen := ""
	if len(s.ports) > 0 {
		listen = fmt.Sprintf(", listening on port %d", port)
	}
	p := conf
	if p == "" {
		p = fmt.Sprintf("/proc/%d/cmdline", s.p.pid)
	}
	effect := "if its default user has no password: connect and read/alter all keys"
	if s.p.uid == 0 {
		how, ok := redisRootPath(t, redisConfig{}, s.p)
		if ok {
			effect += "; it runs as root and " + how + " gives code execution as root"
		} else {
			effect += "; it runs as root, but " + how
		}
	}
	actor := "any local user"
	if len(s.ports) > 0 && port == 0 {
		actor = "local users who can reach its Unix socket"
	}
	return probe.Finding{
		Path:     p,
		Evidence: fmt.Sprintf("%s PID %d (running as %s%s) is running, but %s; whether its default user requires a password is unconfirmed", s.p.comm, s.p.pid, s.user(t), listen, reason),
		Actor:    actor,
		Gains:    "unauthenticated Redis access (unconfirmed)",
		Effect:   effect,
		Command:  "make sure the server's config sets a strong requirepass (or an ACL password for the default user), and run it as a non-root user",
		Confirm:  client + " " + conn + " ping; " + client + " " + conn + " CONFIG GET requirepass   # PONG and an empty requirepass = no auth",
		Sev:      probe.SevLow,
	}
}
