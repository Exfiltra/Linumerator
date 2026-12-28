// Package dbconfig implements check T-27: local database servers configured to
// accept a local connection with no password. It reads configuration files and
// /proc only, and never connects to a database (gap item G-10).
//
// Three passwordless conditions are reported:
//
//   - PostgreSQL pg_hba.conf with a "trust" rule that a connection can actually
//     reach. pg_hba is first-match-wins, so a trust rule that an earlier rule fully
//     covers is never used and is not reported. Superuser access (COPY ... PROGRAM:
//     code execution as the postgres OS user) needs the postgres role to reach the
//     trust rule.
//   - Redis/Valkey whose default user is enabled, has no password (nopass, no
//     requirepass) and may run commands - evaluated through requirepass, "user
//     default" rules, an aclfile, and one level of include. When the server runs
//     as root, CONFIG SET dir/dbfilename (or a module load) is root code execution.
//   - MySQL/MariaDB started with skip-grant-tables, which disables authentication:
//     any local user connects as root@localhost. Read from server option groups
//     ([mysqld], [server], [mariadb], ...) and from a running mysqld's command line.
//
// A configuration finding whose server is not running is inert and reported LOW;
// it becomes reachable as soon as the service starts.
//
// Documentation: docs/T-27-database-trust.md
package dbconfig

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// Check reports local databases that accept a passwordless local connection.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	procs := listProcs(t)
	var findings []probe.Finding
	findings = append(findings, scanPgHba(t, procs)...)
	findings = append(findings, scanRedis(t, procs)...)
	findings = append(findings, scanMySQL(t, procs)...)
	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// proc is one running process, from /proc (comm, owner, argv).
type proc struct {
	pid  int
	comm string
	uid  int
	args []string
}

func listProcs(t probe.Target) []proc {
	var out []proc
	for _, e := range t.Entries("/proc") {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		comm, err := t.Read(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil {
			continue
		}
		perm, err := t.Stat(fmt.Sprintf("/proc/%d", pid))
		if err != nil {
			continue
		}
		p := proc{pid: pid, comm: strings.TrimSpace(comm), uid: perm.UID}
		if cl, err := t.Read(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
			p.args = strings.Split(strings.TrimRight(cl, "\x00"), "\x00")
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pid < out[j].pid })
	return out
}

// running returns a process whose comm is one of names, preferring one that runs
// as root: several instances may run (e.g. a packaged non-root service and a
// second instance started as root), and a process cannot be tied to its config
// file (Redis/Valkey rewrite their process title), so the most privileged
// instance decides what an unauthenticated client can reach.
func running(procs []proc, names ...string) (proc, bool) {
	var found proc
	ok := false
	for _, p := range procs {
		for _, n := range names {
			if p.comm != n {
				continue
			}
			if p.uid == 0 {
				return p, true
			}
			if !ok {
				found, ok = p, true
			}
		}
	}
	return found, ok
}

// inert lowers a finding whose server is not running.
func inert(f probe.Finding, server string) probe.Finding {
	f.Sev = probe.SevLow
	f.Effect = f.Effect + " - inert while no " + server + " is running (none is)"
	return f
}

// ---------------------------------------------------------------- PostgreSQL

// pgHbaPaths are the common locations of pg_hba.conf across distributions and
// major versions. Version-numbered directories are expanded by listing.
func pgHbaPaths(t probe.Target) []string {
	var paths []string
	add := func(p string) {
		if _, ok, _ := t.StatFile(p); ok {
			paths = append(paths, p)
		}
	}
	add("/var/lib/pgsql/data/pg_hba.conf")
	add("/var/lib/postgres/data/pg_hba.conf")
	for _, ver := range t.Entries("/etc/postgresql") { // /etc/postgresql/<ver>/<cluster>/
		if ver.IsDir() {
			for _, cl := range t.Entries(path.Join("/etc/postgresql", ver.Name())) {
				if cl.IsDir() {
					add(path.Join("/etc/postgresql", ver.Name(), cl.Name(), "pg_hba.conf"))
				}
			}
		}
	}
	for _, ver := range t.Entries("/var/lib/pgsql") { // /var/lib/pgsql/<ver>/data/ (PGDG RPMs)
		if ver.IsDir() && ver.Name() != "data" {
			add(path.Join("/var/lib/pgsql", ver.Name(), "data", "pg_hba.conf"))
		}
	}
	return paths
}

// hbaRule is one parsed pg_hba.conf record.
type hbaRule struct {
	line   string
	ctype  string // local, host, hostssl, hostnossl, hostgssenc, hostnogssenc
	dbs    []string
	users  []string
	addr   string // "" for local
	method string
	opts   []string // auth options after the method, e.g. clientcert=verify-full
}

func parseHba(content string) []hbaRule {
	var rules []hbaRule
	for _, raw := range strings.Split(content, "\n") {
		line := raw
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		r := hbaRule{line: line, ctype: f[0]}
		switch {
		case f[0] == "local":
			if len(f) < 4 {
				continue
			}
			r.dbs, r.users, r.method, r.opts = splitList(f[1]), splitList(f[2]), f[3], f[4:]
		case strings.HasPrefix(f[0], "host"):
			if len(f) < 5 {
				continue
			}
			r.dbs, r.users, r.addr = splitList(f[1]), splitList(f[2]), f[3]
			mi := 4
			if !strings.Contains(f[3], "/") && net.ParseIP(f[3]) != nil {
				mi = 5 // address + separate netmask
				r.addr = withNetmask(f[3], f[4])
			}
			if len(f) <= mi {
				continue
			}
			r.method, r.opts = f[mi], f[mi+1:]
		default:
			continue // include directives and unknown record types
		}
		rules = append(rules, r)
	}
	return rules
}

// pgKeywords are the pg_hba database/user keywords. Quoted ("all") they are plain
// names - a database or role literally called all - so they keep their quotes here
// and never match the keyword.
var pgKeywords = map[string]bool{"all": true, "sameuser": true, "samerole": true, "samegroup": true, "replication": true}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		v = strings.TrimSpace(v)
		if q := strings.Trim(v, `"`); q != v {
			if pgKeywords[q] {
				out = append(out, `"`+q+`"`) // literal name, not the keyword
				continue
			}
			v = q
		}
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// coversType: an earlier rule of this type matches every connection of type l.
func coversType(e, l string) bool {
	return e == l || (e == "host" && strings.HasPrefix(l, "host"))
}

// coversDBs: e matches every database l names. "all" does not match replication.
func coversDBs(e, l []string) bool {
	for _, d := range l {
		if d == "replication" {
			if !has(e, "replication") {
				return false
			}
			continue
		}
		if !has(e, "all") && !has(e, d) {
			return false
		}
	}
	return true
}

// coversUser: e matches user u. Group (+role) and file (@file) entries are not
// resolved, so they never count as covering (the trust rule is kept).
func coversUser(e []string, u string) bool {
	return has(e, "all") || (u != "all" && has(e, u))
}

// withNetmask turns the pg_hba "ADDRESS NETMASK" column pair into CIDR form. A
// netmask that is not a contiguous prefix of the address's family is kept as
// written, which parsePgAddr treats as unknown (never covering, never covered).
func withNetmask(addr, mask string) string {
	ip, m := net.ParseIP(addr), net.ParseIP(mask)
	if ip == nil || m == nil {
		return addr + " " + mask
	}
	var ones, bits int
	if strings.Contains(addr, ":") == strings.Contains(mask, ":") {
		if strings.Contains(addr, ":") {
			ones, bits = net.IPMask(m.To16()).Size()
		} else if m4 := m.To4(); m4 != nil {
			ones, bits = net.IPMask(m4).Size()
		}
	}
	if bits == 0 {
		return addr + " " + mask
	}
	return addr + "/" + strconv.Itoa(ones)
}

// pgAddr is the set of client addresses a pg_hba ADDRESS column matches.
type pgAddr struct {
	kind   string       // "local", "all", "samehost", "samenet", "prefix", "name"
	prefix netip.Prefix // kind "prefix": masked, IPv4 or IPv6 (never mixed)
	name   string       // kind "name": a host name or .domain suffix, lowercased
}

func parsePgAddr(s string) pgAddr {
	switch strings.ToLower(s) {
	case "":
		return pgAddr{kind: "local"}
	case "all", "samehost", "samenet":
		return pgAddr{kind: strings.ToLower(s)}
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			// pg_hba compares (client & mask) with (address & mask).
			return pgAddr{kind: "prefix", prefix: p.Masked()}
		}
	}
	// A host name, a .suffix, or something unparsable: compared literally only.
	return pgAddr{kind: "name", name: strings.ToLower(s)}
}

var (
	loopback4 = netip.MustParsePrefix("127.0.0.0/8")
	host4     = netip.MustParsePrefix("127.0.0.1/32")
	host6     = netip.MustParsePrefix("::1/128")
)

// within reports whether every address of inner is also in outer. An IPv4 entry
// matches only IPv4 connections and an IPv6 entry only IPv6 ones (even in the
// IPv4-mapped range), so prefixes of different families never contain each other.
func within(inner, outer netip.Prefix) bool {
	if inner.Addr().Is4() != outer.Addr().Is4() {
		return false
	}
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

// coversAddr reports whether the earlier rule's address column e matches every
// client address the later rule's column l matches. It answers true only when
// that is certain: samehost/samenet are known to include only the loopback
// addresses (any other interface address is unknown here), and host names are
// equal only to themselves. An undecidable pair keeps the later rule reachable.
func coversAddr(e, l string) bool {
	ea, la := parsePgAddr(e), parsePgAddr(l)
	switch {
	case ea.kind == "local" || ea.kind == "all":
		return true // local rules only meet local rules (coversType)
	case la.kind == "prefix":
		switch ea.kind {
		case "prefix":
			return within(la.prefix, ea.prefix)
		case "samehost": // the server's own addresses: 127.0.0.1 and ::1 for certain
			return la.prefix == host4 || la.prefix == host6
		case "samenet": // subnets of the server's interfaces: lo's 127.0.0.0/8 and ::1
			return within(la.prefix, loopback4) || la.prefix == host6
		}
		return false
	case la.kind == "samehost":
		return ea.kind == "samehost" || ea.kind == "samenet"
	case la.kind == "samenet":
		return ea.kind == "samenet"
	case la.kind == "name":
		return ea.kind == "name" && ea.name == la.name
	}
	return false
}

// localNets is the set of addresses a local client can connect from: a local
// connection's source address is always one of the host's own addresses (an
// unprivileged user may bind any of them). ok is false when the address tables
// could not be read; callers then treat every address as reachable.
type localNets struct {
	prefixes []netip.Prefix
	ok       bool
}

// readLocalNets reads the LOCAL routes of /proc/net/fib_trie (IPv4 host
// addresses and local ranges such as 127.0.0.0/8) and /proc/net/if_inet6.
func readLocalNets(t probe.Target) localNets {
	n := localNets{prefixes: []netip.Prefix{loopback4, host6}}
	trie, err := t.Read("/proc/net/fib_trie")
	if err != nil {
		return n
	}
	var last netip.Addr
	for _, raw := range strings.Split(trie, "\n") {
		f := strings.Fields(raw)
		switch {
		case len(f) >= 2 && (f[0] == "|--" || f[0] == "+--"):
			a := f[1]
			if i := strings.IndexByte(a, '/'); i >= 0 {
				a = a[:i]
			}
			last, _ = netip.ParseAddr(a)
		case len(f) >= 3 && strings.HasPrefix(f[0], "/") && f[2] == "LOCAL" && last.IsValid():
			if bits, err := strconv.Atoi(f[0][1:]); err == nil {
				if p, err := last.Prefix(bits); err == nil {
					n.prefixes = append(n.prefixes, p)
				}
			}
		}
	}
	if v6, err := t.Read("/proc/net/if_inet6"); err == nil {
		for _, raw := range strings.Split(v6, "\n") {
			f := strings.Fields(raw)
			if len(f) == 0 || len(f[0]) != 32 {
				continue
			}
			var b [16]byte
			ok := true
			for i := 0; i < 16; i++ {
				v, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
				if err != nil {
					ok = false
					break
				}
				b[i] = byte(v)
			}
			if ok {
				n.prefixes = append(n.prefixes, netip.PrefixFrom(netip.AddrFrom16(b), 128))
			}
		}
	}
	n.ok = true
	return n
}

// reachable reports whether a pg_hba address column matches some address a local
// client can connect from. Keywords and host names are kept reachable.
func (n localNets) reachable(addr string) bool {
	a := parsePgAddr(addr)
	if a.kind != "prefix" || !n.ok {
		return true
	}
	for _, p := range n.prefixes {
		if p.Addr().Is4() == a.prefix.Addr().Is4() && p.Overlaps(a.prefix) {
			return true
		}
	}
	return false
}

// pgSSL reports whether the server that uses pg_hba file p has ssl = on, from
// postgresql.conf beside it (RHEL data directory) or in the same Debian config
// directory, following include_dir/include and postgresql.auto.conf in the data
// directory. known is false when a file that could set it cannot be read.
func pgSSL(t probe.Target, hba string) (on, known bool) {
	dir := path.Dir(hba)
	conf := path.Join(dir, "postgresql.conf")
	known = true
	dataDir := dir
	var walk func(file string, depth int)
	walk = func(file string, depth int) {
		content, err := t.Read(file)
		if err != nil {
			if depth == 0 || !os.IsNotExist(err) {
				known = false
			}
			return
		}
		for _, raw := range strings.Split(content, "\n") {
			line := raw
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			key, val, okKV := strings.Cut(line, "=")
			if !okKV {
				f := strings.Fields(line)
				if len(f) < 2 {
					continue
				}
				key, val = f[0], strings.Join(f[1:], " ")
			}
			key = strings.ToLower(strings.TrimSpace(key))
			val = strings.Trim(strings.TrimSpace(val), "'\"")
			resolve := func(v string) string {
				if !strings.HasPrefix(v, "/") {
					v = path.Join(path.Dir(file), v)
				}
				return v
			}
			switch key {
			case "ssl":
				switch strings.ToLower(val) {
				case "on", "true", "yes", "1":
					on = true
				default:
					on = false
				}
			case "data_directory":
				dataDir = val
			case "include", "include_if_exists":
				if depth < 5 {
					if _, err := t.Read(resolve(val)); err != nil && key == "include_if_exists" && os.IsNotExist(err) {
						continue
					}
					walk(resolve(val), depth+1)
				}
			case "include_dir":
				if depth < 5 {
					d := resolve(val)
					entries := t.Entries(d)
					sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
					for _, e := range entries {
						if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") && !strings.HasPrefix(e.Name(), ".") {
							walk(path.Join(d, e.Name()), depth+1)
						}
					}
				}
			}
		}
	}
	walk(conf, 0)
	if !known {
		return on, false
	}
	// ALTER SYSTEM settings override postgresql.conf.
	walk(path.Join(dataDir, "postgresql.auto.conf"), 1)
	return on, known
}

// clientCertRequired reports a clientcert=verify-ca|verify-full option (or the
// pre-v14 clientcert=1), which demands a client certificate even with trust.
func clientCertRequired(opts []string) bool {
	for _, o := range opts {
		k, v, _ := strings.Cut(strings.ToLower(o), "=")
		if k == "clientcert" && (v == "verify-ca" || v == "verify-full" || v == "1") {
			return true
		}
	}
	return false
}

// shadowedFor reports whether a rule before index i matches every connection rule
// i would take for user u, so rule i is never consulted for u.
func shadowedFor(rules []hbaRule, i int, u string) bool {
	l := rules[i]
	for _, e := range rules[:i] {
		if coversType(e.ctype, l.ctype) && coversDBs(e.dbs, l.dbs) && coversUser(e.users, u) && coversAddr(e.addr, l.addr) {
			return true
		}
	}
	return false
}

func scanPgHba(t probe.Target, procs []proc) []probe.Finding {
	_, pgRunning := running(procs, "postgres", "postmaster")
	var findings []probe.Finding
	nets := readLocalNets(t)
	for _, p := range pgHbaPaths(t) {
		content, err := t.Read(p)
		if err != nil {
			continue
		}
		rules := parseHba(content)
		for i, r := range rules {
			if r.method != "trust" {
				continue
			}
			// hostgssenc needs a GSSAPI-encrypted session, i.e. a Kerberos ticket the
			// server accepts - a credential, so not a passwordless path for anyone.
			// clientcert=verify-* needs a client certificate signed by the server's CA.
			if r.ctype == "hostgssenc" || clientCertRequired(r.opts) {
				continue
			}
			// A local client connects from one of the host's own addresses; a rule
			// for a subnet holding none of them is never reached locally.
			if r.ctype != "local" && !nets.reachable(r.addr) {
				continue
			}
			sslNote := ""
			if r.ctype == "hostssl" {
				on, known := pgSSL(t, p)
				switch {
				case known && !on:
					continue // ssl = off: no SSL connection can match a hostssl rule
				case !known:
					sslNote = "; hostssl matches only SSL connections and ssl = on could not be confirmed (postgresql.conf missing or unreadable)"
				}
			}
			var reachable []string
			for _, u := range r.users {
				if !shadowedFor(rules, i, u) {
					reachable = append(reachable, u)
				}
			}
			if len(reachable) == 0 {
				continue // every user this rule names is matched by an earlier rule
			}
			superuser := (has(r.users, "all") || has(r.users, "postgres")) && !shadowedFor(rules, i, "postgres")
			replicationOnly := len(r.dbs) == 1 && r.dbs[0] == "replication"

			sev := probe.SevMedium
			gains := "PostgreSQL role(s) " + strings.Join(reachable, ",")
			effect := "connect to PostgreSQL as " + strings.Join(reachable, ",") + " with no password (" + r.ctype + ")"
			switch {
			case replicationOnly:
				gains = "PostgreSQL replication access"
				effect = "open a replication connection with no password and copy the whole cluster (pg_basebackup), including password hashes"
			case superuser:
				sev = probe.SevHigh
				gains = "PostgreSQL superuser (code execution as the postgres OS user)"
				effect = "connect as the postgres superuser with no password, then run COPY ... TO PROGRAM for code execution as the postgres OS user"
			}
			f := probe.Finding{
				Path:     p,
				Evidence: fmt.Sprintf("has a reachable passwordless trust rule: %q (rule %d of %d)", r.line, i+1, len(rules)) + sslNote,
				Actor:    "any local user",
				Gains:    gains,
				Effect:   effect,
				Command:  "replace 'trust' with 'scram-sha-256' (or 'peer' for local) in " + p + " and reload PostgreSQL",
				Sev:      sev,
			}
			if !pgRunning {
				f = inert(f, "PostgreSQL server")
			}
			findings = append(findings, f)
		}
	}
	return findings
}

// ----------------------------------------------------------------- Redis/Valkey

// redisUser is the state of the Redis "default" user, the identity of an
// unauthenticated client.
type redisUser struct {
	on, nopass bool
	cmds       string // all, some, none
}

// apply applies one ACL rule token (Redis ACL SETUSER semantics) to the user.
func (u *redisUser) apply(tok string) {
	low := strings.ToLower(tok)
	switch {
	case low == "on":
		u.on = true
	case low == "off":
		u.on = false
	case low == "nopass":
		u.nopass = true
	case strings.HasPrefix(tok, ">") || strings.HasPrefix(tok, "#"):
		u.nopass = false // a password clears nopass
	case low == "resetpass":
		u.nopass = false
	case low == "reset":
		u.on, u.nopass, u.cmds = false, false, "none"
	case low == "+@all" || low == "allcommands":
		u.cmds = "all"
	case low == "-@all" || low == "nocommands":
		u.cmds = "none"
	case strings.HasPrefix(tok, "+"):
		if u.cmds == "none" {
			u.cmds = "some"
		}
	case strings.HasPrefix(tok, "-"):
		if u.cmds == "all" {
			u.cmds = "some"
		}
	}
}

// redisConfig evaluates a Redis/Valkey config file. aclUnread names an aclfile
// that is set but could not be read.
type redisConfig struct {
	def       redisUser
	exposed   bool
	aclUnread string

	// Listeners. port 0 disables plain TCP (default 6379); tls-port 0 (the
	// default) disables TLS; unixsocket "" (the default) disables the socket.
	port, tlsPort  int
	tlsAuthClients string // yes (default: a client certificate is required), no, optional
	unixsocket     string
	unixsocketperm os.FileMode // 0: not set (the socket gets the server's umask)

	// Redis >= 7 refuses CONFIG SET of protected settings (dir, dbfilename) and
	// MODULE LOAD unless these are "yes", or "local" for a local client. The
	// default for both is "no".
	protectedConfigs, moduleCommand string
}

func evalRedis(t probe.Target, content string) redisConfig {
	c := redisConfig{def: redisUser{on: true, nopass: true, cmds: "all"}, port: 6379, tlsAuthClients: "yes"}
	var aclfile string
	var walk func(content string, depth int)
	walk = func(content string, depth int) {
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Fields(line)
			arg := func(i int) string {
				if len(f) > i {
					return strings.Trim(f[i], `"'`)
				}
				return ""
			}
			switch strings.ToLower(f[0]) {
			case "include":
				if depth < 2 {
					if inc, err := t.Read(arg(1)); err == nil {
						walk(inc, depth+1)
					}
				}
			case "requirepass":
				c.def.nopass = arg(1) == "" // requirepass "" means no password
			case "user":
				if arg(1) == "default" {
					for _, tok := range f[2:] {
						c.def.apply(tok)
					}
				}
			case "aclfile":
				aclfile = arg(1)
			case "port":
				if n, err := strconv.Atoi(arg(1)); err == nil {
					c.port = n
				}
			case "tls-port":
				if n, err := strconv.Atoi(arg(1)); err == nil {
					c.tlsPort = n
				}
			case "tls-auth-clients":
				c.tlsAuthClients = strings.ToLower(arg(1))
			case "unixsocket":
				c.unixsocket = arg(1)
			case "enable-protected-configs":
				c.protectedConfigs = strings.ToLower(arg(1))
			case "enable-module-command":
				c.moduleCommand = strings.ToLower(arg(1))
			case "unixsocketperm":
				if n, err := strconv.ParseUint(arg(1), 8, 32); err == nil {
					c.unixsocketperm = os.FileMode(n) & os.ModePerm
				}
			case "protected-mode":
				if strings.EqualFold(arg(1), "no") {
					c.exposed = true
				}
			case "bind":
				for _, a := range f[1:] {
					a = strings.TrimPrefix(a, "-")
					if a != "::1" && !strings.HasPrefix(a, "127.") && a != "localhost" {
						c.exposed = true
					}
				}
			}
		}
	}
	walk(content, 0)
	if aclfile != "" {
		acl, err := t.Read(aclfile)
		if err != nil {
			c.aclUnread = aclfile
			return c
		}
		for _, raw := range strings.Split(acl, "\n") {
			f := strings.Fields(strings.TrimSpace(raw))
			if len(f) >= 2 && f[0] == "user" && f[1] == "default" {
				for _, tok := range f[2:] {
					c.def.apply(tok)
				}
			}
		}
	}
	return c
}

// redisRootPath decides whether an unauthenticated client of a root-run server can
// turn it into code execution. Before Redis 7, CONFIG SET dir/dbfilename (writing
// a file anywhere as root) and MODULE LOAD are open to any client with all
// commands. Since 7.0, enable-protected-configs and enable-module-command default
// to "no" and those commands are refused; "yes" or "local" (a local client
// qualifies) reopen them. Valkey forked from Redis 7.2 and has the same defaults.
// how names the usable commands, or explains why root is not claimed.
func redisRootPath(t probe.Target, c redisConfig, server proc) (how string, ok bool) {
	open := func(v string) bool { return v == "yes" || v == "local" }
	var cmds []string
	if open(c.protectedConfigs) {
		cmds = append(cmds, "CONFIG SET dir/dbfilename")
	}
	if open(c.moduleCommand) {
		cmds = append(cmds, "MODULE LOAD")
	}
	if len(cmds) > 0 {
		return strings.Join(cmds, " or "), true
	}
	major, known := redisMajor(t, server)
	switch {
	case known && major < 7:
		return fmt.Sprintf("CONFIG SET dir/dbfilename or MODULE LOAD (Redis %d < 7 has no protected configs)", major), true
	case known:
		name := fmt.Sprintf("Redis %d", major)
		if server.comm == "valkey-server" {
			name = "Valkey (based on Redis 7.2)"
		}
		return name + " refuses CONFIG SET dir/dbfilename and MODULE LOAD (enable-protected-configs/enable-module-command default to no), so this is not root code execution", false
	}
	return "the server version could not be determined, and Redis >= 7 refuses CONFIG SET dir/dbfilename and MODULE LOAD by default (enable-protected-configs/enable-module-command no), so root code execution is not claimed", false
}

// redisMajor returns the major version of a running Redis/Valkey server without
// executing anything: Valkey is always >= 7; for redis-server the installed
// Debian package version is used, but only when the process's executable is that
// package's binary (a container or self-built server may be any version).
func redisMajor(t probe.Target, server proc) (int, bool) {
	if server.comm == "valkey-server" {
		return 7, true
	}
	exe, err := os.Readlink(t.Path(fmt.Sprintf("/proc/%d/exe", server.pid)))
	if err != nil || strings.TrimSuffix(exe, " (deleted)") != "/usr/bin/redis-server" {
		return 0, false
	}
	ver, ok := dpkgVersions(t)["redis-server"]
	if !ok {
		return 0, false
	}
	major, _, _ := parseVersion(ver)
	return major, major > 0
}

// dpkgVersions maps installed Debian packages to their versions (from
// /var/lib/dpkg/status; empty on non-Debian hosts).
func dpkgVersions(t probe.Target) map[string]string {
	out := map[string]string{}
	content, err := t.Read("/var/lib/dpkg/status")
	if err != nil {
		return out
	}
	for _, stanza := range strings.Split(content, "\n\n") {
		var pkg, ver string
		installed := false
		for _, line := range strings.Split(stanza, "\n") {
			switch {
			case strings.HasPrefix(line, "Package: "):
				pkg = strings.TrimSpace(line[len("Package: "):])
			case strings.HasPrefix(line, "Version: "):
				ver = strings.TrimSpace(line[len("Version: "):])
			case strings.HasPrefix(line, "Status: "):
				installed = strings.HasSuffix(strings.TrimSpace(line), " installed")
			}
		}
		if pkg != "" && ver != "" && installed {
			out[pkg] = ver
		}
	}
	return out
}

// parseVersion reads major.minor from a package version such as "5:6.0.16-1" or
// "1:10.11.6-0+deb12u1" (the epoch is dropped). major is 0 when unparsable.
func parseVersion(v string) (major, minor int, mm string) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return 0, 0, ""
	}
	major, err1 := strconv.Atoi(parts[0])
	digits := parts[1]
	for i, r := range digits {
		if r < '0' || r > '9' {
			digits = digits[:i]
			break
		}
	}
	minor, err2 := strconv.Atoi(digits)
	if err1 != nil || err2 != nil {
		return 0, 0, ""
	}
	return major, minor, fmt.Sprintf("%d.%d", major, minor)
}

// redisWho works out which other local users can connect to the server at all,
// whatever its authentication. TCP (plain, or TLS without a required client
// certificate) is open to every local user over loopback: protected-mode only
// turns away non-loopback clients, and with a non-loopback bind alone the answer
// depends on the Redis version, so it is kept. A Unix socket needs write
// permission on the socket and search permission on every directory above it;
// its owner (the server account) is not counted. ok is false when no other user
// can connect; note explains a socket-only audience for the evidence line.
func redisWho(t probe.Target, c redisConfig) (who, note string, ok bool) {
	if c.port != 0 {
		return "any local user", "", true
	}
	if c.tlsPort != 0 && (c.tlsAuthClients == "no" || c.tlsAuthClients == "optional") {
		return "any local user", "", true
	}
	if c.unixsocket == "" {
		return "", "", false // port 0, no usable TLS listener and no socket: nothing listens
	}
	sock := c.unixsocket
	if !strings.HasPrefix(sock, "/") {
		// Relative to the server's working directory, which the config alone does
		// not settle: reachability cannot be decided, so the finding is kept.
		return "any local user", "TCP is disabled; Unix socket " + sock + " is relative, its reachability was not checked", true
	}
	if perm, err := t.Stat(sock); err == nil && perm.Mode&os.ModeSocket != 0 {
		// The live socket: its real mode and owner decide.
		a := probe.Audience{World: perm.Mode&0o002 != 0}
		if perm.Mode&0o020 != 0 {
			if g := perm.GroupNameOrDefault(); g != "" {
				if confers, _ := t.GroupConfersAccess(g, perm.Owner); confers {
					a.Group = g
				}
			}
		}
		r, reached := t.Reach(sock, a, perm.Owner)
		if !reached || r.OwnerOnly {
			return "", "", false
		}
		n := "TCP is disabled; reachable through Unix socket " + sock + " (" + perm.ModeString() + " " + perm.OwnerString() + ")"
		if r.Limit != "" {
			n += ", " + r.Limit
		}
		return r.Scope, n, true
	}
	// No live socket (server stopped): the configured unixsocketperm decides. Unset
	// means the server's umask, which on stock services leaves other users without
	// write permission. A group-only grant cannot be tied to a group without the
	// live socket, so only a world-writable mode is counted.
	if c.unixsocketperm&0o002 == 0 {
		return "", "", false
	}
	r, reached := t.Reach(sock, probe.Audience{World: true}, "")
	if !reached {
		return "", "", false
	}
	n := fmt.Sprintf("TCP is disabled; reachable through Unix socket %s (unixsocketperm %o)", sock, c.unixsocketperm)
	if r.Limit != "" {
		n += ", " + r.Limit
	}
	return r.Scope, n, true
}

func scanRedis(t probe.Target, procs []proc) []probe.Finding {
	server, isRunning := running(procs, "redis-server", "valkey-server")
	var findings []probe.Finding
	for _, p := range []string{"/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf"} {
		content, err := t.Read(p)
		if err != nil {
			continue
		}
		c := evalRedis(t, content)
		if c.aclUnread == "" && (!c.def.on || !c.def.nopass || c.def.cmds == "none") {
			continue // authentication required, or the default user can do nothing
		}
		who, listenNote, reachable := redisWho(t, c)
		if !reachable {
			continue // no other local user can connect to the server at all
		}
		sev := probe.SevMedium
		gains := "unauthenticated Redis access"
		effect := "connect to Redis with no password and read/alter all keys"
		evidence := "leaves the default user enabled with no password (no requirepass, no ACL password)"
		if isRunning && server.uid == 0 && c.def.cmds == "all" && c.aclUnread == "" {
			if how, ok := redisRootPath(t, c, server); ok {
				sev = probe.SevHigh
				gains = "root (via the Redis server)"
				effect = fmt.Sprintf("connect to the unauthenticated server (PID %d, %s running as root) and use %s for code execution as root", server.pid, server.comm, how)
			} else {
				effect = fmt.Sprintf("connect to the unauthenticated server (PID %d, %s running as root) with no password and read/alter all keys; %s", server.pid, server.comm, how)
			}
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
		f := probe.Finding{
			Path:     p,
			Evidence: evidence,
			Actor:    who,
			Gains:    gains,
			Effect:   effect,
			Command:  "set a strong requirepass (or an ACL password for the default user) in " + p + " and run the server as a non-root user",
			Sev:      sev,
		}
		if !isRunning {
			f = inert(f, "redis-server/valkey-server")
		}
		findings = append(findings, f)
	}
	return findings
}

// ------------------------------------------------------------- MySQL/MariaDB

// mariadbOnlyGroup reports a server group only MariaDB reads.
func mariadbOnlyGroup(g string) bool {
	switch {
	case g == "mariadb", g == "mariadbd", g == "client-server", g == "galera":
		return true
	case strings.HasPrefix(g, "mariadb-"), strings.HasPrefix(g, "mariadbd-"):
		return versionGroup(g) != ""
	}
	return false
}

// mysqlServerGroup reports whether an option-file [group] is read by the server
// (mysqld/mariadbd). MySQL reads [mysqld], [server] and [mysqld-X.Y]; MariaDB
// adds [mariadb], [mariadbd], their -X.Y forms, [client-server] and [galera].
// [mysqld_safe] is not passed on to the server, [embedded] is the embedded
// library's group, and [client]/[mysql]/... are client groups.
func mysqlServerGroup(g string) bool {
	return g == "mysqld" || g == "server" || mariadbOnlyGroup(g) || versionGroup(g) != ""
}

// versionGroup returns the "X.Y" of a version-specific server group such as
// [mysqld-8.0] (read only by the server of that major.minor version), or "".
func versionGroup(g string) string {
	for _, pre := range []string{"mysqld-", "mariadb-", "mariadbd-"} {
		if strings.HasPrefix(g, pre) && len(g) > len(pre) && g[len(pre)] >= '0' && g[len(pre)] <= '9' {
			return g[len(pre):]
		}
	}
	return ""
}

// Values a skip-grant-tables setting can carry.
const (
	sgOff = iota
	sgOn
	sgInvalid // a value the boolean parser does not recognise
)

// skipGrantSetting parses one option (an option-file line or a command-line
// argument without its leading "--") the way the server's option parser
// (my_getopt) does, and reports whether it sets skip-grant-tables and to what.
//   - "-" and "_" are interchangeable; a "loose-" prefix only silences an
//     unknown-option error and changes nothing else.
//   - skip-grant-tables is a boolean: no value, 1, ON or TRUE (any case) enable
//     it; 0, OFF and FALSE disable it. Any other value is sgInvalid: MySQL
//     warns and ignores the option (the earlier value stays), MariaDB warns and
//     sets it OFF.
//   - enable-skip-grant-tables enables it; disable-/skip-skip-grant-tables
//     disable it.
func skipGrantSetting(opt string) (set bool, val int) {
	name, value, hasValue := strings.Cut(opt, "=")
	name = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "_", "-")
	name = strings.TrimPrefix(name, "loose-")
	switch name {
	case "skip-grant-tables", "enable-skip-grant-tables":
		if !hasValue {
			return true, sgOn
		}
		switch strings.ToLower(optionValue(value)) {
		case "1", "on", "true":
			return true, sgOn
		case "0", "off", "false":
			return true, sgOff
		}
		return true, sgInvalid
	case "disable-skip-grant-tables", "skip-skip-grant-tables":
		return true, sgOff
	}
	return false, sgOff
}

// stripEndComment cuts an option line at the first "#" outside quotes, as the
// server's option-file reader does.
func stripEndComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case c == quote:
			quote = 0
		case quote == 0 && c == '#':
			return strings.TrimSpace(line[:i])
		}
	}
	return line
}

// optionValue strips quotes, or a trailing "#" comment from an unquoted value.
func optionValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return v[1 : 1+end]
		}
	}
	if i := strings.IndexByte(v, '#'); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// mysqlDefaultFiles are the option files mysqld/mariadbd read on their own, in
// order (later settings override earlier ones). Directories such as
// /etc/my.cnf.d or /etc/mysql/conf.d are read only through an !includedir in
// one of these - RHEL's /etc/my.cnf and Debian's /etc/mysql/my.cnf carry it - so
// a .cnf file in a directory nothing includes is never read. stockDirs is what
// the distribution's own file includes, used only when that file exists but
// cannot be read by the scanner.
var mysqlDefaultFiles = []struct {
	file      string
	stockDirs []string
}{
	{"/etc/my.cnf", []string{"/etc/my.cnf.d"}},
	{"/etc/mysql/my.cnf", []string{"/etc/mysql/conf.d", "/etc/mysql/mysql.conf.d", "/etc/mysql/mariadb.conf.d"}},
}

// grantSetting is one skip-grant-tables setting found in a server option group
// (or on a running server's command line, group "").
type grantSetting struct {
	file, group string
	val         int
	raw         string
	unconfirmed string // why the file is only assumed to be read
}

// mysqlOptions walks the option files in the server's read order, following
// !include and !includedir where they appear, and returns every skip-grant-tables
// setting in a server group.
type mysqlOptions struct {
	t        probe.Target
	seen     map[string]bool
	settings []grantSetting
}

func (m *mysqlOptions) readFile(file, unconfirmed string, depth int) {
	if depth > 10 || m.seen[file] {
		return
	}
	content, err := m.t.Read(file)
	if err != nil {
		return
	}
	m.seen[file] = true
	group := ""
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
			continue
		case strings.HasPrefix(line, "!includedir"):
			m.readDir(includeTarget(file, strings.TrimPrefix(line, "!includedir")), unconfirmed, depth+1)
			continue
		case strings.HasPrefix(line, "!include"):
			m.readFile(includeTarget(file, strings.TrimPrefix(line, "!include")), unconfirmed, depth+1)
			continue
		case strings.HasPrefix(line, "["):
			if end := strings.IndexByte(line, ']'); end > 0 {
				group = strings.ToLower(strings.TrimSpace(line[1:end]))
			}
			continue
		}
		if !mysqlServerGroup(group) {
			continue
		}
		opt := stripEndComment(line)
		if set, val := skipGrantSetting(opt); set {
			m.settings = append(m.settings, grantSetting{file: file, group: group, val: val, raw: opt, unconfirmed: unconfirmed})
		}
	}
}

// readDir reads the *.cnf files of an !includedir directory in name order.
func (m *mysqlOptions) readDir(dir, unconfirmed string, depth int) {
	entries := m.t.Entries(dir)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".cnf") {
			m.readFile(filepath.Join(dir, e.Name()), unconfirmed, depth)
		}
	}
}

func includeTarget(from, arg string) string {
	arg = strings.TrimSpace(arg)
	if arg != "" && !strings.HasPrefix(arg, "/") {
		arg = filepath.Join(filepath.Dir(from), arg)
	}
	return arg
}

// mysqlServer is what is known of the installed server without executing it.
type mysqlServer struct {
	flavour string // "mysql", "mariadb", or "" when unknown or contradictory
	version string // "X.Y", or "" when unknown or contradictory
}

// detectMySQL reads the server flavour and major.minor version from the Debian
// package database (mysql-server-core-X.Y, mariadb-server-core[-X.Y]), the data
// directory's mysql_upgrade_info, and the presence of a mariadbd binary or
// process. Sources that disagree make the answer unknown.
func detectMySQL(t probe.Target, procs []proc) mysqlServer {
	flavours, versions := map[string]bool{}, map[string]bool{}
	for pkg, ver := range dpkgVersions(t) {
		switch {
		case strings.HasPrefix(pkg, "mysql-server-core-"):
			flavours["mysql"] = true
			versions[strings.TrimPrefix(pkg, "mysql-server-core-")] = true
		case pkg == "mariadb-server-core" || strings.HasPrefix(pkg, "mariadb-server-core-"):
			flavours["mariadb"] = true
			if _, _, mm := parseVersion(ver); mm != "" {
				versions[mm] = true
			}
		}
	}
	if info, err := t.Read("/var/lib/mysql/mysql_upgrade_info"); err == nil {
		info = strings.TrimRight(strings.TrimSpace(info), "\x00")
		if _, _, mm := parseVersion(info); mm != "" {
			versions[mm] = true
			if strings.Contains(info, "MariaDB") {
				flavours["mariadb"] = true
			} else {
				flavours["mysql"] = true
			}
		}
	}
	for _, b := range []string{"/usr/sbin/mariadbd", "/usr/libexec/mariadbd", "/usr/bin/mariadbd"} {
		if t.Exists(b) {
			flavours["mariadb"] = true
		}
	}
	for _, p := range procs {
		if p.comm == "mariadbd" {
			flavours["mariadb"] = true
		}
	}
	var srv mysqlServer
	if len(flavours) == 1 {
		for f := range flavours {
			srv.flavour = f
		}
	}
	if len(versions) == 1 {
		for v := range versions {
			srv.version = v
		}
	}
	return srv
}

// grantState is the outcome of applying skip-grant-tables settings in order.
type grantState struct {
	val     int // sgOff, sgOn, or sgInvalid meaning "undecided"
	setting grantSetting
	note    string // why the outcome is undecided
}

// applies reports whether a server of flavour srv.flavour and version ver reads
// group g. ver "" means the version is unknown: version groups are left out.
func applies(g string, srv mysqlServer, ver string) bool {
	if g == "" {
		return true // command line
	}
	if srv.flavour == "mysql" && mariadbOnlyGroup(g) {
		return false
	}
	if v := versionGroup(g); v != "" {
		return ver != "" && v == ver
	}
	return true
}

func applySettings(settings []grantSetting, srv mysqlServer, ver string) grantState {
	st := grantState{val: sgOff}
	for _, s := range settings {
		if !applies(s.group, srv, ver) {
			continue
		}
		switch s.val {
		case sgOn:
			st = grantState{val: sgOn, setting: s}
		case sgOff:
			st = grantState{val: sgOff}
		case sgInvalid:
			switch {
			case srv.flavour == "mysql":
				// ignored: the earlier value stays
			case srv.flavour == "mariadb" || st.val == sgOff:
				st = grantState{val: sgOff}
			default:
				st.val = sgInvalid
				st.note = fmt.Sprintf("a later %q in %s is not a valid boolean: MySQL ignores it and keeps skip-grant-tables ON, MariaDB turns it OFF, and the server flavour is unknown", s.raw, s.file)
			}
		}
	}
	return st
}

// decide applies the settings for the known server, or - with the version
// unknown - without version groups, marking the result undecided when some
// version group would change it.
func decide(settings []grantSetting, srv mysqlServer) grantState {
	if srv.version != "" {
		return applySettings(settings, srv, srv.version)
	}
	base := applySettings(settings, srv, "")
	if base.val == sgInvalid {
		return base
	}
	var vers []string
	seen := map[string]bool{}
	for _, s := range settings {
		if v := versionGroup(s.group); v != "" && !seen[v] && applies(s.group, srv, v) {
			seen[v] = true
			vers = append(vers, v)
		}
	}
	for _, v := range vers {
		r := applySettings(settings, srv, v)
		switch {
		case base.val == sgOn && r.val != sgOn:
			base.val = sgInvalid
			base.note = "a version group ([mysqld-" + v + "]/[mariadb-" + v + "]) turns it off if the server is version " + v + ", and the server version is unknown"
			return base
		case base.val == sgOff && r.val != sgOff:
			r.val = sgInvalid
			r.note = "[" + r.setting.group + "] is read only by server version " + v + ", and the server version is unknown"
			return r
		}
	}
	return base
}

// mysqlInstance is one set of option files a server reads, with the running
// process (if any) whose command line selected it.
type mysqlInstance struct {
	proc        *proc
	defaultsSet bool     // --defaults-file: only that file is read
	files       []string // --defaults-file target, or --defaults-extra-file targets
	noDefaults  bool
}

func instanceFor(p *proc) mysqlInstance {
	in := mysqlInstance{proc: p}
	if p == nil || len(p.args) < 2 {
		return in
	}
	for _, a := range p.args[1:] {
		switch {
		case a == "--no-defaults":
			in.noDefaults = true
		case strings.HasPrefix(a, "--defaults-file="):
			in.defaultsSet = true
			in.files = []string{strings.TrimPrefix(a, "--defaults-file=")}
		case strings.HasPrefix(a, "--defaults-extra-file=") && !in.defaultsSet:
			in.files = append(in.files, strings.TrimPrefix(a, "--defaults-extra-file="))
		}
	}
	return in
}

// settings collects the skip-grant-tables settings this instance reads: its
// option files in order, then its command line.
func (in mysqlInstance) settings(t probe.Target) []grantSetting {
	m := &mysqlOptions{t: t, seen: map[string]bool{}}
	switch {
	case in.noDefaults:
	case in.defaultsSet:
		for _, f := range in.files {
			m.readFile(f, "", 0)
		}
	default:
		for _, d := range mysqlDefaultFiles {
			if _, ok, _ := t.StatFile(d.file); !ok {
				continue
			}
			if _, err := t.Read(d.file); err == nil {
				m.readFile(d.file, "", 0)
				continue
			}
			// The file exists but the scanner cannot read it (a hardened mode, or
			// a non-root scan): assume the distribution's own includes, unconfirmed.
			for _, dir := range d.stockDirs {
				m.readDir(dir, d.file+" could not be read to confirm that it includes "+dir, 1)
			}
		}
		for _, f := range in.files {
			m.readFile(f, "", 0)
		}
	}
	if in.proc != nil && len(in.proc.args) > 1 {
		for _, a := range in.proc.args[1:] {
			if !strings.HasPrefix(a, "--") {
				continue
			}
			if set, val := skipGrantSetting(strings.TrimPrefix(a, "--")); set {
				m.settings = append(m.settings, grantSetting{file: fmt.Sprintf("/proc/%d/cmdline", in.proc.pid), val: val, raw: a})
			}
		}
	}
	return m.settings
}

func scanMySQL(t probe.Target, procs []proc) []probe.Finding {
	host := detectMySQL(t, procs)
	var instances []mysqlInstance
	for i := range procs {
		if procs[i].comm == "mysqld" || procs[i].comm == "mariadbd" {
			instances = append(instances, instanceFor(&procs[i]))
		}
	}
	if len(instances) == 0 {
		instances = []mysqlInstance{instanceFor(nil)} // configuration only: inert
	}

	var findings []probe.Finding
	for _, in := range instances {
		srv := host
		if in.proc != nil && in.proc.comm == "mariadbd" && srv.flavour != "mariadb" {
			srv = mysqlServer{flavour: "mariadb"} // the process settles the flavour
		}
		st := decide(in.settings(t), srv)
		if st.val == sgOff {
			continue
		}
		s := st.setting
		if s.group == "" && st.val == sgOn {
			// A running server started with --skip-grant-tables (the usual
			// password-reset procedure, left running): the confirmed case.
			findings = append(findings, probe.Finding{
				Path:     s.file,
				Evidence: fmt.Sprintf("running %s (PID %d) was started with --skip-grant-tables, which disables all authentication", in.proc.comm, in.proc.pid),
				Actor:    "any local user",
				Gains:    "MySQL root@localhost",
				Effect:   "connect to MySQL with no password as root@localhost (full database control, and FILE/UDF code execution as the server's OS user)",
				Command:  "restart " + in.proc.comm + " without --skip-grant-tables",
				Sev:      probe.SevHigh,
			})
			continue
		}
		where := "[" + s.group + "]"
		if s.group == "" {
			where = "the command line"
		}
		fd := probe.Finding{
			Path:     s.file,
			Evidence: "enables skip-grant-tables in " + where + ", which disables all MySQL authentication",
			Actor:    "any local user",
			Gains:    "MySQL root@localhost",
			Effect:   "connect to MySQL with no password as root@localhost (full database control, and FILE/UDF code execution as the server's OS user)",
			Command:  "remove skip-grant-tables from " + s.file + " and restart the server",
			Sev:      probe.SevHigh,
		}
		switch {
		case st.val == sgInvalid:
			fd.Sev = probe.SevLow
			fd.Evidence += "; unconfirmed: " + st.note
		case s.unconfirmed != "":
			fd.Sev = probe.SevLow
			fd.Evidence += "; unconfirmed: " + s.unconfirmed
		}
		if in.proc == nil {
			fd = inert(fd, "mysqld/mariadbd")
		}
		findings = append(findings, fd)
	}
	return findings
}
