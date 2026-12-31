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

// pgMaxIncludeDepth bounds pg_hba include nesting (PostgreSQL itself stops at 10).
const pgMaxIncludeDepth = 10

// expandHba reads a pg_hba.conf and returns its records in evaluation order with
// the PostgreSQL 16 include directives expanded in place: "include FILE",
// "include_if_exists FILE" and "include_dir DIR" (its *.conf files in name
// order, dot files skipped). Relative paths are relative to the including file's
// directory. Each rule records the file it came from. unread lists included
// files that exist but cannot be read: their rules are unknown, so they never
// count as covering (a later trust rule is kept).
func expandHba(t probe.Target, file string) (rules []hbaRule, unread []string, err error) {
	content, err := t.Read(file)
	if err != nil {
		return nil, nil, err
	}
	var walk func(file, content string, depth int)
	walk = func(file, content string, depth int) {
		resolve := func(v string) string {
			v = strings.Trim(v, `"'`)
			if !strings.HasPrefix(v, "/") {
				v = path.Join(path.Dir(file), v)
			}
			return v
		}
		include := func(target string, ifExists bool) {
			if depth >= pgMaxIncludeDepth {
				return
			}
			c, err := t.Read(target)
			if err != nil {
				if !(ifExists && os.IsNotExist(err)) {
					unread = append(unread, target)
				}
				return
			}
			walk(target, c, depth+1)
		}
		for _, raw := range strings.Split(content, "\n") {
			line := raw
			if i := strings.Index(line, "#"); i >= 0 {
				line = line[:i]
			}
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			switch f[0] {
			case "include", "include_if_exists":
				if len(f) >= 2 {
					include(resolve(f[1]), f[0] == "include_if_exists")
				}
				continue
			case "include_dir":
				if len(f) >= 2 && depth < pgMaxIncludeDepth {
					d := resolve(f[1])
					var names []string
					for _, e := range t.Entries(d) {
						if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") && !strings.HasPrefix(e.Name(), ".") {
							names = append(names, e.Name())
						}
					}
					sort.Strings(names)
					for _, n := range names {
						include(path.Join(d, n), false)
					}
				}
				continue
			}
			for _, r := range parseHba(raw) {
				r.file = file
				rules = append(rules, r)
			}
		}
	}
	walk(file, content, 0)
	return rules, unread, nil
}

// pgCluster is a running PostgreSQL server (the postmaster, whose argv is not
// rewritten) and where its pg_hba.conf lives.
type pgCluster struct {
	pid, uid  int
	dataDir   string
	conf      string // postgresql.conf
	hba       string // pg_hba.conf
	port      int    // 0: unknown (5432 by default)
	sockDir   string // first unix_socket_directories entry, "" if unknown
	confKnown bool   // postgresql.conf was read
}

// pgConfValues reads the settings of a postgresql.conf, following include,
// include_if_exists and include_dir (later settings win). ok is false when the
// file cannot be read.
func pgConfValues(t probe.Target, conf string) (map[string]string, bool) {
	vals := map[string]string{}
	var walk func(file string, depth int) bool
	walk = func(file string, depth int) bool {
		content, err := t.Read(file)
		if err != nil {
			return false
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
			case "include", "include_if_exists":
				if depth < pgMaxIncludeDepth {
					walk(resolve(val), depth+1)
				}
			case "include_dir":
				if depth < pgMaxIncludeDepth {
					d := resolve(val)
					var names []string
					for _, e := range t.Entries(d) {
						if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") && !strings.HasPrefix(e.Name(), ".") {
							names = append(names, e.Name())
						}
					}
					sort.Strings(names)
					for _, n := range names {
						walk(path.Join(d, n), depth+1)
					}
				}
			case "":
			default:
				vals[key] = val
			}
		}
		return true
	}
	ok := walk(conf, 0)
	return vals, ok
}

// pgClusters finds running postmasters and derives each cluster's pg_hba.conf
// from its command line (-D, -p, -k, -c hba_file=, -c config_file=, the --name=
// forms, PGDATA from its environment when readable) and its postgresql.conf
// (hba_file, data_directory, port, unix_socket_directories).
func pgClusters(t probe.Target, procs []proc) []pgCluster {
	var out []pgCluster
	for _, p := range procs {
		if (p.comm != "postgres" && p.comm != "postmaster") || len(p.args) == 0 || strings.Contains(p.args[0], " ") {
			continue // backends and auxiliary processes have a rewritten "postgres: ..." title
		}
		c := pgCluster{pid: p.pid, uid: p.uid}
		set := map[string]string{}
		a := p.args
		for i := 1; i < len(a); i++ {
			next := func() string {
				if i+1 < len(a) {
					i++
					return a[i]
				}
				return ""
			}
			switch {
			case a[i] == "-D":
				c.dataDir = next()
			case strings.HasPrefix(a[i], "-D"):
				c.dataDir = a[i][2:]
			case a[i] == "-p":
				set["port"] = next()
			case a[i] == "-k":
				set["unix_socket_directories"] = next()
			case a[i] == "-c":
				if k, v, ok := strings.Cut(next(), "="); ok {
					set[strings.ReplaceAll(strings.ToLower(k), "-", "_")] = v
				}
			case strings.HasPrefix(a[i], "--"):
				if k, v, ok := strings.Cut(a[i][2:], "="); ok {
					set[strings.ReplaceAll(strings.ToLower(k), "-", "_")] = v
				}
			}
		}
		if c.dataDir == "" {
			if env, err := t.Read(fmt.Sprintf("/proc/%d/environ", p.pid)); err == nil {
				for _, kv := range strings.Split(env, "\x00") {
					if strings.HasPrefix(kv, "PGDATA=") {
						c.dataDir = strings.TrimPrefix(kv, "PGDATA=")
					}
				}
			}
		}
		c.conf = set["config_file"]
		if c.conf == "" && c.dataDir != "" {
			c.conf = path.Join(c.dataDir, "postgresql.conf")
		}
		vals := map[string]string{}
		if c.conf != "" {
			vals, c.confKnown = pgConfValues(t, c.conf)
		}
		for k, v := range set { // command-line settings override the file
			vals[k] = v
		}
		if dd := vals["data_directory"]; dd != "" {
			c.dataDir = dd
		}
		c.hba = vals["hba_file"]
		if c.hba == "" && c.dataDir != "" {
			c.hba = path.Join(c.dataDir, "pg_hba.conf")
		}
		if c.hba != "" && !strings.HasPrefix(c.hba, "/") && c.dataDir != "" {
			c.hba = path.Join(c.dataDir, c.hba)
		}
		if n, err := strconv.Atoi(strings.TrimSpace(vals["port"])); err == nil {
			c.port = n
		}
		if sd := strings.TrimSpace(strings.Split(vals["unix_socket_directories"], ",")[0]); sd != "" {
			c.sockDir = strings.Trim(sd, `"' `)
		}
		if c.hba == "" {
			continue
		}
		out = append(out, c)
	}
	return out
}

// pgUnconfirmed reports a running cluster whose pg_hba.conf the scanning user
// cannot read (PostgreSQL data directories are 0700 postgres). The scanner does
// not connect, so whether a local connection needs a password is left to the
// confirm command.
func pgUnconfirmed(t probe.Target, c pgCluster) probe.Finding {
	user := t.UserName(c.uid)
	if user == "" {
		user = fmt.Sprintf("uid %d", c.uid)
	}
	port := c.port
	if port == 0 {
		port = 5432
	}
	sock := c.sockDir
	if sock == "" {
		sock = "/var/run/postgresql"
	}
	return probe.Finding{
		Path:     c.hba,
		Evidence: fmt.Sprintf("PostgreSQL server PID %d (running as %s, port %d) is running, but its pg_hba.conf %s could not be read; whether a local connection needs a password (trust rules) is unconfirmed", c.pid, user, port, c.hba),
		Actor:    "any local user",
		Gains:    "PostgreSQL access (unconfirmed)",
		Effect:   "if pg_hba.conf has a trust rule a local connection reaches: connect with no password (as the postgres superuser: COPY ... TO PROGRAM runs code as the " + user + " OS user)",
		Command:  "make sure " + c.hba + " has no 'trust' rule (use scram-sha-256, or peer for local)",
		Confirm:  fmt.Sprintf("psql -w -h %s -p %d -U postgres -tc 'select current_user'; psql -w -h 127.0.0.1 -p %d -U postgres -tc 'select current_user'   # a row without a password prompt = trust", sock, port, port),
		Sev:      probe.SevLow,
	}
}
