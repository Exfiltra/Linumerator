package writableconfigs

import (
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// Fail2ban surface (T-18 Cluster 7, machine "Fail").
//
// fail2ban-server runs as root (no User= in the stock unit) and, when it bans an
// IP, executes the `actionban` command of each action a jail references - as root.
// An attacker who can write an action that an enabled jail actually loads gets
// code execution as root on the next ban, which the attacker can trigger (failing
// authentication a few times, or `fail2ban-client set <jail> banip`). VM-verified
// on CentOS Stream 10 / fail2ban 1.1.0: a referenced action's actionban ran as
// uid 0, and an action.d `.local` overrode the `.conf`.
//
// fail2ban does NOT validate the owner or mode of its config (unlike sudo), so a
// writable action it reads is honoured - but it only loads actions a jail actually
// references (lazy, per jail), and `.local` overrides `.conf`. Reporting an
// unreferenced action.d file would be a false positive, so the check resolves the
// set of actions enabled jails load before flagging anything (LESSONS-LEARNED §1).
const fail2banDir = "/etc/fail2ban"

// scanFail2ban reports writable or creatable fail2ban action definitions that an
// enabled jail loads, when fail2ban-server is running or enabled. jail config
// alone is not reported: stock actions are root-owned, so a writable jail cannot
// inject an arbitrary command without also controlling an action.
func scanFail2ban(t probe.Target, reportedDirActor map[string]string) []probe.Finding {
	dperm, err := t.Stat(fail2banDir)
	if err != nil || !dperm.IsDir {
		return nil // fail2ban not installed
	}
	if !fail2banActive(t) {
		return nil // server neither running nor enabled: it bans nothing, runs nothing
	}

	victim := fail2banServiceUser(t)
	jails := parseFail2banJails(t)
	active := activeActionFiles(t, jails)

	var findings []probe.Finding
	actionDir := path.Join(fail2banDir, "action.d")

	// Directory-plant: a writable action.d lets the actor create an active action's
	// `.local` override (or, with a writable jail surface, define and enable a new
	// action). Reported once; per-file findings below are then suppressed.
	if len(active) > 0 || fail2banJailWritable(t, victim) {
		effect := "create or override an action.d/*.local file whose actionban fail2ban-server runs as " + victimName(victim) + " on the next ban"
		if f, ok := t.CanCreateIn(actionDir, victim, effect); ok {
			f.Exploit = fail2banDirCommand(active, victim)
			reportedDirActor[actionDir] = f.Actor
			findings = append(findings, f)
		}
	}

	// Per-file: an existing action file (.conf or .local) an enabled jail loads,
	// writable by a non-root actor.
	for _, name := range active {
		for _, suffix := range []string{".conf", ".local"} {
			p := path.Join(actionDir, name+suffix)
			perm, ok, _ := t.StatFile(p)
			if !ok {
				continue
			}
			parentActor, parentReported := reportedDirActor[actionDir]
			effect := "defines the actionban command fail2ban-server runs as " + victimName(victim) + " when it bans an IP (action " + name + ")"
			if f, writable := t.WritableFor(perm, victim, effect); writable {
				if parentReported && actorCovers(parentActor, f.Actor) {
					continue
				}
				f.Exploit = fail2banFileCommand(p, victim)
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// fail2banActive reports whether fail2ban-server is running (its socket or pidfile
// is present) or enabled to start at boot (a systemd wants-symlink or a SysV rc
// start link). When neither holds, the daemon will not act on any config, so
// nothing is reported.
func fail2banActive(t probe.Target) bool {
	for _, p := range fail2banRuntimePaths(t) {
		if t.Exists(p) {
			return true
		}
	}
	// systemd enable records a symlink under the target's .wants directory.
	for _, wants := range []string{
		"/etc/systemd/system/multi-user.target.wants/fail2ban.service",
		"/etc/systemd/system/sysinit.target.wants/fail2ban.service",
	} {
		if t.Exists(wants) {
			return true
		}
	}
	// SysV: an S-link under a runlevel directory.
	for _, rc := range []string{"/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d"} {
		for _, e := range t.Entries(rc) {
			n := e.Name()
			if strings.HasPrefix(n, "S") && strings.Contains(n, "fail2ban") {
				return true
			}
		}
	}
	return false
}

// fail2banRuntimePaths returns the socket and pidfile paths (the parsed values
// from fail2ban.conf/.local, falling back to the stock defaults).
func fail2banRuntimePaths(t probe.Target) []string {
	cfg := iniConfig{}
	parseINInto(cfg, readOrEmpty(t, path.Join(fail2banDir, "fail2ban.conf")))
	parseINInto(cfg, readOrEmpty(t, path.Join(fail2banDir, "fail2ban.local")))
	paths := []string{"/var/run/fail2ban/fail2ban.sock", "/var/run/fail2ban/fail2ban.pid", "/run/fail2ban/fail2ban.sock", "/run/fail2ban/fail2ban.pid"}
	if v, ok := cfg.get("Definition", "socket"); ok && strings.HasPrefix(v, "/") {
		paths = append(paths, v)
	}
	if v, ok := cfg.get("Definition", "pidfile"); ok && strings.HasPrefix(v, "/") {
		paths = append(paths, v)
	}
	return paths
}

// fail2banServiceUser returns the account fail2ban-server runs as. The stock unit
// sets no User=, so the daemon runs as root; a User= override is honoured so the
// finding names the right victim.
func fail2banServiceUser(t probe.Target) string {
	for _, unit := range []string{
		"/etc/systemd/system/fail2ban.service",
		"/usr/lib/systemd/system/fail2ban.service",
		"/lib/systemd/system/fail2ban.service",
	} {
		body, err := t.Read(unit)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "User=") {
				if u := strings.TrimSpace(strings.TrimPrefix(line, "User=")); u != "" {
					return u
				}
			}
		}
	}
	return "root"
}

func victimName(victim string) string {
	if victim == "root" {
		return "root"
	}
	return victim
}

// fail2banJailWritable reports whether the actor can alter the jail configuration
// (enable a jail and point it at an action). This only matters for the
// directory-plant finding when no jail is currently enabled.
func fail2banJailWritable(t probe.Target, victim string) bool {
	for _, p := range []string{path.Join(fail2banDir, "jail.conf"), path.Join(fail2banDir, "jail.local")} {
		if perm, ok, _ := t.StatFile(p); ok {
			if _, w := t.WritableFor(perm, victim, ""); w {
				return true
			}
		}
	}
	if _, ok := t.CanCreateIn(path.Join(fail2banDir, "jail.d"), victim, ""); ok {
		return true
	}
	return false
}

// parseFail2banJails builds the merged jail configuration from jail.conf,
// jail.local and the jail.d drop-ins (read in that order, later keys winning,
// `.local` overriding `.conf`), exactly as fail2ban's config reader does.
func parseFail2banJails(t probe.Target) iniConfig {
	cfg := iniConfig{}
	parseINInto(cfg, readOrEmpty(t, path.Join(fail2banDir, "jail.conf")))
	parseINInto(cfg, readOrEmpty(t, path.Join(fail2banDir, "jail.local")))
	jd := path.Join(fail2banDir, "jail.d")
	var names []string
	for _, e := range t.Entries(jd) {
		n := e.Name()
		if !e.IsDir() && (strings.HasSuffix(n, ".conf") || strings.HasSuffix(n, ".local")) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		parseINInto(cfg, readOrEmpty(t, path.Join(jd, n)))
	}
	return cfg
}

// activeActionFiles returns the sorted set of action.d basenames (without
// extension) that enabled jails load: the action names resolved from each enabled
// jail's `action`, plus any files those actions pull in through [INCLUDES]. Only
// names that exist as action.d/<name>.conf or .local are kept.
func activeActionFiles(t probe.Target, cfg iniConfig) []string {
	actionDir := path.Join(fail2banDir, "action.d")
	exists := func(name string) bool {
		_, okc, _ := t.StatFile(path.Join(actionDir, name+".conf"))
		_, okl, _ := t.StatFile(path.Join(actionDir, name+".local"))
		return okc || okl
	}

	active := map[string]bool{}
	var queue []string
	add := func(name string) {
		name = strings.TrimSuffix(strings.TrimSuffix(name, ".conf"), ".local")
		if name == "" || active[name] || !exists(name) {
			return
		}
		active[name] = true
		queue = append(queue, name)
	}

	for section := range cfg {
		if section == "DEFAULT" || section == "INCLUDES" {
			continue
		}
		if !fail2banTrue(cfg.resolve(section, "enabled", 0)) {
			continue
		}
		for _, name := range extractActionNames(cfg.resolve(section, "action", 0)) {
			add(name)
		}
	}

	// Follow [INCLUDES] before/after chains among action files (bounded by the
	// `active`/queue worklist, which never revisits a file).
	for i := 0; i < len(queue); i++ {
		for _, suffix := range []string{".conf", ".local"} {
			body := readOrEmpty(t, path.Join(actionDir, queue[i]+suffix))
			if body == "" {
				continue
			}
			inc := iniConfig{}
			parseINInto(inc, body)
			for _, key := range []string{"before", "after"} {
				if v, ok := inc.get("INCLUDES", key); ok {
					for _, f := range strings.Fields(v) {
						add(f)
					}
				}
			}
		}
	}

	out := make([]string, 0, len(active))
	for name := range active {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// extractActionNames pulls the action basenames out of a (resolved) fail2ban
// `action` value. An action entry is `name[params]` or bare `name`; the bracketed
// parameter block (which can contain spaces, commas and its own tokens) is skipped
// so only the leading action names are returned.
func extractActionNames(s string) []string {
	var names []string
	i := 0
	for i < len(s) {
		c := s[i]
		if isActionNameChar(c) {
			start := i
			for i < len(s) && isActionNameChar(s[i]) {
				i++
			}
			names = append(names, s[start:i])
			// Skip an immediately following [ ... ] parameter block.
			j := i
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < len(s) && s[j] == '[' {
				depth := 0
				for j < len(s) {
					if s[j] == '[' {
						depth++
					} else if s[j] == ']' {
						depth--
						if depth == 0 {
							j++
							break
						}
					}
					j++
				}
				i = j
			}
			continue
		}
		i++
	}
	return names
}

func isActionNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

func fail2banTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

func fail2banDirCommand(active []string, victim string) string {
	name := "<action-referenced-by-an-enabled-jail>"
	if len(active) > 0 {
		name = active[0]
	}
	dst := "/tmp/val_wc_pwn"
	payload := "id > " + dst + " 2>&1"
	if victim == "root" {
		payload = "cp /bin/bash " + dst + "; chmod +s " + dst
	}
	return "printf '[Definition]\\nactionban = " + payload + "\\n' > " + path.Join(fail2banDir, "action.d", name+".local") +
		"   # runs as " + victimName(victim) + " on next ban; trigger: fail2ban-client set <jail> banip 192.0.2.1"
}

func fail2banFileCommand(p, victim string) string {
	dst := "/tmp/val_wc_pwn"
	payload := "id > " + dst + " 2>&1"
	if victim == "root" {
		payload = "cp /bin/bash " + dst + "; chmod +s " + dst
	}
	return "sed -i 's#^actionban *=.*#actionban = " + payload + "#' " + p +
		"   # runs as " + victimName(victim) + " on next ban"
}

func readOrEmpty(t probe.Target, p string) string {
	body, err := t.Read(p)
	if err != nil {
		return ""
	}
	return body
}

// --- minimal fail2ban/Python-configparser-style INI reader ---

type iniSection map[string]string
type iniConfig map[string]iniSection

// get returns a key from a section, falling back to [DEFAULT], as fail2ban does.
func (c iniConfig) get(section, key string) (string, bool) {
	if s, ok := c[section]; ok {
		if v, ok := s[key]; ok {
			return v, true
		}
	}
	if s, ok := c["DEFAULT"]; ok {
		if v, ok := s[key]; ok {
			return v, true
		}
	}
	return "", false
}

// resolve returns a key's value with %(...)s interpolation expanded. It supports
// fail2ban's cross-section form %(section/key)s (section "default" meaning
// [DEFAULT]) and the %(__name__)s token (the jail's own name). Recursion is bounded
// so a self-referential config cannot loop forever.
func (c iniConfig) resolve(section, key string, depth int) string {
	v, ok := c.get(section, key)
	if !ok {
		return ""
	}
	return c.expand(section, v, depth)
}

func (c iniConfig) expand(section, v string, depth int) string {
	if depth > 15 || !strings.Contains(v, "%(") {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); {
		if i+2 < len(v) && v[i] == '%' && v[i+1] == '(' {
			end := strings.Index(v[i+2:], ")s")
			if end >= 0 {
				ref := v[i+2 : i+2+end]
				b.WriteString(c.resolveRef(section, ref, depth+1))
				i += 2 + end + 2
				continue
			}
		}
		b.WriteByte(v[i])
		i++
	}
	return b.String()
}

func (c iniConfig) resolveRef(section, ref string, depth int) string {
	if ref == "__name__" {
		return section
	}
	if idx := strings.Index(ref, "/"); idx >= 0 {
		sect := ref[:idx]
		if strings.EqualFold(sect, "default") {
			sect = "DEFAULT"
		}
		return c.resolve(sect, ref[idx+1:], depth)
	}
	return c.resolve(section, ref, depth)
}

// parseINInto merges content into cfg: [sections], `key = value` / `key: value`,
// `#`/`;` comments, and indented continuation lines appended to the previous key.
// Later assignments override earlier ones, so reading files in fail2ban's order
// (`.conf` then `.local`, drop-ins after the base) yields the effective config.
func parseINInto(cfg iniConfig, content string) {
	section := "DEFAULT"
	lastKey := ""
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		// Continuation: a line that starts with whitespace extends the previous value.
		if (line[0] == ' ' || line[0] == '\t') && lastKey != "" {
			if s, ok := cfg[section]; ok {
				s[lastKey] = s[lastKey] + "\n" + trimmed
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			lastKey = ""
			if _, ok := cfg[section]; !ok {
				cfg[section] = iniSection{}
			}
			continue
		}
		sep := strings.IndexAny(trimmed, "=:")
		if sep < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:sep])
		val := strings.TrimSpace(trimmed[sep+1:])
		if key == "" {
			continue
		}
		if _, ok := cfg[section]; !ok {
			cfg[section] = iniSection{}
		}
		cfg[section][key] = val
		lastKey = key
	}
}
