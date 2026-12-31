// Postfix master.cf pipe-transport scripts (part of check T-21).
//
// A Postfix `pipe` service in /etc/postfix/master.cf runs an external command on
// mail delivery with the rights of its user= attribute:
//
//	dfilt     unix  -       n       n       -       -       pipe
//	  flags=Rq user=filter argv=/etc/postfix/disclaimer -f ${sender} -- ${recipient}
//
// If the argv program (or the directory holding it) is writable by someone other
// than that user, that someone runs code as the user whenever mail is routed to
// the transport. On HTB Postfish /etc/postfix/disclaimer was group-writable and
// ran as user=filter.
//
// Verified live on CentOS Stream 10 (Postfix 3.8.5):
//   - A pipe service with user=vsp_filter and an attacker-writable argv script,
//     attached via content_filter, ran the script as uid 980 (vsp_filter) on
//     delivery of a test message sent with sendmail ("disclaimer ran as uid=980
//     user=vsp_filter").
//   - Postfix REFUSES user=root for pipe: the delivery failed with
//     "fatal: user= command-line attribute specifies root privileges", so a
//     user=root pipe is never a path and is skipped.
//   - SELinux Enforcing confines the pipe child to the postfix_pipe_t domain,
//     which limits its filesystem writes; the UID escalation itself still happens.
//     As elsewhere in T-21 (inetd/xinetd), the MAC layer is not modelled here.
//
// A pipe service only runs when something routes mail to it, so it is reported at
// the computed severity only when it is referenced (content_filter, a *_transport
// parameter, a master.cf -o override, or transport_maps) AND Postfix is running or
// enabled; otherwise it is reported LOW, matching the inetd/xinetd conventions.
package sysvinit

import (
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

const postfixDir = "/etc/postfix"

// masterService is one master.cf service entry after continuation lines are joined.
type masterService struct {
	name    string
	command string
	args    []string
}

// logicalLines joins Postfix configuration continuation lines. A physical line
// whose first non-blank character is '#', or that is blank, is dropped; a line
// that begins with whitespace continues the previous logical line (master.cf(5),
// postconf(5)). Used for both master.cf and main.cf.
func logicalLines(content string) []string {
	var out []string
	cur := ""
	flush := func() {
		if strings.TrimSpace(cur) != "" {
			out = append(out, cur)
		}
		cur = ""
	}
	for _, raw := range strings.Split(content, "\n") {
		trimmed := strings.TrimLeft(raw, " \t\r\f\v")
		if trimmed == "" || trimmed[0] == '#' {
			continue // blank or comment line
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			cur += " " + trimmed // continuation
			continue
		}
		flush()
		cur = trimmed
	}
	flush()
	return out
}

// parseMasterCf returns the pipe service entries of a master.cf.
func parseMasterCf(content string) []masterService {
	var svcs []masterService
	for _, line := range logicalLines(content) {
		f := strings.Fields(line)
		// name type private unpriv chroot wakeup maxproc command [args...]
		if len(f) < 8 {
			continue
		}
		svcs = append(svcs, masterService{name: f[0], command: f[7], args: f[8:]})
	}
	return svcs
}

// pipeUserAndArgv extracts the user= account and the argv= command vector of a
// pipe service. argv= must be the last attribute (pipe(8)), so its value and every
// following token form the command. ok is false when either attribute is absent.
func pipeUserAndArgv(args []string) (user string, argv []string, ok bool) {
	for i, a := range args {
		switch {
		case strings.HasPrefix(a, "user="):
			user = a[len("user="):]
		case strings.HasPrefix(a, "argv="):
			argv = append([]string{a[len("argv="):]}, args[i+1:]...)
		}
	}
	if u := strings.IndexByte(user, ':'); u >= 0 {
		user = user[:u] // user=name:group
	}
	if user == "" || len(argv) == 0 || argv[0] == "" {
		return "", nil, false
	}
	return user, argv, true
}

// scanPostfix reports writable scripts run by Postfix master.cf pipe transports.
func scanPostfix(t probe.Target) []probe.Finding {
	masterPath := path.Join(postfixDir, "master.cf")
	content, err := t.Read(masterPath)
	if err != nil {
		return nil // no master.cf: Postfix not configured here
	}
	refs := postfixReferences(t)
	running := postfixRunning(t)
	enabled := postfixEnabled(t)

	var findings []probe.Finding
	for _, svc := range parseMasterCf(content) {
		if svc.command != "pipe" {
			continue
		}
		user, argv, ok := pipeUserAndArgv(svc.args)
		if !ok {
			continue
		}
		victim := resolveUser(t, user)
		if victim == "root" || user == "0" {
			continue // Postfix refuses user=root for pipe: not a path
		}
		prog := argv[0]
		if !strings.HasPrefix(prog, "/") {
			continue // relative program: not evaluated (as inetd/xinetd)
		}
		for _, target := range resolveServerTargets(prog, argv[1:], false) {
			findings = append(findings, checkPostfixTarget(t, svc.name, victim, target, refs[svc.name], running, enabled)...)
		}
	}
	return findings
}

// checkPostfixTarget reports a writable or replaceable pipe-transport program.
func checkPostfixTarget(t probe.Target, svcName, victim, target string, referenced, running, enabled bool) []probe.Finding {
	if viaProcFS(t, target) {
		return nil
	}
	perm, ok, _ := t.StatFile(target)
	if !ok {
		return nil
	}
	effect := fmt.Sprintf("is run by the Postfix pipe transport %q (master.cf) as %s on mail delivery", svcName, victim)
	if f, writable := t.WritableFor(perm, victim, effect); writable {
		if isScript(t, target) {
			f.Exploit = fmt.Sprintf("echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> %s   # then send mail routed to the %q transport to run it as %s", target, svcName, victim)
		} else {
			f.Exploit = fmt.Sprintf("cp /path/to/payload %s   # overwrite the program, then send mail routed to the %q transport to run it as %s", target, svcName, victim)
		}
		return []probe.Finding{postfixInert(f, svcName, referenced, running, enabled)}
	}
	repEffect := effect + "; replace it via its writable directory"
	if f, rep := t.ReplaceableFor(target, victim, repEffect); rep {
		f.Exploit = fmt.Sprintf("mv %s %s.bak && cp /path/to/payload %s && chmod +x %s   # then send mail routed to the %q transport to run it as %s", target, target, target, target, svcName, victim)
		return []probe.Finding{postfixInert(f, svcName, referenced, running, enabled)}
	}
	return nil
}

// postfixInert lowers a pipe-transport finding to LOW when the transport is not
// referenced (no mail reaches it) or when Postfix is neither running nor enabled.
func postfixInert(f probe.Finding, svcName string, referenced, running, enabled bool) probe.Finding {
	if !referenced {
		f.Sev = probe.SevLow
		f.Effect += fmt.Sprintf(" - inert: pipe service %q is defined in master.cf but not referenced by content_filter, a *_transport, a -o override or transport_maps, so no mail is routed to it", svcName)
		return f
	}
	if !running && !enabled {
		f.Sev = probe.SevLow
		f.Effect += " - inert while Postfix is neither running nor enabled (it is neither)"
		return f
	}
	return f
}

// postfixReferences returns the set of transport names mail is routed to, drawn
// from main.cf (content_filter and *_transport parameters, and transport_maps flat
// files) and from master.cf -o overrides. A pipe service is only triggered when
// its name is in this set. Missing a reference only lowers a finding to LOW, never
// hides it, so obscure routing paths are a safe under-approximation.
func postfixReferences(t probe.Target) map[string]bool {
	refs := map[string]bool{}
	add := func(spec string) {
		spec = strings.TrimSpace(spec)
		if i := strings.IndexByte(spec, ':'); i >= 0 {
			spec = spec[:i] // transport:nexthop
		}
		if spec != "" {
			refs[spec] = true
		}
	}

	if main, err := t.Read(path.Join(postfixDir, "main.cf")); err == nil {
		for _, line := range logicalLines(main) {
			eq := strings.IndexByte(line, '=')
			if eq < 0 {
				continue
			}
			key := strings.TrimSpace(line[:eq])
			val := strings.TrimSpace(line[eq+1:])
			switch {
			case key == "content_filter" || strings.HasSuffix(key, "_transport"):
				add(val)
			case key == "transport_maps":
				for _, name := range transportMapTransports(t, val) {
					refs[name] = true
				}
			}
		}
	}

	if master, err := t.Read(path.Join(postfixDir, "master.cf")); err == nil {
		for _, line := range logicalLines(master) {
			f := strings.Fields(line)
			for i := 0; i < len(f); i++ {
				opt := ""
				switch {
				case f[i] == "-o" && i+1 < len(f):
					opt = f[i+1]
				case strings.HasPrefix(f[i], "-o") && len(f[i]) > 2:
					opt = f[i][2:]
				}
				if eq := strings.IndexByte(opt, '='); eq >= 0 {
					key := opt[:eq]
					if key == "content_filter" || strings.HasSuffix(key, "_transport") {
						add(opt[eq+1:])
					}
				}
			}
		}
	}
	return refs
}

// transportMapTransports reads the right-hand transports of the flat-file sources
// named by a transport_maps value (e.g. "hash:/etc/postfix/transport"). Only
// absolute, readable sources are consulted; a database-only map is skipped.
func transportMapTransports(t probe.Target, value string) []string {
	var out []string
	for _, spec := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		p := spec
		if i := strings.IndexByte(p, ':'); i >= 0 {
			p = p[i+1:] // drop the "hash:" / "lmdb:" / "texthash:" type prefix
		}
		if !strings.HasPrefix(p, "/") {
			continue
		}
		content, err := t.Read(p)
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			transport := f[1]
			if i := strings.IndexByte(transport, ':'); i >= 0 {
				transport = transport[:i]
			}
			if transport != "" {
				out = append(out, transport)
			}
		}
	}
	return out
}

// postfixRunning reports whether a Postfix master daemon is running, matched by
// its command line (/usr/libexec/postfix/master or /usr/lib/postfix/.../master),
// which is more specific than the generic comm "master".
func postfixRunning(t probe.Target) bool {
	for _, e := range t.Entries("/proc") {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		raw, err := t.Read(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		argv0 := strings.SplitN(strings.TrimLeft(raw, "\x00"), "\x00", 2)[0]
		if strings.Contains(argv0, "postfix/") && path.Base(argv0) == "master" {
			return true
		}
	}
	return false
}

// postfixEnabled reports whether postfix.service is enabled, i.e. wanted by a
// systemd target (the enable symlink). Checked across the common .wants dirs.
func postfixEnabled(t probe.Target) bool {
	for _, target := range []string{"multi-user.target", "mail-transport-agent.target"} {
		p := path.Join("/etc/systemd/system", target+".wants", "postfix.service")
		if t.Exists(p) || t.IsSymlink(p) {
			return true
		}
	}
	return false
}
