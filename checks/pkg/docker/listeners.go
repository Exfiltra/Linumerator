package docker

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// This file discovers the container daemon's actual listening endpoints - the
// TCP ports and custom Unix sockets a daemon is bound to beyond the fixed socket
// paths of docker.go - and reports the ones that hand the root daemon API to a
// local (or remote) user.
//
// A rootful Docker/Podman daemon reachable over an unauthenticated endpoint is
// the same root path as a world-writable docker.sock: whoever can reach the API
// can start a container that bind-mounts the host root filesystem and becomes
// root. Three exposures are covered here that the fixed-socket scan misses:
//
//   - dockerd -H tcp://... without TLS client verification (the classic
//     tcp://0.0.0.0:2375 "open Docker API", and the loopback 127.0.0.1:2375 that
//     every local user can still reach).
//   - dockerd -H unix:///custom/path.sock pointed at a non-default socket whose
//     mode (0666, a non-root owner, ...) grants a non-root user.
//   - podman system service tcp://... / unix://... listeners.
//
// Endpoints are read from configuration and /proc only (the running daemon's
// /proc/<pid>/cmdline, /etc/docker/daemon.json, and systemd ExecStart drop-ins);
// no connection is ever opened to the daemon API. Liveness is decided from
// /proc/net/tcp(6) (a port in LISTEN state) for TCP and from socketStale (which
// reuses the existing /proc/net/unix + bare connect(2) staleness probe) for Unix
// sockets, so a configured-but-not-listening endpoint is reported inert (LOW),
// never as a live root path.

// hostEndpoint is one address a daemon is (or is configured to be) bound to.
type hostEndpoint struct {
	proto string // "tcp" or "unix"
	host  string // TCP bind host ("", "0.0.0.0", "127.0.0.1", "::", an IP)
	port  int    // TCP port
	path  string // Unix socket path
}

// scanDaemonListeners reports Docker and Podman endpoints beyond the fixed
// socket paths: TCP listeners without TLS client verification, and custom Unix
// sockets. seenReal already holds the real paths of the fixed sockets handled by
// docker.go, so a custom socket that resolves to one of them is not reported
// twice.
func scanDaemonListeners(t probe.Target, seenReal map[string]bool) []probe.Finding {
	var findings []probe.Finding
	listening := listeningTCPPorts(t)

	// --- Docker ---
	if dockerInstalled(t) {
		tlsVerify := dockerTLSVerify(t)
		for _, ep := range dockerEndpoints(t) {
			if ep.proto == "tcp" {
				if f, ok := tcpListenerFinding(t, "Docker", ep, tlsVerify, listening, 0); ok {
					findings = append(findings, f)
				}
				continue
			}
			if f, ok := customSocketFinding(t, "Docker", ep.path, seenReal); ok {
				findings = append(findings, f)
			}
		}
	}

	// --- Podman "system service" ---
	for _, svc := range podmanServiceEndpoints(t) {
		if svc.ep.proto == "tcp" {
			// Podman's API service has no TLS; any reachable tcp listener grants
			// the user the service runs as.
			if f, ok := tcpListenerFinding(t, "Podman", svc.ep, false, listening, svc.uid); ok {
				findings = append(findings, f)
			}
			continue
		}
		if f, ok := customSocketFinding(t, "Podman", svc.ep.path, seenReal); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

// tcpListenerFinding reports a daemon bound to a TCP endpoint without TLS client
// verification. ownerUID is the UID the daemon runs as (0 for a rootful daemon);
// when non-zero the endpoint grants that user, not root.
func tcpListenerFinding(t probe.Target, runtime string, ep hostEndpoint, tlsVerify bool, listening map[int]bool, ownerUID int) (probe.Finding, bool) {
	if tlsVerify {
		return probe.Finding{}, false // client-certificate auth: not an open API
	}
	victim := "root"
	if ownerUID != 0 {
		victim = userOrUID(t, ownerUID)
	}

	addr := ep.host
	if addr == "" {
		addr = "0.0.0.0"
	}
	hostForCmd := addr
	if addr == "0.0.0.0" || addr == "::" {
		hostForCmd = "127.0.0.1" // a routable target for the printed confirm/exploit
	}
	remote := addr != "127.0.0.1" && addr != "::1" && !strings.HasPrefix(addr, "127.")
	reach := "any local user"
	if remote {
		reach = "any local user, and any host that can route to " + addr + ":" + strconv.Itoa(ep.port) + ","
	}

	gain := "the root " + runtime + " daemon API"
	if victim != "root" {
		gain = runtime + "'s daemon API (running as " + victim + ")"
	}

	if !listening[ep.port] {
		// Configured but nothing is listening on the port: inert, not a live path.
		return probe.Finding{
			Path:     "tcp://" + addr + ":" + strconv.Itoa(ep.port),
			Evidence: fmt.Sprintf("%s is configured to listen on tcp://%s:%d without TLS client verification, but nothing is listening on the port now - unconfirmed: inert until the daemon binds it", runtime, addr, ep.port),
			Actor:    reach,
			Gains:    victim,
			Effect:   "if the daemon binds this endpoint, drive " + gain + " and start a container that mounts the host filesystem",
			Command:  "do not expose the " + runtime + " API over TCP; if you must, require TLS client certificates (--tlsverify) and bind to localhost only",
			Confirm:  "ss -ltnp | grep :" + strconv.Itoa(ep.port) + "   # is anything actually listening?",
			Sev:      probe.SevLow,
		}, true
	}

	f := probe.Finding{
		Path:     "tcp://" + addr + ":" + strconv.Itoa(ep.port),
		Evidence: fmt.Sprintf("%s daemon is listening on tcp://%s:%d with no TLS client verification (--tlsverify absent): %s can drive the API unauthenticated", runtime, addr, ep.port, reach),
		Actor:    reach,
		Gains:    victim,
		Effect:   "drive " + gain + " to start a container that mounts the host filesystem and " + gainVerb(victim),
		Command:  "do not expose the " + runtime + " API over TCP; if you must, require TLS client certificates (--tlsverify) and bind to localhost only",
		Confirm:  "curl -s http://" + hostForCmd + ":" + strconv.Itoa(ep.port) + "/_ping   # returns OK with no credentials",
		Exploit:  dockerTCPExploit(runtime, hostForCmd, ep.port, victim),
		// Any local user reaching an unauthenticated root daemon is a full root
		// path; it is reported HIGH (not the computed CRITICAL) because the API's
		// authorization cannot be confirmed from files alone - the tool never
		// connects to it - and an authz plugin could in principle gate it.
		Sev: probe.SevHigh,
	}
	return f, true
}

// gainVerb renders the tail of the effect clause for the victim.
func gainVerb(victim string) string {
	if victim == "root" {
		return "become root"
	}
	return "execute commands as " + victim
}

// dockerTCPExploit renders the runtime-appropriate exploit command for a TCP API.
func dockerTCPExploit(runtime, host string, port int, victim string) string {
	note := ""
	if victim != "root" {
		note = "   # runs with " + victim + "'s privileges, not root"
	}
	if runtime == "Podman" {
		return fmt.Sprintf("podman --url tcp://%s:%d run -v /:/mnt --rm -it alpine chroot /mnt sh%s", host, port, note)
	}
	return fmt.Sprintf("docker -H tcp://%s:%d run -v /:/mnt --rm -it alpine chroot /mnt sh%s", host, port, note)
}

// customSocketFinding applies the fixed-socket access logic (owner, group, ACL,
// world write, traversal, staleness) to a Unix socket at a non-default path, and
// returns a finding when a non-root user can reach it. seenReal dedups a custom
// path that resolves to a socket docker.go already handled.
func customSocketFinding(t probe.Target, runtime, sockPath string, seenReal map[string]bool) (probe.Finding, bool) {
	if sockPath == "" {
		return probe.Finding{}, false
	}
	perm, err := t.Stat(sockPath)
	if err != nil || perm.Mode&os.ModeSocket == 0 {
		return probe.Finding{}, false
	}
	real, err := filepath.EvalSymlinks(t.Path(sockPath))
	if err != nil {
		real = t.Path(sockPath)
	}
	if seenReal[real] {
		return probe.Finding{}, false
	}
	seenReal[real] = true

	exploit := func(victim string) string {
		note := ""
		if victim != "root" {
			note = "   # runs with " + victim + "'s privileges, not root"
		}
		if runtime == "Podman" {
			return "podman --url unix://" + sockPath + " run -v /:/mnt --rm -it alpine chroot /mnt sh" + note
		}
		return "docker -H unix://" + sockPath + " run -v /:/mnt --rm -it alpine chroot /mnt sh" + note
	}

	// A socket owned by a non-root UID belongs to a rootless daemon: it grants
	// that user, not root (same rule as the fixed sockets in docker.go).
	if perm.UID != 0 {
		owner := perm.Owner
		if owner == "" {
			owner = "uid " + strconv.Itoa(perm.UID)
		}
		effect := "talk to the " + runtime + " daemon running as " + owner + " (socket owned by " + owner + ") and execute commands with " + owner + "'s privileges"
		f, writable := t.WritableFor(perm, owner, effect)
		if !writable || socketStale(t, sockPath) {
			return probe.Finding{}, false
		}
		f.Exploit = exploit(owner)
		return f, true
	}

	effect := "talk to the rootful " + runtime + " daemon on this custom socket to start a container mounting the host filesystem and become root"
	f, writable := t.Writable(perm, effect)
	if !writable || socketStale(t, sockPath) {
		return probe.Finding{}, false
	}
	f.Exploit = exploit("root")
	return f, true
}

// userOrUID names a UID, falling back to "uid N".
func userOrUID(t probe.Target, uid int) string {
	if uid == 0 {
		return "root"
	}
	if name := t.UserName(uid); name != "" {
		return name
	}
	return "uid " + strconv.Itoa(uid)
}

// dockerEndpoints lists the Docker daemon's configured bind addresses, drawn from
// the running dockerd command line (-H / --host), /etc/docker/daemon.json
// "hosts", and systemd docker.service ExecStart (unit + drop-ins). fd:// (systemd
// socket activation) resolves to /run/docker.sock, already a fixed socket, so it
// is ignored here. Duplicates are collapsed.
func dockerEndpoints(t probe.Target) []hostEndpoint {
	seen := map[string]bool{}
	var out []hostEndpoint
	add := func(spec string) {
		ep, ok := parseHostSpec(spec)
		if !ok {
			return
		}
		key := ep.proto + "|" + ep.host + "|" + strconv.Itoa(ep.port) + "|" + ep.path
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ep)
	}

	// Running dockerd command line: the authoritative source for what is bound.
	for _, args := range processCmdlines(t, "dockerd") {
		for _, spec := range hostFlags(args) {
			add(spec)
		}
	}
	// daemon.json "hosts".
	if raw, err := t.Read(daemonJSON); err == nil {
		var cfg struct {
			Hosts []string `json:"hosts"`
		}
		if json.Unmarshal([]byte(raw), &cfg) == nil {
			for _, h := range cfg.Hosts {
				add(h)
			}
		}
	}
	// systemd ExecStart (unit + drop-ins).
	for _, line := range dockerExecStartHosts(t) {
		add(line)
	}
	return out
}

// hostFlags extracts the -H / --host values from a daemon argument vector, in
// both "-H x" / "--host x" and "-H=x" / "--host=x" forms, and a repeated flag.
func hostFlags(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-H" || a == "--host":
			if i+1 < len(args) {
				out = append(out, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "-H="):
			out = append(out, strings.TrimPrefix(a, "-H="))
		case strings.HasPrefix(a, "--host="):
			out = append(out, strings.TrimPrefix(a, "--host="))
		}
	}
	return out
}

// parseHostSpec parses a Docker -H / daemon.json host spec into an endpoint.
// Recognises tcp://host:port and unix:///path (and a bare /path, which dockerd
// treats as a Unix socket). fd://, empty and unrecognised specs return ok=false.
func parseHostSpec(spec string) (hostEndpoint, bool) {
	spec = strings.TrimSpace(spec)
	switch {
	case spec == "" || strings.HasPrefix(spec, "fd://"):
		return hostEndpoint{}, false
	case strings.HasPrefix(spec, "unix://"):
		return hostEndpoint{proto: "unix", path: path.Clean(strings.TrimPrefix(spec, "unix://"))}, true
	case strings.HasPrefix(spec, "/"):
		return hostEndpoint{proto: "unix", path: path.Clean(spec)}, true
	case strings.HasPrefix(spec, "tcp://"):
		return parseTCP(strings.TrimPrefix(spec, "tcp://"))
	default:
		return hostEndpoint{}, false
	}
}

// parseTCP splits a "host:port" (host optional, IPv6 in brackets) into an
// endpoint, defaulting to the Docker plaintext API port 2375 when no port given.
func parseTCP(s string) (hostEndpoint, bool) {
	host, portStr := s, ""
	if strings.HasPrefix(s, "[") { // [::1]:2375
		if end := strings.Index(s, "]"); end >= 0 {
			host = s[1:end]
			rest := s[end+1:]
			portStr = strings.TrimPrefix(rest, ":")
		}
	} else if i := strings.LastIndex(s, ":"); i >= 0 {
		host, portStr = s[:i], s[i+1:]
	}
	port := 2375 // Docker's default plaintext API port
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return hostEndpoint{}, false
		}
		port = p
	}
	return hostEndpoint{proto: "tcp", host: host, port: port}, true
}

// dockerTLSVerify reports whether the Docker daemon requires TLS client
// certificates (--tlsverify, or daemon.json "tlsverify": true). Note that --tls
// alone (without verify) encrypts but does NOT authenticate clients, so it does
// not make a TCP endpoint safe and is deliberately not treated as verification.
func dockerTLSVerify(t probe.Target) bool {
	for _, args := range processCmdlines(t, "dockerd") {
		for _, a := range args {
			if a == "--tlsverify" || a == "--tlsverify=true" {
				return true
			}
		}
	}
	if raw, err := t.Read(daemonJSON); err == nil {
		var cfg struct {
			TLSVerify *bool `json:"tlsverify"`
		}
		if json.Unmarshal([]byte(raw), &cfg) == nil && cfg.TLSVerify != nil && *cfg.TLSVerify {
			return true
		}
	}
	for _, a := range dockerExecStartTokens(t) {
		if a == "--tlsverify" || a == "--tlsverify=true" {
			return true
		}
	}
	return false
}

// dockerExecStartHosts returns the -H / --host specs found in the systemd
// docker.service ExecStart line (base unit plus any .conf drop-in that overrides
// it). It is a best-effort text scan, used only when the daemon is not running
// from /proc (so config intent is still inspected).
func dockerExecStartHosts(t probe.Target) []string {
	return hostFlags(dockerExecStartTokens(t))
}

// dockerExecStartTokens returns the whitespace-split tokens of the effective
// docker.service ExecStart command. A later drop-in ExecStart= (including the
// reset "ExecStart=" then a new value) wins, matching systemd semantics.
func dockerExecStartTokens(t probe.Target) []string {
	var files []string
	for _, p := range []string{
		"/etc/systemd/system/docker.service",
		"/usr/lib/systemd/system/docker.service",
		"/lib/systemd/system/docker.service",
	} {
		if t.Exists(p) {
			files = append(files, p)
			break // the first that exists is the unit; drop-ins override it below
		}
	}
	for _, dir := range []string{
		"/etc/systemd/system/docker.service.d",
		"/usr/lib/systemd/system/docker.service.d",
	} {
		for _, e := range t.Entries(dir) {
			if strings.HasSuffix(e.Name(), ".conf") {
				files = append(files, dir+"/"+e.Name())
			}
		}
	}
	var tokens []string
	for _, f := range files {
		raw, err := t.Read(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "ExecStart=") {
				continue
			}
			val := strings.TrimPrefix(line, "ExecStart=")
			val = strings.TrimPrefix(val, "-") // ExecStart=-/usr/bin/... (ignore-failure prefix)
			if strings.TrimSpace(val) == "" {
				tokens = nil // ExecStart= reset: discard what came before
				continue
			}
			tokens = strings.Fields(val)
		}
	}
	return tokens
}

// podmanService is a podman "system service" listener plus the UID the podman
// process runs as (0 for a rootful service).
type podmanService struct {
	ep  hostEndpoint
	uid int
}

// podmanServiceEndpoints finds running "podman system service <addr>" processes
// and parses their listen address. Each is paired with the process's real UID so
// a rootless podman service is attributed to its user, not root.
func podmanServiceEndpoints(t probe.Target) []podmanService {
	var out []podmanService
	for _, pc := range processCmdlinesPID(t, "podman") {
		args := pc.args
		hasSystem, hasService := false, false
		for _, a := range args {
			switch a {
			case "system":
				hasSystem = true
			case "service":
				hasService = true
			}
		}
		if !hasService {
			continue
		}
		_ = hasSystem // "podman system service" and the alias "podman service"
		for _, a := range args[1:] {
			ep, ok := parseHostSpec(a)
			if !ok {
				continue
			}
			out = append(out, podmanService{ep: ep, uid: pidUID(t, pc.pid)})
			break
		}
	}
	return out
}

// listeningTCPPorts returns the set of TCP ports currently in LISTEN state,
// read from /proc/net/tcp and /proc/net/tcp6 (both world-readable). Used to
// confirm a configured TCP endpoint is actually bound, so a stale config entry
// is not reported as a live path.
func listeningTCPPorts(t probe.Target) map[int]bool {
	const tcpListen = "0A"
	out := map[int]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := t.Read(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(data, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != tcpListen {
				continue
			}
			local := fields[1] // HEXIP:HEXPORT
			i := strings.LastIndex(local, ":")
			if i < 0 {
				continue
			}
			if p, err := strconv.ParseUint(local[i+1:], 16, 32); err == nil {
				out[int(p)] = true
			}
		}
	}
	return out
}

// pidCmdline pairs a process's PID with its argument vector.
type pidCmdline struct {
	pid  string
	args []string
}

// processCmdlinesPID returns the argument vectors (with PIDs) of every running
// process whose argv[0] base name matches base.
func processCmdlinesPID(t probe.Target, base string) []pidCmdline {
	var out []pidCmdline
	for _, e := range t.Entries("/proc") {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		raw, err := t.Read("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		args := splitArgs(raw)
		if len(args) == 0 || path.Base(args[0]) != base {
			continue
		}
		out = append(out, pidCmdline{pid: e.Name(), args: args})
	}
	return out
}

// processCmdlines is processCmdlinesPID without the PIDs.
func processCmdlines(t probe.Target, base string) [][]string {
	var out [][]string
	for _, pc := range processCmdlinesPID(t, base) {
		out = append(out, pc.args)
	}
	return out
}

// splitArgs splits a NUL-delimited /proc/<pid>/cmdline into arguments, dropping a
// trailing empty element from the final NUL.
func splitArgs(raw string) []string {
	parts := strings.Split(raw, "\x00")
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

// pidUID reads the real UID of a process from /proc/<pid>/status ("Uid:" line:
// real effective saved fs). Returns 0 when it cannot be read (the safe default
// for a root-granting finding: do not silently downgrade).
func pidUID(t probe.Target, pid string) int {
	raw, err := t.Read("/proc/" + pid + "/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				if uid, err := strconv.Atoi(fields[0]); err == nil {
					return uid
				}
			}
		}
	}
	return 0
}
