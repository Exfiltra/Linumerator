// Package sessionsockets implements check T-23: tmux server sockets that another
// user can connect to.
//
// A tmux server runs as the user who started it and executes whatever a connected
// client asks. On tmux < 3.3, being able to connect to the server's Unix-domain
// socket is therefore a shell as its owner (`tmux -S <sock> attach`); a root-owned
// socket a non-root user can connect to is a root shell. Verified live on Ubuntu
// 16.04 (tmux 2.1): a non-root user ran `id` in root's session through a 0777
// socket and got uid=0.
//
// tmux 3.3 added a server ACL ("CHANGES FROM 3.2a TO 3.3": "Add an ACL list for
// users connecting to the tmux socket"). server_acl_init allows only the server's
// own uid and root; any other client is accepted and then dropped with "access not
// allowed", whatever the socket mode. Only an explicit `server-access -a <user>`
// (read-write, shown as "(W)") or `-r` (read-only, "(R)") lets another user in.
// Verified live on CentOS Stream 10 (tmux 3.3a): 0777 socket, empty ACL -> access
// not allowed; (R) -> "client is read-only"; (W) -> uid=0 in root's session. So
// on tmux >= 3.3 the socket mode is only the first gate and the ACL decides.
//
// Reading the ACL means running a tmux client against the socket. The check never
// does that as root: whatever listens on the socket acts as the "server", and the
// tmux client executes a shell path the server sends (client_dispatch_wait handles
// MSG_SHELL with server-supplied data), so a root client connecting to another
// user's socket would hand that user root. The query runs as the socket's OWNER
// (runuser -u <owner>), who tmux always admits and who gains nothing a hostile
// server could not already do as itself, under a timeout. When the scanner is not
// root, runuser fails and the ACL is reported as unreadable.
//
// Connecting needs the write bit on the socket inode and search permission on
// every directory on the way (probe.Reach), so the default layout (0700
// /tmp/tmux-<uid>, 0660/0600 socket) is quiet.
//
// Not reported here:
//   - GNU screen. Its session endpoint was a FIFO, not a socket, on Ubuntu 16.04
//     (screen 4.3.1), so it never appears in /proc/net/unix; and with S-root and
//     the FIFO at 0777 screen still refused another user ("You are not the owner",
//     "must have mode 700"). Cross-user screen needs multiuser mode + acladd + a
//     setuid-root screen, which is a different finding.
//   - ssh-agent / gpg-agent. OpenSSH ssh-agent checks SO_PEERCRED and refuses a
//     client of another uid; a 0777 agent socket refused a second user on both VMs.
//
// Documentation: docs/T-23-session-sockets.md
package sessionsockets

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// isTmuxSocket reports whether a listening socket path is a tmux server socket.
// tmux keeps its sockets in a directory named tmux-<uid> (default
// /tmp/tmux-<uid>/default, or under $TMUX_TMPDIR); matching the directory
// component catches renamed sockets (`tmux -L name`) in the same directory.
func isTmuxSocket(socketPath string) bool {
	for _, part := range strings.Split(socketPath, "/") {
		if strings.HasPrefix(part, "tmux-") {
			return true
		}
	}
	return false
}

// customTmuxSockets discovers tmux server sockets placed outside a tmux-<uid>
// directory with `tmux -S <path>` (e.g. HTB Valentine's /.devs/dev_sess), which
// isTmuxSocket cannot recognise by path alone. It reads the command line of every
// running tmux process (server or client) and keeps each -S path that is also a
// live listening socket in /proc/net/unix. Cross-checking against the listening
// set is what makes this safe: a stale -S argument, or any non-tmux listener that
// happens to sit on an /opt path, is never classified as tmux.
//
// /proc/<pid>/cmdline is world-readable by default (verified on CentOS Stream 10:
// a root tmux server's cmdline was -r--r--r-- and retained the original -S
// argument; the server's setproctitle did not rewrite it). A low-privilege scan
// under hidepid, or against a process it may not read, simply does not discover
// the path and reports nothing for it - never a false positive.
func customTmuxSockets(t probe.Target, listening map[string]bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range t.Entries("/proc") {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		raw, err := t.Read(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		argv := strings.Split(strings.TrimRight(raw, "\x00"), "\x00")
		if len(argv) == 0 || path.Base(argv[0]) != "tmux" {
			continue
		}
		for _, p := range tmuxSocketArgs(argv) {
			if listening[p] && !isTmuxSocket(p) && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// tmuxSocketArgs extracts the socket paths of the -S option from a tmux argv.
// tmux parses options with getopt, so -S takes the socket path either as the next
// argument ("-S /path") or attached to the flag ("-S/path"). Other forms (a
// trailing -S bundled with non-argument flags) are left unparsed; the listening
// cross-check means a missed path only means "not reported", never a wrong report.
func tmuxSocketArgs(argv []string) []string {
	var out []string
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-S":
			if i+1 < len(argv) {
				out = append(out, path.Clean(argv[i+1]))
				i++
			}
		case strings.HasPrefix(a, "-S") && !strings.HasPrefix(a, "--"):
			out = append(out, path.Clean(a[2:]))
		}
	}
	return out
}

// tmuxVersion is the installed tmux version. known is false when tmux -V cannot
// be run or parsed. "tmux master" (a development build) counts as >= 3.3.
type tmuxVersion struct {
	raw          string
	major, minor int
	known        bool
}

var reTmuxVersion = regexp.MustCompile(`(\d+)\.(\d+)`)

func parseTmuxVersion(out string) tmuxVersion {
	raw := strings.TrimSpace(out)
	v := tmuxVersion{raw: raw}
	if !strings.HasPrefix(raw, "tmux ") {
		return v
	}
	if strings.Contains(raw, "master") {
		v.major, v.minor, v.known = 99, 0, true
		return v
	}
	m := reTmuxVersion.FindStringSubmatch(raw)
	if m == nil {
		return v
	}
	v.major, _ = strconv.Atoi(m[1])
	v.minor, _ = strconv.Atoi(m[2])
	v.known = true
	return v
}

// hasServerACL reports whether this tmux version enforces the server-access ACL.
func (v tmuxVersion) hasServerACL() bool {
	return v.major > 3 || (v.major == 3 && v.minor >= 3)
}

var reACLEntry = regexp.MustCompile(`^(\S+) \(([RW])\)$`)

// serverACL lists the users the tmux server at socketPath admits beyond its owner
// and root, queried as the socket's owner (see the package doc for why never as
// root). ok is false when the list cannot be read or does not parse.
func serverACL(t probe.Target, owner, socketPath string) (write, read []string, ok bool) {
	if owner == "" {
		return nil, nil, false
	}
	out, err := t.Command("timeout", "5", "runuser", "-u", owner, "--", "tmux", "-S", socketPath, "server-access", "-l")
	if err != nil {
		return nil, nil, false
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := reACLEntry.FindStringSubmatch(line)
		if m == nil {
			return nil, nil, false // unexpected output: do not guess
		}
		if m[2] == "W" {
			write = append(write, m[1])
		} else {
			read = append(read, m[1])
		}
	}
	return write, read, true
}

// canConnect keeps the users whose socket permission bits let them connect (write
// on the socket inode): every user when it is world-writable, members of the
// owning group when it is group-writable. Directory traversal is applied later by
// probe.Reach.
func canConnect(t probe.Target, perm probe.Permission, users []string) []string {
	members := map[string]bool{}
	if perm.Mode&0o020 != 0 {
		for _, m := range t.GroupMembers(perm.Group) {
			members[m] = true
		}
	}
	var out []string
	for _, u := range users {
		if perm.Mode&0o002 != 0 || members[u] {
			out = append(out, u)
		}
	}
	return out
}

// Check reports tmux server sockets another user can connect to and use.
func Check() (bool, string) {
	return scan(probe.System())
}

func scan(t probe.Target) (bool, string) {
	listening := t.ListeningUnixSockets()

	pathSet := map[string]bool{}
	for p := range listening {
		if isTmuxSocket(p) {
			pathSet[p] = true
		}
	}
	// Custom `tmux -S <path>` sockets outside a tmux-<uid> directory, discovered
	// from running tmux process command lines and confirmed against /proc/net/unix.
	for _, p := range customTmuxSockets(t, listening) {
		pathSet[p] = true
	}
	if len(pathSet) == 0 {
		return probe.Verdict(t.Report(nil))
	}
	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var version tmuxVersion
	if out, err := t.Command("tmux", "-V"); err == nil {
		version = parseTmuxVersion(out)
	}

	var findings []probe.Finding
	for _, p := range paths {
		perm, err := t.Stat(p)
		if err != nil || perm.Mode&os.ModeSocket == 0 {
			continue // must still be a socket on disk, not a leftover file
		}
		owner := perm.Owner
		victim := owner
		if victim == "" {
			victim = "uid " + strconv.Itoa(perm.UID)
		}
		effect := "connect to the tmux server and run commands as " + victim
		finding, ok := t.WritableFor(perm, victim, effect)
		if !ok {
			continue // nobody but the owner (or root) can connect
		}
		finding.Evidence = strings.Replace(finding.Evidence, "is writable by", "is a live tmux session socket connectable by", 1)
		finding.Command = "restrict the socket and its tmux-<uid> directory to owner-only (chmod 700)"
		finding.Exploit = "tmux -S " + probe.ShellQuote(p) + " attach   # run commands as the socket owner " + victim

		switch {
		case !version.known:
			finding.Evidence += "; tmux version unknown - before tmux 3.3 a connectable socket alone allows takeover"
		case !version.hasServerACL():
			finding.Evidence += "; " + version.raw + " (< 3.3, has no server-access ACL)"
		default:
			f, keep := applyServerACL(t, finding, perm, owner, victim, p, version)
			if !keep {
				continue
			}
			finding = f
		}
		findings = append(findings, finding)
	}

	return probe.Verdict(t.Report(probe.Dedupe(findings)))
}

// applyServerACL narrows a tmux >= 3.3 finding to what the server ACL allows. keep
// is false when the ACL admits no one who can also reach the socket.
func applyServerACL(t probe.Target, f probe.Finding, perm probe.Permission, owner, victim, socketPath string, v tmuxVersion) (probe.Finding, bool) {
	write, read, ok := serverACL(t, owner, socketPath)
	mode := fmt.Sprintf("(%s %s)", perm.ModeString(), perm.OwnerString())
	if !ok {
		f.Sev = probe.SevLow
		f.Evidence = fmt.Sprintf("is a live tmux session socket connectable by %s %s; %s denies other users by default (server-access ACL) and the ACL could not be read - unconfirmed", f.Actor, mode, v.raw)
		f.Effect = "connect to the tmux server as " + victim + " only if its owner granted access with tmux server-access"
		f.Command = "restrict the socket to owner-only (chmod 700 the tmux-<uid> directory)"
		if owner != "" {
			f.Confirm = "runuser -u " + probe.ShellQuote(owner) + " -- tmux -S " + probe.ShellQuote(socketPath) + " server-access -l   # list the ACL as the socket owner " + owner
		} else {
			f.Confirm = fmt.Sprintf("stat -c '%%a %%u:%%g %%n' %s   # owner UID %d has no /etc/passwd entry; inspect the tmux ACL as that UID", probe.ShellQuote(socketPath), perm.UID)
		}
		return f, true
	}
	if r, reached := t.Reach(socketPath, probe.Audience{Users: canConnect(t, perm, write)}, victim); reached {
		f.Actor = r.Scope
		f.Evidence = fmt.Sprintf("is a live tmux session socket (%s, >= 3.3); server-access grants read-write to %s, who can connect %s", v.raw, r.Scope, mode)
		f.Command = "tmux -S " + probe.ShellQuote(socketPath) + " server-access -d <user>   # remove the grant, then restrict the socket to owner-only"
		f.Exploit = "tmux -S " + probe.ShellQuote(socketPath) + " attach   # run commands as " + victim
		return f, true
	}
	if r, reached := t.Reach(socketPath, probe.Audience{Users: canConnect(t, perm, read)}, victim); reached {
		f.Actor = r.Scope
		f.Sev = probe.SevMedium
		f.Evidence = fmt.Sprintf("is a live tmux session socket (%s, >= 3.3); server-access grants read-only access to %s, who can connect %s", v.raw, r.Scope, mode)
		f.Effect = "attach read-only and watch " + victim + "'s tmux session (no command input)"
		f.Command = "tmux -S " + probe.ShellQuote(socketPath) + " server-access -d <user>   # remove the grant, then restrict the socket to owner-only"
		f.Exploit = "tmux -S " + probe.ShellQuote(socketPath) + " attach -r   # watch " + victim + "'s session read-only"
		return f, true
	}
	return f, false // tmux >= 3.3 with no usable grant: the loose mode alone gives nothing
}
