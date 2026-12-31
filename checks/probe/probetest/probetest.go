// Package probetest builds throwaway filesystem roots so the checks can be
// unit tested without touching a real machine. The same production scan function
// runs, pointed at a temporary directory instead of "/".
//
// Tests that set file ownership need to run as root; they skip otherwise.
package probetest

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"linumerator/checks/probe"
)

// Env is one sandboxed root directory with the identity files a test needs.
type Env struct {
	t        *testing.T
	root     string
	users    map[string]int
	groups   map[string]int
	mounts   []string
	commands map[string]string
	xattrs   map[string]map[string][]byte
}

// New returns an empty sandbox that behaves like a plain ext4 host: root owns
// everything and "/" is mounted read-write with suid allowed.
func New(t *testing.T) *Env {
	t.Helper()

	env := &Env{
		t:      t,
		root:   t.TempDir(),
		users:  map[string]int{"root": 0},
		groups: map[string]int{"root": 0},
		mounts: []string{"/dev/sda1 / ext4 rw,relatime 0 0"},
	}
	env.syncIdentityFiles()
	return env
}

// Root returns the filesystem prefix of the sandbox.
func (e *Env) Root() string { return e.root }

// Path resolves an absolute host path inside the sandbox.
func (e *Env) Path(absolute string) string {
	return filepath.Join(e.root, filepath.Clean("/"+absolute))
}

// WithUsers adds accounts, so ownership can be reported by name.
func (e *Env) WithUsers(users map[string]int) *Env {
	for name, uid := range users {
		e.users[name] = uid
	}
	e.syncIdentityFiles()
	return e
}

// WithGroups adds groups, so a group-writable file can be attributed by name.
func (e *Env) WithGroups(groups map[string]int) *Env {
	for name, gid := range groups {
		e.groups[name] = gid
	}
	e.syncIdentityFiles()
	return e
}

// WithMounts replaces the mount table with the given /proc/mounts lines, which is
// how the nosuid behaviour of a check is exercised.
func (e *Env) WithMounts(lines ...string) *Env {
	e.mounts = lines
	e.write("/proc/mounts", 0o444, strings.Join(lines, "\n")+"\n", 0, 0)
	return e
}

// WithCommands replays canned output for the given command names, keyed by the
// program name, e.g. map with "getcap" for a getcap run.
func (e *Env) WithCommands(output map[string]string) *Env {
	e.commands = output
	return e
}

// WithXattr makes the target report value as the extended attribute name of
// absolute. Attributes in the security namespace (security.capability) need
// CAP_SETFCAP to write for real, so the sandbox supplies them through
// probe.Target.Xattr instead; every attribute not set here reads as absent.
func (e *Env) WithXattr(absolute, name string, value []byte) *Env {
	if e.xattrs == nil {
		e.xattrs = map[string]map[string][]byte{}
	}
	if e.xattrs[absolute] == nil {
		e.xattrs[absolute] = map[string][]byte{}
	}
	e.xattrs[absolute][name] = value
	return e
}

// Mkdir creates a directory, with the ownership a root process cannot normally
// give it.
func (e *Env) Mkdir(absolute string, mode os.FileMode) *Env {
	e.t.Helper()

	if err := os.MkdirAll(e.Path(absolute), 0o755); err != nil {
		e.t.Fatalf("mkdir %s: %v", absolute, err)
	}
	// chown clears the setuid bit, so ownership always comes first.
	e.chown(absolute, 0, 0)
	e.chmod(absolute, mode)
	return e
}

// Write creates a file with the given mode and contents, owned by root.
func (e *Env) Write(absolute string, mode os.FileMode, body string) *Env {
	return e.WriteOwned(absolute, mode, 0, 0, body)
}

// WriteOwned creates a file owned by the given ids. Setting a non-root owner
// requires the test process to be root; otherwise the call is skipped.
func (e *Env) WriteOwned(absolute string, mode os.FileMode, uid, gid int, body string) *Env {
	e.t.Helper()

	if _, err := os.Stat(filepath.Dir(e.Path(absolute))); err != nil {
		if err := os.MkdirAll(filepath.Dir(e.Path(absolute)), 0o755); err != nil {
			e.t.Fatalf("mkdir for %s: %v", absolute, err)
		}
	}
	e.write(absolute, mode, body, uid, gid)
	return e
}

// Symlink creates a symbolic link at linkPath pointing at target (which may be
// absent, to model a dangling link). target is taken literally.
func (e *Env) Symlink(target, linkPath string) *Env {
	e.t.Helper()

	if err := os.MkdirAll(filepath.Dir(e.Path(linkPath)), 0o755); err != nil {
		e.t.Fatalf("mkdir for %s: %v", linkPath, err)
	}
	if err := os.Symlink(target, e.Path(linkPath)); err != nil {
		e.t.Fatalf("symlink %s: %v", linkPath, err)
	}
	return e
}

// Socket creates a real Unix-domain socket at absolute and sets its mode, so Stat
// reports a socket (not a regular file). The listener is closed at test end. Unix
// socket paths are limited to ~108 bytes including the sandbox temp dir, so keep the
// test name and path short.
func (e *Env) Socket(absolute string, mode os.FileMode) *Env {
	e.t.Helper()

	full := e.Path(absolute)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		e.t.Fatalf("mkdir for %s: %v", absolute, err)
	}
	l, err := net.Listen("unix", full)
	if err != nil {
		e.t.Fatalf("socket %s: %v", absolute, err)
	}
	e.t.Cleanup(func() { l.Close() })
	if err := os.Chmod(full, mode); err != nil {
		e.t.Fatalf("socket chmod %s: %v", absolute, err)
	}
	return e
}

// Chown changes ownership afterwards, for tests that first create the file.
func (e *Env) Chown(absolute string, uid, gid int) *Env {
	e.t.Helper()
	e.chown(absolute, uid, gid)
	return e
}

// Chmod changes the mode bits afterwards.
func (e *Env) Chmod(absolute string, mode os.FileMode) *Env {
	e.t.Helper()
	e.chmod(absolute, mode)
	return e
}

// Target returns the check target the production scan function expects.
func (e *Env) Target() probe.Target {
	commands := e.commands
	if commands == nil {
		commands = map[string]string{}
	}
	t := probe.Sandbox(e.root, commands)
	xattrs := e.xattrs
	t.Xattr = func(absolute, name string) ([]byte, error) {
		if v, ok := xattrs[absolute][name]; ok {
			return v, nil
		}
		return nil, syscall.ENODATA
	}
	return t
}

func (e *Env) write(absolute string, mode os.FileMode, body string, uid, gid int) {
	e.t.Helper()

	dir := filepath.Dir(e.Path(absolute))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatalf("mkdir for %s: %v", absolute, err)
	}
	if err := os.WriteFile(e.Path(absolute), []byte(body), 0o600); err != nil {
		e.t.Fatalf("write %s: %v", absolute, err)
	}
	// chown clears the setuid bit, so ownership always comes first.
	e.chown(absolute, uid, gid)
	e.chmod(absolute, mode)
}

func (e *Env) chmod(absolute string, perm os.FileMode) {
	e.t.Helper()

	if err := os.Chmod(e.Path(absolute), perm); err != nil {
		e.t.Fatalf("chmod %s: %v", absolute, err)
	}
}

func (e *Env) chown(absolute string, uid, gid int) {
	e.t.Helper()

	if err := os.Lchown(e.Path(absolute), uid, gid); err != nil {
		if os.Geteuid() != 0 {
			e.t.Skipf("chown %s needs root: %v", absolute, err)
		}
		e.t.Fatalf("chown %s: %v", absolute, err)
	}
}

// syncIdentityFiles keeps /etc/passwd and /etc/group in step with the accounts a
// test declared, so the checks can name owners.
func (e *Env) syncIdentityFiles() {
	e.write("/etc/passwd", 0o644, passwdFile(e.users), 0, 0)
	e.write("/etc/group", 0o644, groupFile(e.groups), 0, 0)
	e.write("/proc/mounts", 0o444, strings.Join(e.mounts, "\n")+"\n", 0, 0)
}

func passwdFile(users map[string]int) string {
	names := sortedKeys(users)

	var lines []string
	for _, name := range names {
		uid := users[name]
		lines = append(lines, fmt.Sprintf("%s:x:%d:%d::/home/%s:/bin/bash", name, uid, uid, name))
	}
	return strings.Join(lines, "\n") + "\n"
}

func groupFile(groups map[string]int) string {
	names := sortedKeys(groups)

	var lines []string
	for _, name := range names {
		lines = append(lines, fmt.Sprintf("%s:x:%d:", name, groups[name]))
	}
	return strings.Join(lines, "\n") + "\n"
}

func sortedKeys(values map[string]int) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
