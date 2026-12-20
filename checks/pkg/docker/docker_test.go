package docker

import (
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

func TestDockerAbsentIsClean(t *testing.T) {
	if ex, _ := scan(probetest.New(t).Target()); ex {
		t.Fatal("no docker present must be clean")
	}
}

func TestDockerGroupMemberCanEscalate(t *testing.T) {
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "docker": 998}).
		Write("/usr/bin/docker", 0o755, "x").
		Write("/etc/group", 0o644, "root:x:0:\ndocker:x:998:alice\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "alice") {
		t.Fatalf("docker group member missed: %v %q", ex, reason)
	}
}

func TestPrimaryGroupDockerMemberCounts(t *testing.T) {
	// bob's primary group is docker (gid 998); he is not listed in the group line.
	env := probetest.New(t).
		Write("/usr/bin/docker", 0o755, "x").
		Write("/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nbob:x:1002:998::/home/bob:/bin/bash\n").
		Write("/etc/group", 0o644, "root:x:0:\ndocker:x:998:\n")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "bob") {
		t.Fatalf("primary-group docker member missed: %v %q", ex, reason)
	}
}

func TestWritableSocket(t *testing.T) {
	env := probetest.New(t).
		WithGroups(map[string]int{"root": 0, "docker": 998}).
		Socket("/var/run/docker.sock", 0o666)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "any user") {
		t.Fatalf("world-writable docker socket missed: %v %q", ex, reason)
	}
}

func TestRegularFileAtSocketPathIgnored(t *testing.T) {
	// A plain world-writable file at the socket path is not the daemon socket and must
	// not be reported by the socket branch (the old StatFile code reported it).
	env := probetest.New(t).
		Write("/usr/bin/docker", 0o755, "x").
		Write("/etc/group", 0o644, "root:x:0:\ndocker:x:998:\n").
		Write("/var/run/docker.sock", 0o666, "")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a regular file at the socket path must not be a finding: %s", reason)
	}
}

func TestStockSocketNotReported(t *testing.T) {
	// The normal 0660 root:docker socket with an empty docker group confers nothing.
	env := probetest.New(t).
		WithGroups(map[string]int{"root": 0, "docker": 998}).
		Socket("/var/run/docker.sock", 0o660).
		Chown("/var/run/docker.sock", 0, 998)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("stock 0660 root:docker socket, empty group must be clean: %s", reason)
	}
}

func TestUsernsRemapDoesNotHideGroupMember(t *testing.T) {
	// userns-remap is a daemon default, not a per-client restriction: a docker-group
	// member still reaches root via --userns=host, so it must still be reported.
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "docker": 998}).
		Write("/usr/bin/docker", 0o755, "x").
		Write("/etc/docker/daemon.json", 0o644, `{"userns-remap": "default"}`).
		Write("/etc/subuid", 0o644, "dockremap:100000:65536\n").
		Write("/etc/group", 0o644, "root:x:0:\ndocker:x:998:alice\n")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "alice") {
		t.Fatalf("docker group member hidden by userns-remap: %v %q", ex, reason)
	}
	if !strings.Contains(reason, "userns-remap") {
		t.Errorf("evidence should note userns-remap: %s", reason)
	}
}

func TestDaemonPresentButNoMembersIsClean(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/bin/docker", 0o755, "x").
		Write("/etc/group", 0o644, "root:x:0:\ndocker:x:998:\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("docker installed with an empty group is not an escalation: %s", reason)
	}
}
