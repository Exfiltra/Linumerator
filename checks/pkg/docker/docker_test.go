package docker

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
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
		Symlink("/lib/systemd/system/docker.socket", "/etc/systemd/system/sockets.target.wants/docker.socket").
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
		Symlink("/lib/systemd/system/docker.socket", "/etc/systemd/system/sockets.target.wants/docker.socket").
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
		Symlink("/lib/systemd/system/docker.socket", "/etc/systemd/system/sockets.target.wants/docker.socket").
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

func TestWritablePodmanAndContainerdSocketsReported(t *testing.T) {
	for _, tc := range []struct {
		sock string
		want string
	}{
		{"/run/podman/podman.sock", "podman --url unix:///run/podman/podman.sock"},
		{"/run/containerd/containerd.sock", "ctr -a /run/containerd/containerd.sock"},
		{"/run/crio/crio.sock", "crictl --runtime-endpoint unix:///run/crio/crio.sock"},
		{"/run/k3s/containerd/containerd.sock", "ctr -a /run/k3s/containerd/containerd.sock"},
	} {
		env := probetest.New(t).Socket(tc.sock, 0o666)
		ex, reason := scan(env.Target())
		if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, tc.want) {
			t.Fatalf("%s: expected CRITICAL finding with %q, got %v %s", tc.sock, tc.want, ex, reason)
		}
	}
}

func TestStockRootOnlyPodmanSocketOnHostIsQuiet(t *testing.T) {
	env := probetest.New(t).Socket("/run/podman/podman.sock", 0o660)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0660 root:root podman.sock on host must be quiet: %s", reason)
	}
}

func TestRootlessPodmanSocketEscalatesToOwnerNotRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	// Default 0700 /run/user/1001 blocks traversal -> quiet even if socket is 0666.
	quiet := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001, "ann": 1002}).
		WithGroups(map[string]int{"root": 0, "bob": 1001, "ann": 1002}).
		Mkdir("/run/user/1001", 0o700).
		Chown("/run/user/1001", 1001, 1001).
		Mkdir("/run/user/1001/podman", 0o755).
		Chown("/run/user/1001/podman", 1001, 1001).
		Socket("/run/user/1001/podman/podman.sock", 0o666).
		Chown("/run/user/1001/podman/podman.sock", 1001, 1001)
	if ex, reason := scan(quiet.Target()); ex {
		t.Fatalf("0700 /run/user/1001 must block traversal to rootless podman.sock: %s", reason)
	}

	// Loosened 0755 /run/user/1001 + 0666 socket -> HIGH (gains bob, not CRITICAL root).
	open := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "bob": 1001, "ann": 1002}).
		WithGroups(map[string]int{"root": 0, "bob": 1001, "ann": 1002}).
		Mkdir("/run/user/1001", 0o755).
		Chown("/run/user/1001", 1001, 1001).
		Mkdir("/run/user/1001/podman", 0o755).
		Chown("/run/user/1001/podman", 1001, 1001).
		Socket("/run/user/1001/podman/podman.sock", 0o666).
		Chown("/run/user/1001/podman/podman.sock", 1001, 1001)
	ex, reason := scan(open.Target())
	if !ex || !strings.Contains(reason, "HIGH") || !strings.Contains(reason, "-> bob") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("connectable rootless podman.sock must be HIGH gaining bob: %v %s", ex, reason)
	}
}

func TestPrivilegedContainerReportedCritical(t *testing.T) {
	env := probetest.New(t).
		Write("/run/.containerenv", 0o644, "engine=\"podman\"\n").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t000001ffffffffff\nSeccomp:\t0\n").
		Write("/proc/self/uid_map", 0o444, "         0          0 4294967295\n").
		Write("/proc/self/attr/current", 0o444, "unconfined\n").
		Mkdir("/sys/block/sda", 0o755).
		Write("/dev/sda", 0o660, "")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "CAP_SYS_ADMIN") || !strings.Contains(reason, "host root") || !strings.Contains(reason, "/dev/sda") {
		t.Fatalf("privileged rootful container must be CRITICAL: %v %s", ex, reason)
	}
}

func TestRootlessContainerWithFullCapsInUserNSIsQuiet(t *testing.T) {
	// Rootless Podman gives full CapEff inside the child user namespace, but UID 0
	// maps to host UID 1001: cannot mount host block devices -> must stay quiet.
	env := probetest.New(t).
		Write("/run/.containerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t000001ffffffffff\n").
		Write("/proc/self/uid_map", 0o444, "         0       1001          1\n         1     100000      65536\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("rootless container with userns CapEff must NOT be flagged as host root escape: %s", reason)
	}
}

func TestUnprivilegedContainerWithoutCapSysAdminIsQuiet(t *testing.T) {
	// Standard default Docker/Podman cap set (0x00000000a80425fb) lacks CAP_SYS_ADMIN (0x200000).
	env := probetest.New(t).
		Write("/.dockerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a80425fb\n").
		Write("/proc/self/uid_map", 0o444, "         0          0 4294967295\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("default unprivileged container without CAP_SYS_ADMIN must be quiet: %s", reason)
	}
}

func TestHostCapSysAdminNotInContainerIsQuiet(t *testing.T) {
	// Root on a bare host or VM has full CapEff and host uid_map, but no container markers.
	env := probetest.New(t).
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t000001ffffffffff\n").
		Write("/proc/self/uid_map", 0o444, "         0          0 4294967295\n")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("bare host root must not be reported as a privileged container: %s", reason)
	}
}

func TestMountedRuntimeSocketInsideUnprivilegedContainerReported(t *testing.T) {
	// Inside an unprivileged container (-v /var/run/docker.sock:/var/run/docker.sock),
	// even a 0660 root:root socket lets container root escape to the host.
	env := probetest.New(t).
		Write("/.dockerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a80425fb\n").
		WithMounts(
			"overlay / overlay rw,relatime 0 0",
			"/dev/sda1 /var/run/docker.sock ext4 rw,relatime 0 0",
		).
		Socket("/var/run/docker.sock", 0o660)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "mounted inside this Docker container") {
		t.Fatalf("mounted docker.sock inside container must be CRITICAL: %v %s", ex, reason)
	}
}

// privilegedBase is a rootful container with CAP_SYS_ADMIN in the host user
// namespace; each test below withholds one of the remaining --privileged signals.
func privilegedBase(t *testing.T, seccomp, lsm string, disk bool) *probetest.Env {
	env := probetest.New(t).
		Write("/.dockerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a82425fb\nSeccomp:\t"+seccomp+"\n").
		Write("/proc/self/uid_map", 0o444, "         0          0 4294967295\n").
		Write("/proc/self/attr/current", 0o444, lsm+"\n").
		Mkdir("/sys/block/loop0", 0o755).
		Write("/dev/loop0", 0o660, "")
	if disk {
		env.Mkdir("/sys/block/vda", 0o755).Write("/dev/vda", 0o660, "")
	}
	return env
}

func TestCapAddSysAdminUnderDefaultAppArmorIsQuiet(t *testing.T) {
	// docker run --cap-add SYS_ADMIN: seccomp filter + docker-default profile.
	if ex, reason := scan(privilegedBase(t, "2", "docker-default (enforce)", true).Target()); ex {
		t.Fatalf("CAP_SYS_ADMIN under seccomp and AppArmor confinement must be quiet: %s", reason)
	}
}

func TestCapSysAdminWithSeccompFilterIsQuiet(t *testing.T) {
	if ex, reason := scan(privilegedBase(t, "2", "unconfined", true).Target()); ex {
		t.Fatalf("a seccomp filter must keep the finding quiet: %s", reason)
	}
}

func TestCapSysAdminUnderSELinuxContainerTypeIsQuiet(t *testing.T) {
	if ex, reason := scan(privilegedBase(t, "0", "system_u:system_r:container_t:s0:c1,c2", true).Target()); ex {
		t.Fatalf("SELinux container_t confinement must keep the finding quiet: %s", reason)
	}
}

func TestPrivilegedWithoutHostDiskIsQuiet(t *testing.T) {
	// Only loop devices visible: no host disk to mount.
	if ex, reason := scan(privilegedBase(t, "0", "unconfined", false).Target()); ex {
		t.Fatalf("no host disk node in /dev must keep the finding quiet: %s", reason)
	}
}

func TestPrivilegedUnderSELinuxSpcTypeReported(t *testing.T) {
	ex, reason := scan(privilegedBase(t, "0", "system_u:system_r:spc_t:s0", true).Target())
	if !ex || !strings.Contains(reason, "/dev/vda") {
		t.Fatalf("spc_t (SELinux super-privileged container) with a host disk must be reported: %v %s", ex, reason)
	}
}

func TestInnerDaemonSocketInsideContainerIsQuiet(t *testing.T) {
	// Docker-in-Docker: the container runs its own dockerd, so its 0660 root:root
	// socket is not a mount point and is not a path to the host.
	env := probetest.New(t).
		Write("/.dockerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a80425fb\n").
		WithMounts("overlay / overlay rw,relatime 0 0").
		Socket("/var/run/docker.sock", 0o660)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a container's own daemon socket (not bind-mounted) must not be reported as the host's: %s", reason)
	}
}

func TestOpticalRemovableAndEmptyDevicesAreNotHostDisks(t *testing.T) {
	env := privilegedBase(t, "0", "unconfined", false).
		Mkdir("/sys/block/sr0", 0o755).Write("/dev/sr0", 0o660, "").
		Mkdir("/sys/block/sdb", 0o755).Write("/sys/block/sdb/removable", 0o444, "1\n").Write("/dev/sdb", 0o660, "").
		Mkdir("/sys/block/sdc", 0o755).Write("/sys/block/sdc/size", 0o444, "0\n").Write("/dev/sdc", 0o660, "")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("optical, removable and empty block devices are not a host disk: %s", reason)
	}
	// With a real disk after the optical drive in /sys/block order, the disk is named.
	env.Mkdir("/sys/block/vda", 0o755).Write("/sys/block/vda/size", 0o444, "41943040\n").Write("/dev/vda", 0o660, "")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "/dev/vda") || strings.Contains(reason, "/dev/sr0") {
		t.Fatalf("the host disk vda (not sr0) must be named: %v %s", ex, reason)
	}
}

func TestPrivilegedUnderSELinuxUnconfinedTypeReported(t *testing.T) {
	ex, reason := scan(privilegedBase(t, "0", "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", true).Target())
	if !ex || !strings.Contains(reason, "/dev/vda") {
		t.Fatalf("SELinux unconfined_t is not confining: %v %s", ex, reason)
	}
}

func dockerGroupEnv(t *testing.T) *probetest.Env {
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0, "alice": 1001}).
		WithGroups(map[string]int{"root": 0, "docker": 998, "dockeradm": 997}).
		Write("/usr/bin/docker", 0o755, "x").
		Write("/etc/group", 0o644, "root:x:0:\ndockeradm:x:997:\ndocker:x:998:alice\n")
}

func TestDockerGroupWithoutEnabledDaemonIsQuiet(t *testing.T) {
	// Rootless Docker host: binary and group exist, but no rootful socket and
	// neither docker.socket nor docker.service is enabled.
	if ex, reason := scan(dockerGroupEnv(t).Target()); ex {
		t.Fatalf("docker group without a rootful daemon must be quiet: %s", reason)
	}
}

func TestDockerGroupReportedWithStockSocket(t *testing.T) {
	env := dockerGroupEnv(t).
		Socket("/var/run/docker.sock", 0o660).
		Chown("/var/run/docker.sock", 0, 998)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "alice") {
		t.Fatalf("member of the stock 0660 root:docker socket group must be reported: %v %s", ex, reason)
	}
}

func TestDockerGroupQuietWhenSocketBelongsToOtherGroup(t *testing.T) {
	env := dockerGroupEnv(t).
		Socket("/var/run/docker.sock", 0o660).
		Chown("/var/run/docker.sock", 0, 997)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("socket group dockeradm: docker-group members cannot connect: %s", reason)
	}
	env2 := dockerGroupEnv(t).
		Write("/etc/docker/daemon.json", 0o644, `{"group": "dockeradm"}`).
		Symlink("/lib/systemd/system/docker.socket", "/etc/systemd/system/sockets.target.wants/docker.socket")
	if ex, reason := scan(env2.Target()); ex {
		t.Fatalf("daemon.json group dockeradm: docker-group members cannot connect: %s", reason)
	}
}

func TestMountedRootlessDaemonSocketInContainerIsQuiet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	// A rootless daemon's socket (owned by uid 1000) bind-mounted into a container
	// grants that user, not host root.
	env := probetest.New(t).
		Write("/.dockerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a80425fb\n").
		WithMounts("overlay / overlay rw,relatime 0 0", "/dev/sda1 /var/run/docker.sock ext4 rw,relatime 0 0").
		Socket("/var/run/docker.sock", 0o660).
		Chown("/var/run/docker.sock", 1000, 1000)
	ex, reason := scan(env.Target())
	if strings.Contains(reason, "host root") || strings.Contains(reason, "-> root") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("mounted socket owned by a non-root UID must not be reported as host root: %v %s", ex, reason)
	}
	if !ex || !strings.Contains(reason, "uid 1000") {
		t.Fatalf("it is still a path to the socket owner (uid 1000): %v %s", ex, reason)
	}
}

func TestNonRootOwnedRuntimeSocketGrantsOwnerNotRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0, "ci": 1000, "eve": 1002}).
		WithGroups(map[string]int{"root": 0, "ci": 1000, "eve": 1002}).
		Socket("/var/run/docker.sock", 0o666).
		Chown("/var/run/docker.sock", 1000, 1000)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "-> ci") || strings.Contains(reason, "-> root") || strings.Contains(reason, "CRITICAL") {
		t.Fatalf("a 0666 docker.sock owned by ci must escalate to ci (HIGH), not root: %v %s", ex, reason)
	}
}

// mountedSocketEnv is an unprivileged Docker container with the host's stock
// docker.sock bind-mounted in: 0660 root:<host docker gid>, where that GID has
// no name in the container's /etc/group (S-03).
func mountedSocketEnv(t *testing.T, mountOpts string) *probetest.Env {
	return probetest.New(t).
		WithUsers(map[string]int{"root": 0}).
		WithGroups(map[string]int{"root": 0}).
		Write("/.dockerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a80425fb\nSeccomp:\t2\n").
		WithMounts("overlay / overlay rw,relatime 0 0", "tmpfs /var/run/docker.sock tmpfs "+mountOpts+",nosuid,noexec,relatime 0 0").
		Socket("/var/run/docker.sock", 0o660).
		Chown("/var/run/docker.sock", 0, 129)
}

func TestMountedStockSocketWithUnnamedHostGroupIsContainerEscape(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	// The socket's group (host docker gid 129) is unknown inside the container, so
	// the generic writable-socket rule would call it "members of group gid 129 ->
	// root". The real path is the mount: container root reaches the host daemon.
	// Exactly one finding, the mounted-socket escape, naming the group too.
	ex, reason := scan(mountedSocketEnv(t, "rw").Target())
	if !ex || !strings.Contains(reason, "host Docker socket is mounted inside this Docker container (0660 root:129)") {
		t.Fatalf("bind-mounted stock host socket must be reported as the container escape: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "container root and members of group gid 129 -> host root") {
		t.Errorf("actor must be container root plus the socket's group: %s", reason)
	}
	if strings.Contains(reason, "is writable by") || strings.Count(reason, "severity:") != 1 {
		t.Errorf("must be exactly one finding, not the generic writable-socket one: %s", reason)
	}
}

func TestReadOnlyMountedStockSocketIsContainerEscape(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	// ":ro" does not stop connect(2) on a Unix socket, so it is still the escape.
	ex, reason := scan(mountedSocketEnv(t, "ro").Target())
	if !ex || !strings.Contains(reason, "mounted inside this Docker container") || !strings.Contains(reason, "container root") {
		t.Fatalf("read-only bind-mounted host socket is still the container escape: %v %s", ex, reason)
	}
}

func TestPrivilegedUnderSELinuxContainerRuntimeTypeReported(t *testing.T) {
	// podman run --privileged with a host-mounted (not :Z-relabelled) binary as
	// PID 1: spc_t has no entrypoint on usr_t/user_tmp_t, so the process stays in
	// the runtime's own unconfined domain container_runtime_t (S-09).
	ex, reason := scan(privilegedBase(t, "0", "unconfined_u:unconfined_r:container_runtime_t:s0", true).Target())
	if !ex || !strings.Contains(reason, "/dev/vda") {
		t.Fatalf("SELinux container_runtime_t is unconfined: %v %s", ex, reason)
	}
}

func TestCapSysAdminUnderConfinedSELinuxContainerTypesIsQuiet(t *testing.T) {
	for _, label := range []string{
		"system_u:system_r:container_t:s0:c281,c754",
		"system_u:system_r:container_init_t:s0:c1,c2",
		"system_u:system_r:container_engine_t:s0:c1,c2",
		"system_u:system_r:container_kvm_t:s0:c1,c2",
		"system_u:system_r:container_runtime_tmpfs_t:s0", // substring trap: not the runtime domain
	} {
		if ex, reason := scan(privilegedBase(t, "0", label, true).Target()); ex {
			t.Fatalf("%s is a confining container domain and must keep the finding quiet: %s", label, reason)
		}
	}
}

// staleSocket leaves a socket file with nothing listening on it, as a daemon
// that stopped without unlinking its socket does: connect(2) gets ECONNREFUSED.
func staleSocket(t *testing.T, env *probetest.Env, absolute string, mode os.FileMode) *probetest.Env {
	t.Helper()
	full := env.Path(absolute)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", full)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	return env.Chmod(absolute, mode)
}

func TestStaleWritableSocketOnHostIsQuiet(t *testing.T) {
	// A 0666 rootful Podman socket and a 0666 rootless one with nobody listening:
	// connecting gets ECONNREFUSED, so neither grants anything.
	env := probetest.New(t)
	staleSocket(t, env, "/run/podman/podman.sock", 0o666)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a stale (unlistened) socket must not be reported: %s", reason)
	}
	// Control: the same path with a live listener is reported.
	live := probetest.New(t).Socket("/run/podman/podman.sock", 0o666)
	if ex, reason := scan(live.Target()); !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("live 0666 podman.sock must still be reported: %v %s", ex, reason)
	}
}

func TestSocketListedInProcNetUnixIsLiveWithoutConnecting(t *testing.T) {
	// /proc/net/unix lists the path as listening (e.g. a systemd socket unit):
	// it is live, and the stale socket file on disk is not connected to.
	env := probetest.New(t).
		Write("/proc/net/unix", 0o444, "Num       RefCount Protocol Flags    Type St Inode Path\n"+
			"0000000000000000: 00000002 00000000 00010000 0001 01 21781 /run/podman/podman.sock\n")
	staleSocket(t, env, "/run/podman/podman.sock", 0o666)
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("a socket listening per /proc/net/unix must be reported: %v %s", ex, reason)
	}
}

func TestStaleMountedHostSocketInContainerIsQuiet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	// The host daemon is stopped but its socket file was bind-mounted in.
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0}).
		WithGroups(map[string]int{"root": 0}).
		Write("/run/.containerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000a80425fb\nSeccomp:\t2\n").
		WithMounts("overlay / overlay rw,relatime 0 0", "tmpfs /run/podman/podman.sock tmpfs rw,nosuid,nodev 0 0")
	staleSocket(t, env, "/run/podman/podman.sock", 0o660)
	env.Chown("/run/podman/podman.sock", 0, 0)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a stale mounted host socket is not an escape: %s", reason)
	}
}

func TestMountedSocketInUserNamespacedContainerIsQuiet(t *testing.T) {
	// Rootless Podman: container uid 0 is host uid 1001. The socket of uid 1001's
	// rootless "podman system service" is owned by 1001 on the host and so shows
	// as root-owned inside; connecting gives host uid 1001, not host root.
	env := probetest.New(t).
		WithUsers(map[string]int{"root": 0}).
		WithGroups(map[string]int{"root": 0}).
		Write("/run/.containerenv", 0o644, "").
		Write("/proc/self/status", 0o444, "Name:\tlinumerator\nCapEff:\t00000000800405fb\nSeccomp:\t2\n").
		Write("/proc/self/uid_map", 0o444, "         0       1001          1\n         1     589824      65536\n").
		WithMounts("overlay / overlay rw,relatime 0 0", "tmpfs /run/podman/podman.sock tmpfs rw,nosuid,nodev 0 0").
		Socket("/run/podman/podman.sock", 0o600)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("mounted socket in a user-namespaced container must not claim host root: %s", reason)
	}
}

func TestDockerGroupStaleSocketFallsBackToUnitCheck(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown socket")
	}
	// A stale 0660 root:docker socket with the daemon not set to start: the
	// group reaches nothing.
	env := dockerGroupEnv(t)
	staleSocket(t, env, "/var/run/docker.sock", 0o660)
	env.Chown("/var/run/docker.sock", 0, 998)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("docker group with only a stale socket and no enabled unit must be quiet: %s", reason)
	}
	// With docker.socket enabled the daemon comes back, so the member is reported.
	env.Symlink("/lib/systemd/system/docker.socket", "/etc/systemd/system/sockets.target.wants/docker.socket")
	if ex, reason := scan(env.Target()); !ex || !strings.Contains(reason, "alice") {
		t.Fatalf("enabled docker.socket: member must be reported: %v %s", ex, reason)
	}
}

// overlay2Env builds a <data-root>/overlay2 tree with one layer whose diff holds
// (optionally) a SUID-root binary. overlay2Mode sets the traversal mode on the
// overlay2 and <id> directories (0711/0755 = world-traversable, 0700 = blocked).
func overlay2Env(t *testing.T, dataRoot string, overlay2Mode os.FileMode, withSuid bool) *probetest.Env {
	id := "d863c4625ef6"
	diff := dataRoot + "/overlay2/" + id + "/diff"
	env := probetest.New(t).
		Mkdir(dataRoot, 0o711).
		Mkdir(dataRoot+"/overlay2", overlay2Mode).
		Mkdir(dataRoot+"/overlay2/"+id, overlay2Mode).
		Mkdir(diff, 0o755)
	if withSuid {
		env.Mkdir(diff+"/bin", 0o755).
			Write(diff+"/bin/bash", os.ModeSetuid|0o755, "ELF")
	}
	return env
}

func TestOverlay2WorldTraversableWithSuidRootIsCritical(t *testing.T) {
	env := overlay2Env(t, "/var/lib/docker", 0o711, true)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("world-traversable overlay2 with a SUID-root layer binary must be CRITICAL: %v %s", ex, reason)
	}
	for _, want := range []string{"CVE-2021-41091", "/overlay2/d863c4625ef6/diff/bin/bash", "any user on the system", "-> root"} {
		if !strings.Contains(reason, want) {
			t.Errorf("missing %q in: %s", want, reason)
		}
	}
}

func TestOverlay2DefaultModeIsQuiet(t *testing.T) {
	// Stock Docker keeps overlay2 and the layer dirs 0700 root:root: a non-root
	// user cannot traverse in, even though a SUID-root binary sits inside.
	env := overlay2Env(t, "/var/lib/docker", 0o700, true)
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("0700 overlay2 blocks traversal and must be quiet even with a SUID binary inside: %s", reason)
	}
}

func TestOverlay2TraversableNoSuidIsLowUnconfirmed(t *testing.T) {
	env := overlay2Env(t, "/var/lib/docker", 0o711, false)
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "LOW") || !strings.Contains(reason, "unconfirmed") {
		t.Fatalf("a traversable diff with no SUID binary must be LOW unconfirmed: %v %s", ex, reason)
	}
	if strings.Contains(reason, "CRITICAL") {
		t.Errorf("must not be CRITICAL without a reachable SUID-root binary: %s", reason)
	}
}

func TestOverlay2SuidNotWorldExecIsNotCritical(t *testing.T) {
	// 4750 root:root: a non-root, non-group user cannot execute it -> no confirmed
	// root path (the diff is still traversable, so it drops to the LOW signal).
	id := "d863c4625ef6"
	diff := "/var/lib/docker/overlay2/" + id + "/diff"
	env := probetest.New(t).
		Mkdir("/var/lib/docker", 0o711).
		Mkdir("/var/lib/docker/overlay2", 0o711).
		Mkdir("/var/lib/docker/overlay2/"+id, 0o711).
		Mkdir(diff, 0o755).
		Mkdir(diff+"/bin", 0o755).
		Write(diff+"/bin/su", os.ModeSetuid|0o750, "ELF")
	ex, reason := scan(env.Target())
	if ex && strings.Contains(reason, "CRITICAL") {
		t.Fatalf("a 4750 (not world-exec) SUID binary is not a confirmed non-root path: %s", reason)
	}
}

func TestOverlay2DataRootFromDaemonJSON(t *testing.T) {
	// daemon.json points the data-root at a non-default directory: it must still
	// be inspected.
	env := overlay2Env(t, "/srv/docker", 0o711, true).
		Write("/etc/docker/daemon.json", 0o644, `{"data-root": "/srv/docker"}`).
		Write("/usr/bin/docker", 0o755, "x")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") || !strings.Contains(reason, "/srv/docker/overlay2") {
		t.Fatalf("non-default data-root from daemon.json must be inspected: %v %s", ex, reason)
	}
}

func TestOverlay2NosuidMountNeutralisesCritical(t *testing.T) {
	// A nosuid mount kills the setuid bit, so the SUID binary is not a root path
	// (the traversable diff still yields the LOW signal, but never CRITICAL).
	env := overlay2Env(t, "/var/lib/docker", 0o711, true).
		WithMounts("overlay / overlay rw,relatime 0 0", "/dev/sda1 /var/lib/docker ext4 rw,nosuid,relatime 0 0")
	ex, reason := scan(env.Target())
	if ex && strings.Contains(reason, "CRITICAL") {
		t.Fatalf("a nosuid data-root mount must not yield a CRITICAL SUID path: %s", reason)
	}
}

// --- Daemon listeners beyond the fixed socket paths (listeners.go) ---

// procTCPListen renders a /proc/net/tcp body with the given ports in LISTEN state
// (local address 127.0.0.1, which is enough for listeningTCPPorts, keyed by port).
func procTCPListen(ports ...int) string {
	b := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for i, p := range ports {
		b += fmt.Sprintf("   %d: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000    0        0 100 1 ffff 100 0 0 10 0\n", i, p)
	}
	return b
}

// dockerdCmdline writes a running dockerd process with the given argv.
func dockerdCmdline(env *probetest.Env, pid string, argv ...string) *probetest.Env {
	return env.Write("/proc/"+pid+"/cmdline", 0o444, strings.Join(argv, "\x00")+"\x00")
}

func TestDockerTCPWithoutTLSReportedHigh(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Write("/proc/net/tcp", 0o444, procTCPListen(2375))
	dockerdCmdline(env, "1234", "dockerd", "-H", "fd://", "-H", "tcp://127.0.0.1:2375", "--containerd=/run/containerd/containerd.sock")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "HIGH") {
		t.Fatalf("dockerd -H tcp://127.0.0.1:2375 without TLS must be HIGH: %v %s", ex, reason)
	}
	for _, want := range []string{"tcp://127.0.0.1:2375", "/_ping", "docker -H tcp://127.0.0.1:2375 run", "any local user", "-> root"} {
		if !strings.Contains(reason, want) {
			t.Errorf("missing %q in: %s", want, reason)
		}
	}
	if strings.Contains(reason, "CRITICAL") {
		t.Errorf("tcp API finding is HIGH, not CRITICAL: %s", reason)
	}
}

func TestDockerTCPFlagEqualsFormParsed(t *testing.T) {
	// --host=tcp://0.0.0.0:2375 (the --flag=value form) bound to all interfaces.
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Write("/proc/net/tcp", 0o444, procTCPListen(2375))
	dockerdCmdline(env, "7", "dockerd", "--host=tcp://0.0.0.0:2375")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "HIGH") || !strings.Contains(reason, "0.0.0.0:2375") {
		t.Fatalf("--host=tcp://0.0.0.0:2375 must parse and report HIGH: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "route to") {
		t.Errorf("a non-loopback bind must note remote reachability: %s", reason)
	}
	// The printed confirm/exploit use a routable 127.0.0.1, not 0.0.0.0.
	if !strings.Contains(reason, "http://127.0.0.1:2375/_ping") {
		t.Errorf("confirm should target 127.0.0.1 for a 0.0.0.0 bind: %s", reason)
	}
}

func TestDockerTCPWithTLSVerifyIsQuiet(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Write("/proc/net/tcp", 0o444, procTCPListen(2376))
	dockerdCmdline(env, "1234", "dockerd", "--tlsverify", "-H", "tcp://0.0.0.0:2376")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a TCP endpoint behind --tlsverify must be quiet: %s", reason)
	}
}

func TestDockerTCPConfiguredButNotListeningIsInert(t *testing.T) {
	// daemon.json names a tcp host but nothing is listening on the port: LOW/inert,
	// never a live HIGH root path.
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Write("/etc/docker/daemon.json", 0o644, `{"hosts": ["tcp://127.0.0.1:2375"]}`).
		Write("/proc/net/tcp", 0o444, procTCPListen()) // nothing listening
	ex, reason := scan(env.Target())
	if ex && strings.Contains(reason, "HIGH") {
		t.Fatalf("a configured-but-not-listening tcp host must not be HIGH: %s", reason)
	}
	if !ex || !strings.Contains(reason, "LOW") || !strings.Contains(reason, "inert") {
		t.Fatalf("a configured-but-not-listening tcp host should be LOW/inert: %v %s", ex, reason)
	}
}

func TestDockerTCPFromDaemonJSONHostsReported(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Write("/etc/docker/daemon.json", 0o644, `{"hosts": ["unix:///var/run/docker.sock", "tcp://127.0.0.1:2375"]}`).
		Write("/proc/net/tcp", 0o444, procTCPListen(2375))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "HIGH") || !strings.Contains(reason, "tcp://127.0.0.1:2375") {
		t.Fatalf("tcp host from daemon.json hosts must be reported: %v %s", ex, reason)
	}
}

func TestDockerCustomUnixSocket0666Reported(t *testing.T) {
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Socket("/srv/fnf5/docker.sock", 0o666)
	dockerdCmdline(env, "1234", "dockerd", "-H", "fd://", "-H", "unix:///srv/fnf5/docker.sock")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "CRITICAL") {
		t.Fatalf("a 0666 custom -H unix socket must be CRITICAL (gains root): %v %s", ex, reason)
	}
	for _, want := range []string{"/srv/fnf5/docker.sock", "any user on the system", "docker -H unix:///srv/fnf5/docker.sock run"} {
		if !strings.Contains(reason, want) {
			t.Errorf("missing %q in: %s", want, reason)
		}
	}
}

func TestDockerCustomUnixSocketStockModeIsQuiet(t *testing.T) {
	// 0660 root:docker with an empty docker group confers nothing: negative control.
	env := probetest.New(t).
		WithGroups(map[string]int{"root": 0, "docker": 998}).
		Write("/usr/bin/dockerd", 0o755, "x").
		Socket("/srv/fnf5/docker.sock", 0o660).
		Chown("/srv/fnf5/docker.sock", 0, 998)
	dockerdCmdline(env, "1234", "dockerd", "-H", "unix:///srv/fnf5/docker.sock")
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("a stock 0660 root:docker custom socket with an empty group must be quiet: %s", reason)
	}
}

func TestDockerCustomUnixSocketResolvingToFixedNotDoubleReported(t *testing.T) {
	// -H unix:///var/run/docker.sock is a fixed path handled by docker.go; the
	// listener scan must not report it a second time.
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Socket("/var/run/docker.sock", 0o666)
	dockerdCmdline(env, "1234", "dockerd", "-H", "unix:///var/run/docker.sock")
	_, reason := scan(env.Target())
	if strings.Count(reason, "/var/run/docker.sock") > 1 && strings.Count(reason, "severity:") != 1 {
		t.Fatalf("the fixed docker.sock must be reported exactly once: %s", reason)
	}
}

func TestDockerExecStartDropInTCPReported(t *testing.T) {
	// No running dockerd in /proc; the tcp host comes from a systemd drop-in
	// ExecStart (the reset "ExecStart=" then a new value), and the port is listening.
	env := probetest.New(t).
		Write("/usr/bin/dockerd", 0o755, "x").
		Write("/usr/lib/systemd/system/docker.service", 0o644, "[Service]\nExecStart=/usr/bin/dockerd -H fd://\n").
		Write("/etc/systemd/system/docker.service.d/fn.conf", 0o644, "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://127.0.0.1:2375\n").
		Write("/proc/net/tcp", 0o444, procTCPListen(2375))
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "HIGH") || !strings.Contains(reason, "tcp://127.0.0.1:2375") {
		t.Fatalf("tcp host from a systemd ExecStart drop-in must be reported: %v %s", ex, reason)
	}
}

func TestPodmanSystemServiceTCPReported(t *testing.T) {
	env := probetest.New(t).
		Write("/proc/net/tcp", 0o444, procTCPListen(8888)).
		Write("/proc/4321/status", 0o444, "Name:\tpodman\nUid:\t0\t0\t0\t0\n")
	dockerdCmdline(env, "4321", "podman", "system", "service", "--time=0", "tcp://0.0.0.0:8888")
	ex, reason := scan(env.Target())
	if !ex || !strings.Contains(reason, "HIGH") || !strings.Contains(reason, "Podman") || !strings.Contains(reason, "tcp://0.0.0.0:8888") {
		t.Fatalf("rootful podman system service tcp listener must be reported: %v %s", ex, reason)
	}
	if !strings.Contains(reason, "podman --url tcp://127.0.0.1:8888 run") {
		t.Errorf("podman tcp exploit command missing: %s", reason)
	}
}

func TestNoDaemonListenersWhenDockerAbsentIsClean(t *testing.T) {
	// A listening port and a daemon.json-like file but no docker installed at all:
	// the listener scan is gated by dockerInstalled, so it stays quiet.
	env := probetest.New(t).
		Write("/proc/net/tcp", 0o444, procTCPListen(2375))
	if ex, reason := scan(env.Target()); ex {
		t.Fatalf("no docker installed must stay clean even with a listening port: %s", reason)
	}
}
