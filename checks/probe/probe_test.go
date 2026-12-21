package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInsecureWrite(t *testing.T) {
	cases := []struct {
		name   string
		perm   Permission
		want   string
		wantOK bool
	}{
		{
			name: "clean root file",
			perm: Permission{Mode: 0o644, Owner: "root", Group: "root"},
		},
		{
			name: "root group write is hardening advice, not escalation",
			perm: Permission{Mode: 0o664, Owner: "root", Group: "root"},
		},
		{
			name:   "named group write",
			perm:   Permission{Mode: 0o664, Owner: "root", Group: "shadow"},
			want:   "members of group shadow",
			wantOK: true,
		},
		{
			name:   "world write",
			perm:   Permission{Mode: 0o646, Owner: "root", Group: "root"},
			want:   "any user on the system",
			wantOK: true,
		},
		{
			name:   "both",
			perm:   Permission{Mode: 0o666, Owner: "root", Group: "adm"},
			want:   "group adm and any other user",
			wantOK: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := InsecureWrite(tc.perm)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("InsecureWrite(%o %s:%s) = %q,%v want %q,%v",
					tc.perm.Mode.Perm(), tc.perm.Owner, tc.perm.Group, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestPermissionModeString(t *testing.T) {
	cases := []struct {
		mode os.FileMode
		want string
	}{
		{0o644, "0644"},
		{os.FileMode(0o755) | os.ModeSetuid, "4755 suid"},
		{os.FileMode(0o755) | os.ModeSetgid, "2755 sgid"},
	}

	for _, tc := range cases {
		perm := Permission{Mode: tc.mode}
		if got := perm.ModeString(); got != tc.want {
			t.Errorf("ModeString(%v) = %q want %q", tc.mode, got, tc.want)
		}
	}
}

func TestFileHelpers(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "passwd"),
		[]byte("root:x:0:0::/root:/bin/bash\nsvc:x:999:999::/srv:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "group"),
		[]byte("root:x:0:\nsvc:x:999:\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tt := Sandbox(root, nil)

	if got := tt.Path("/etc/passwd"); got != filepath.Join(root, "etc", "passwd") {
		t.Errorf("Path = %q", got)
	}
	if !tt.Exists("/etc/passwd") {
		t.Error("Exists(/etc/passwd) = false")
	}
	if tt.Exists("/etc/shadow") {
		t.Error("Exists(/etc/shadow) = true")
	}
	if perm, ok, err := tt.StatFile("/etc"); ok || err != nil {
		t.Errorf("StatFile on a directory = %v,%v, want false,nil", ok, err)
	} else if perm.Path != "/etc" {
		t.Errorf("StatFile kept the wrong path: %q", perm.Path)
	}
	if got := tt.UserName(999); got != "svc" {
		t.Errorf("UserName(999) = %q want svc", got)
	}
	if got := tt.GroupName(4242); got != "" {
		t.Errorf("GroupName(4242) = %q want empty", got)
	}
	if _, err := tt.Command("getcap", "-r", "/"); err == nil {
		t.Error("a sandbox with no canned command must fail")
	}
}

func TestMountOf(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	table := strings.Join([]string{
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"tmpfs /tmp tmpfs rw,nosuid,nodev 0 0",
		"/dev/sdb1 /var/tmp ext4 rw 0 0",
		"//server/share /mnt/my\\040share cifs rw 0 0",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(root, "proc", "mounts"), []byte(table), 0o444); err != nil {
		t.Fatal(err)
	}

	tt := Sandbox(root, nil)

	cases := []struct {
		path      string
		wantPoint string
		wantSuid  bool
		wantFound bool
	}{
		{"/etc/passwd", "/", false, true},
		{"/tmp/subdir/file", "/tmp", true, true},
		{"/var/tmp/build", "/var/tmp", false, true},
		{"/mnt/my share/x", "/mnt/my share", false, true},
	}

	for _, tc := range cases {
		mount := tt.MountOf(tc.path)
		if mount.Point != tc.wantPoint || mount.BlockSetUID() != tc.wantSuid {
			t.Errorf("MountOf(%q) = %q nosuid=%v, want %q nosuid=%v",
				tc.path, mount.Point, mount.BlockSetUID(), tc.wantPoint, tc.wantSuid)
		}
		if mount.Has() != tc.wantFound {
			t.Errorf("MountOf(%q).Has() = %v want %v", tc.path, mount.Has(), tc.wantFound)
		}
	}
}

func TestConfigTrustHonours(t *testing.T) {
	// Owner uid 0 unless stated. Verified against sudo/cron/logrotate/doas on
	// Ubuntu, CentOS, Kali and AlmaLinux (see PROPOSAL-18).
	cases := []struct {
		name           string
		perm           Permission
		sudo, rootOnly bool
	}{
		{"0440 root:root", Permission{Mode: 0o440, UID: 0, GID: 0}, true, true},
		{"0644 root:root", Permission{Mode: 0o644, UID: 0, GID: 0}, true, true},
		{"0664 root:root (group-root write)", Permission{Mode: 0o664, UID: 0, GID: 0}, true, false},
		{"0660 root:root", Permission{Mode: 0o660, UID: 0, GID: 0}, true, false},
		{"0660 root:other (group write, gid!=0)", Permission{Mode: 0o660, UID: 0, GID: 1001}, false, false},
		{"0666 root:root (world write)", Permission{Mode: 0o666, UID: 0, GID: 0}, false, false},
		{"0644 nonroot:root (bad owner)", Permission{Mode: 0o644, UID: 1000, GID: 0}, false, false},
		{"ACL mode 0660 root:root", Permission{Mode: 0o660, UID: 0, GID: 0}, true, false},
	}
	for _, c := range cases {
		if got := TrustSudo.Honours(c.perm); got != c.sudo {
			t.Errorf("%s: TrustSudo.Honours = %v, want %v", c.name, got, c.sudo)
		}
		if got := TrustRootOnly.Honours(c.perm); got != c.rootOnly {
			t.Errorf("%s: TrustRootOnly.Honours = %v, want %v", c.name, got, c.rootOnly)
		}
		if !TrustNone.Honours(c.perm) {
			t.Errorf("%s: TrustNone must always honour", c.name)
		}
	}
}
