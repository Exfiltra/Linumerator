package probe

import (
	"strings"
)

// Mount is one entry of the inspected system's mount table.
type Mount struct {
	Point   string // mount point, e.g. "/var/tmp" resolves to "/" when /var is not its own mount
	FSType  string
	Options []string // e.g. "rw", "nosuid", "nodev"
}

// Has reports whether the mount was found.
func (m Mount) Has() bool { return m.Point != "" }

// Option reports whether the mount was created with the given option.
func (m Mount) Option(name string) bool {
	for _, option := range m.Options {
		if option == name || strings.HasPrefix(option, name+"=") {
			return true
		}
	}
	return false
}

// BlockSetUID reports whether the mount refuses to honour the setuid bit. A
// SUID binary on such a mount cannot be used to escalate, which is why the
// setuid checks consult it before reporting a finding.
func (m Mount) BlockSetUID() bool { return m.Option("nosuid") }

// ReadOnly reports whether the mount is mounted read-only, in which case a
// writable-mode finding on it is moot.
func (m Mount) ReadOnly() bool { return m.Option("ro") }

// mountTable is what /proc/mounts looks like, parsed lazily per target use.
type mountTable []Mount

func (t Target) mounts() mountTable {
	data, err := t.Read("/proc/mounts")
	if err != nil {
		return nil
	}

	var table mountTable
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		table = append(table, Mount{
			Point:   unescapeMountPoint(fields[1]),
			FSType:  fields[2],
			Options: strings.Split(fields[3], ","),
		})
	}
	return table
}

// Mounts returns the parsed mount table (empty when /proc/mounts cannot be read).
// A whole-filesystem walk uses it to prune pseudo and network filesystems once,
// rather than calling MountOf per directory.
func (t Target) Mounts() []Mount { return t.mounts() }

// MountOf returns the mount that holds the given absolute host path. The caller
// gets an empty Mount when /proc/mounts cannot be read, which every caller must
// treat as "unknown", never as "protected".
func (t Target) MountOf(absolute string) Mount {
	path := "/" + strings.Trim(absolute, "/")
	best := Mount{}

	for _, mount := range t.mounts() {
		point := strings.TrimSuffix(mount.Point, "/")
		if point == "" {
			point = "/"
		}
		if path != point && !strings.HasPrefix(path, point+"/") {
			continue
		}
		if len(point) > len(best.Point) || (best.Point == "" && point == "/") {
			best = mount
		}
	}
	if best.Point == "" {
		for _, mount := range t.mounts() {
			if mount.Point == "/" {
				best = mount
			}
		}
	}
	return best
}

// unescapeMountPoint decodes the octal escapes the kernel uses for spaces and
// tabs in mount points.
func unescapeMountPoint(point string) string {
	replacer := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return replacer.Replace(point)
}
