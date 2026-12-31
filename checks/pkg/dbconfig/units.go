package dbconfig

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// systemdUnitDirs are the unit search directories, highest precedence first
// (transient units from systemd-run live under /run/systemd/transient).
var systemdUnitDirs = []string{"/etc/systemd/system.control", "/run/systemd/transient", "/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// unitOf returns the systemd service a process belongs to, read from the
// world-readable /proc/<pid>/cgroup ("0::/system.slice/redis@6380.service"), or
// "" when it is not in a service (started by hand, from a shell or a container).
func unitOf(t probe.Target, pid int) string {
	content, err := t.Read(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		segs := strings.Split(parts[2], "/")
		for i := len(segs) - 1; i >= 0; i-- {
			if strings.HasSuffix(segs[i], ".service") {
				return segs[i]
			}
		}
	}
	return ""
}

// unitExecStart returns the argv of a service's effective ExecStart, reading the
// unit file (or its name@.service template, with %i/%I substituted) and its
// drop-ins in systemd order, where an empty "ExecStart=" resets the list. nil
// when no unit or ExecStart is found. $VAR words (EnvironmentFile expansions)
// are left out: they cannot be resolved from the unit alone.
func unitExecStart(t probe.Target, unit string) []string {
	if unit == "" {
		return nil
	}
	instance, template := "", ""
	if at := strings.Index(unit, "@"); at >= 0 {
		instance = strings.TrimSuffix(unit[at+1:], ".service")
		template = unit[:at+1] + ".service"
	}
	var main string
	for _, name := range []string{unit, template} {
		if name == "" || main != "" {
			continue
		}
		for _, d := range systemdUnitDirs {
			if _, ok, _ := t.StatFile(path.Join(d, name)); ok {
				main = path.Join(d, name)
				break
			}
		}
	}
	if main == "" {
		return nil
	}
	files := []string{main}
	dropins := map[string]string{} // file name -> path; a higher-precedence dir wins
	for _, name := range []string{template, unit} {
		if name == "" {
			continue
		}
		for i := len(systemdUnitDirs) - 1; i >= 0; i-- {
			d := path.Join(systemdUnitDirs[i], name+".d")
			for _, e := range t.Entries(d) {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
					dropins[e.Name()] = path.Join(d, e.Name())
				}
			}
		}
	}
	names := make([]string, 0, len(dropins))
	for n := range dropins {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		files = append(files, dropins[n])
	}
	var exec string
	for _, f := range files {
		content, err := t.Read(f)
		if err != nil {
			continue
		}
		section := ""
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "[") {
				section = line
				continue
			}
			if section != "[Service]" {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || strings.TrimSpace(k) != "ExecStart" {
				continue
			}
			exec = strings.TrimSpace(v) // a later ExecStart (or an empty reset) replaces it
		}
	}
	if exec == "" {
		return nil
	}
	exec = strings.NewReplacer("%%", "%", "%i", instance, "%I", instance).Replace(exec)
	var argv []string
	for _, w := range strings.Fields(exec) {
		w = strings.Trim(w, `"'`)
		if strings.HasPrefix(w, "$") {
			continue
		}
		argv = append(argv, w)
	}
	if len(argv) > 0 {
		argv[0] = strings.TrimLeft(argv[0], "-@:+!")
	}
	return argv
}
