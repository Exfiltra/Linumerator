package probe

import (
	"debug/elf"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ELFLoaderPaths extracts the absolute runtime library search directories
// (DT_RPATH and DT_RUNPATH) from an ELF binary using Go's standard debug/elf
// parser (requiring no external readelf/binutils binary), expanding $ORIGIN
// and ${ORIGIN} to the binary's own directory. Non-ELF files (shell/Python
// scripts, missing files) return nil without error, and so does a binary with
// no DT_NEEDED entries, whose search path ld.so does not use unless a library
// is preloaded (see ELFLoaderPathsWithPreload).
func (t Target) ELFLoaderPaths(binary string) []string {
	return t.ELFLoaderPathsWithPreload(binary, nil)
}

// ELFLoaderPathsWithPreload is ELFLoaderPaths for a process whose environment
// sets LD_PRELOAD to envPreload (its entries, already split); /etc/ld.so.preload
// is read from the target either way.
func (t Target) ELFLoaderPathsWithPreload(binary string, envPreload []string) []string {
	full := t.Path(binary)
	fh, err := os.Open(full)
	if err != nil {
		return nil
	}
	defer fh.Close()

	var magic [4]byte
	if _, err := fh.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		return nil
	}

	ef, err := elf.NewFile(fh)
	if err != nil {
		return nil
	}

	// ld.so(8): DT_RPATH is used only when DT_RUNPATH is absent, so a binary
	// carrying both is searched through DT_RUNPATH alone. Reporting its RPATH
	// directories would name a path the loader never searches.
	var rawEntries []string
	usesRunpath := false
	if runpaths, err := ef.DynString(elf.DT_RUNPATH); err == nil && len(runpaths) > 0 {
		rawEntries = runpaths
		usesRunpath = true
	} else if rpaths, err := ef.DynString(elf.DT_RPATH); err == nil {
		rawEntries = rpaths
	}
	if len(rawEntries) == 0 {
		return nil
	}

	// A binary with no DT_NEEDED entries (-nostdlib, static-pie) makes ld.so load
	// no library of its own, so its search path is consulted only for preloaded
	// libraries (LD_PRELOAD or /etc/ld.so.preload). Verified with LD_DEBUG=libs on
	// glibc 2.23 and 2.39: a preload given by bare name (no '/') is looked up
	// through the executable's DT_RUNPATH or DT_RPATH; the dependencies of any
	// preload (e.g. libc.so.6) are looked up through its DT_RPATH but never its
	// DT_RUNPATH, which serves only objects the executable itself loads.
	if needed, _ := ef.DynString(elf.DT_NEEDED); len(needed) == 0 {
		preloads := append(t.preloadEntries(), envPreload...)
		used := false
		for _, p := range preloads {
			if !usesRunpath || !strings.Contains(p, "/") {
				used = true
				break
			}
		}
		if !used {
			return nil
		}
	}

	// ld.so expands $ORIGIN from the executable's real path (/proc/self/exe),
	// so an ExecStart path that is a symlink (/usr/bin/foo -> /opt/foo/bin/foo)
	// takes its origin from the target directory.
	origin := path.Dir(binary)
	if real, err := filepath.EvalSymlinks(full); err == nil {
		rel := real
		if t.Root != "" {
			rel = strings.TrimPrefix(real, strings.TrimSuffix(t.Root, "/"))
		}
		if strings.HasPrefix(rel, "/") {
			origin = path.Dir(rel)
		}
	}
	seen := map[string]bool{}
	var dirs []string
	for _, raw := range rawEntries {
		for _, entry := range strings.Split(raw, ":") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			entry = strings.ReplaceAll(entry, "${ORIGIN}", origin)
			entry = strings.ReplaceAll(entry, "$ORIGIN", origin)
			// Skip relative entries and ones with dynamic string tokens other than
			// $ORIGIN ($LIB, $PLATFORM), which are not expanded here.
			if !strings.HasPrefix(entry, "/") || strings.Contains(entry, "$") {
				continue
			}
			clean := path.Clean(entry)
			if !seen[clean] {
				seen[clean] = true
				dirs = append(dirs, clean)
			}
		}
	}
	return dirs
}

// preloadEntries returns the libraries /etc/ld.so.preload names. Like glibc's
// rtld, everything from '#' to the end of a line is a comment, and entries are
// separated by whitespace or ':' (a commented-out "# /usr/lib/x.so" loads nothing,
// verified on glibc 2.23 and 2.39).
func (t Target) preloadEntries() []string {
	content, err := t.Read("/etc/ld.so.preload")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, SplitPreload(line)...)
	}
	return out
}

// SplitPreload splits an LD_PRELOAD or ld.so.preload value into its entries
// (separated by spaces, tabs, newlines or ':').
func SplitPreload(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ':'
	})
}
