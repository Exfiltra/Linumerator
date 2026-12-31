package probe

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// writeFile and mkdir build a throwaway python layout for these internal tests
// without the probetest package (which would be an import cycle).
func writeFile(t *testing.T, root, rel string, mode os.FileMode, body string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, root, rel string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(full, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func pyTarget(t *testing.T) (string, Target) {
	root := t.TempDir()
	writeFile(t, root, "/etc/passwd", 0o644, "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n")
	writeFile(t, root, "/etc/group", 0o644, "root:x:0:\nalice:x:1001:\n")
	writeFile(t, root, "/proc/mounts", 0o444, "/dev/sda1 / ext4 rw,relatime 0 0\n")
	return root, Sandbox(root, nil)
}

func TestParsePythonImports(t *testing.T) {
	body := `#!/usr/bin/python2.7
import os, sys
import  ftplib
from shutil import copyfile
from . import local            # relative: ignored
from __future__ import print_function  # ignored
import subprocess as sp
    import indented            # inside a block: ignored
import pkg.sub.mod             # top-level pkg
x = 1
`
	got := ParsePythonImports(body)
	want := []string{"ftplib", "os", "pkg", "shutil", "subprocess", "sys"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("imports = %v, want %v", got, want)
	}
}

func TestPythonVersionFromBasename(t *testing.T) {
	_, tg := pyTarget(t)
	if maj, min, ok := tg.pythonVersion("/usr/bin/python2.7"); !ok || maj != 2 || min != 7 {
		t.Fatalf("python2.7 -> %d.%d ok=%v", maj, min, ok)
	}
	if maj, min, ok := tg.pythonVersion("/usr/local/bin/python3.12"); !ok || maj != 3 || min != 12 {
		t.Fatalf("python3.12 -> %d.%d ok=%v", maj, min, ok)
	}
}

func TestPythonVersionViaSymlink(t *testing.T) {
	root, tg := pyTarget(t)
	mkdir(t, root, "/usr/bin", 0o755)
	if err := os.Symlink("python3.12", filepath.Join(root, "/usr/bin/python3")); err != nil {
		t.Fatal(err)
	}
	if maj, min, ok := tg.pythonVersion("python3"); !ok || maj != 3 || min != 12 {
		t.Fatalf("bare python3 via symlink -> %d.%d ok=%v", maj, min, ok)
	}
	if _, _, ok := tg.pythonVersion("python"); ok {
		t.Fatalf("unresolvable bare python must be undetermined")
	}
}

// py27Layout builds a minimal python2.7 install with os.py as the stdlib anchor.
func py27Layout(t *testing.T, root string) {
	mkdir(t, root, "/usr/lib/python2.7", 0o755)
	writeFile(t, root, "/usr/lib/python2.7/os.py", 0o644, "# stdlib os\n")
	writeFile(t, root, "/usr/lib/python2.7/ftplib.py", 0o644, "# stdlib ftplib\n")
}

func TestWritableStdlibModuleReported(t *testing.T) {
	root, tg := pyTarget(t)
	py27Layout(t, root)
	tg.chmodWorld(t, root, "/usr/lib/python2.7/ftplib.py", 0o666)
	writeFile(t, root, "/opt/job.py", 0o644, "import ftplib\n")
	fs := tg.PythonHijackFindings("/usr/bin/python2.7", "/opt/job.py", "root", "run by cron as root")
	if !findingForPath(fs, "/usr/lib/python2.7/ftplib.py") {
		t.Fatalf("writable stdlib ftplib.py not reported: %v", render(fs))
	}
}

func TestFrozenModuleNotReportedOn312(t *testing.T) {
	root, tg := pyTarget(t)
	mkdir(t, root, "/usr/lib/python3.12", 0o755)
	writeFile(t, root, "/usr/lib/python3.12/os.py", 0o666, "# frozen on 3.12\n")         // writable but frozen
	writeFile(t, root, "/usr/lib/python3.12/ftplib.py", 0o666, "# not frozen on 3.12\n") // writable, file-based
	writeFile(t, root, "/opt/job.py", 0o644, "import os\nimport ftplib\n")
	fs := tg.PythonHijackFindings("/usr/bin/python3.12", "/opt/job.py", "root", "run by cron as root")
	if findingForPath(fs, "/usr/lib/python3.12/os.py") {
		t.Fatalf("frozen os.py must NOT be reported on python 3.12: %v", render(fs))
	}
	if !findingForPath(fs, "/usr/lib/python3.12/ftplib.py") {
		t.Fatalf("non-frozen ftplib.py must be reported on python 3.12: %v", render(fs))
	}
}

func TestStartupModuleReportedOnPy2(t *testing.T) {
	root, tg := pyTarget(t)
	py27Layout(t, root)
	tg.chmodWorld(t, root, "/usr/lib/python2.7/os.py", 0o666)
	writeFile(t, root, "/opt/job.py", 0o644, "print('no explicit import of os')\n")
	fs := tg.PythonHijackFindings("/usr/bin/python2.7", "/opt/job.py", "root", "run by cron as root")
	if !findingForPath(fs, "/usr/lib/python2.7/os.py") {
		t.Fatalf("startup module os.py (file-based on py2) not reported: %v", render(fs))
	}
}

func TestWritablePthReported(t *testing.T) {
	root, tg := pyTarget(t)
	py27Layout(t, root)
	mkdir(t, root, "/usr/lib/python2.7/dist-packages", 0o755)
	writeFile(t, root, "/usr/lib/python2.7/dist-packages/extra.pth", 0o666, "/opt/extra\n")
	fs := tg.PythonHijackFindings("/usr/bin/python2.7", "", "root", "run by cron as root")
	if !findingForPath(fs, "/usr/lib/python2.7/dist-packages/extra.pth") {
		t.Fatalf("writable .pth not reported: %v", render(fs))
	}
}

func TestWritableSiteDirReported(t *testing.T) {
	root, tg := pyTarget(t)
	py27Layout(t, root)
	mkdir(t, root, "/usr/lib/python2.7/dist-packages", 0o777)
	fs := tg.PythonHijackFindings("/usr/bin/python2.7", "", "root", "run by cron as root")
	if !findingForPath(fs, "/usr/lib/python2.7/dist-packages") {
		t.Fatalf("writable site dir not reported: %v", render(fs))
	}
}

func TestCleanPythonLayoutQuiet(t *testing.T) {
	root, tg := pyTarget(t)
	py27Layout(t, root)
	mkdir(t, root, "/usr/lib/python2.7/dist-packages", 0o755)
	writeFile(t, root, "/opt/job.py", 0o644, "import os, ftplib\n")
	if fs := tg.PythonHijackFindings("/usr/bin/python2.7", "/opt/job.py", "root", "ctx"); len(fs) != 0 {
		t.Fatalf("clean 0644 stdlib layout reported: %v", render(fs))
	}
}

func TestNonPythonAndUnknownVersionQuiet(t *testing.T) {
	root, tg := pyTarget(t)
	py27Layout(t, root)
	tg.chmodWorld(t, root, "/usr/lib/python2.7/os.py", 0o666)
	if fs := tg.PythonHijackFindings("/bin/sh", "/opt/job.py", "root", "ctx"); len(fs) != 0 {
		t.Fatalf("non-python interpreter produced findings: %v", render(fs))
	}
	if fs := tg.PythonHijackFindings("python", "/opt/job.py", "root", "ctx"); len(fs) != 0 {
		t.Fatalf("undetermined version produced findings: %v", render(fs))
	}
}

// chmodWorld sets a file's mode; kept as a helper so the ownership stays root while
// the world-write bit makes it an escalation for "any user on the system".
func (t Target) chmodWorld(tb *testing.T, root, rel string, mode os.FileMode) {
	tb.Helper()
	if err := os.Chmod(filepath.Join(root, rel), mode); err != nil {
		tb.Fatal(err)
	}
}

func findingForPath(fs []Finding, p string) bool {
	for _, f := range fs {
		if f.Path == p {
			return true
		}
	}
	return false
}

func render(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Path + " | " + f.Evidence + "\n")
	}
	return b.String()
}
