package gtfobins

import (
	"strings"
	"testing"
)

func TestEditorExtrasExploitable(t *testing.T) {
	for _, bin := range []string{"ht", "mcedit"} {
		if !Exploitable(bin) {
			t.Errorf("%s (editor) should be exploitable", bin)
		}
		caps := SudoCapabilities("/usr/local/bin/"+bin, "root")
		var hasWrite, hasRead bool
		for _, c := range caps {
			switch c.Kind {
			case "file-write":
				hasWrite = true
				if !strings.HasPrefix(c.Command, "sudo "+bin+" ") {
					t.Errorf("%s file-write not sudo-prefixed: %q", bin, c.Command)
				}
			case "file-read":
				hasRead = true
			}
		}
		if !hasWrite || !hasRead {
			t.Errorf("%s should grant file-read and file-write; got %+v", bin, caps)
		}
	}
}

func TestEditorExtrasSuidUsesPath(t *testing.T) {
	// A renamed/owned setuid copy of ht must be reported by its real path.
	caps := SuidCapabilitiesAs("ht", "/opt/evil/ht")
	if len(caps) == 0 {
		t.Fatal("ht setuid should grant capabilities")
	}
	for _, c := range caps {
		if !strings.HasPrefix(c.Command, "/opt/evil/ht ") {
			t.Errorf("suid ht should call the binary by its path: %q", c.Command)
		}
	}
	if names := SuidNames(); !contains(names, "ht") || !contains(names, "mcedit") {
		t.Errorf("SuidNames should include ht and mcedit: %v", len(names))
	}
}

func TestPip3AliasesPip(t *testing.T) {
	if !Exploitable("pip3") {
		t.Error("pip3 should alias pip and be exploitable")
	}
	if len(SudoCapabilities("/usr/bin/pip3", "root")) == 0 {
		t.Error("pip3 should carry pip's sudo break-outs")
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
