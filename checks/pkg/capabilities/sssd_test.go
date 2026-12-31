package capabilities

import (
	"os"
	"strings"
	"testing"

	"linumerator/checks/probe/probetest"
)

// sssdHost builds the CentOS Stream 10 layout observed on the lab VM: group sssd
// (995) whose only member is the no-login system account sssd (996, primary GID
// 995), and the four helpers at 0750 root:sssd with their shipped =p sets.
// passwdExtra/groupMembers let a test deviate from stock.
func sssdHost(t *testing.T, sssdLine, groupMembers string) *probetest.Env {
	t.Helper()
	e := probetest.New(t).WithGroups(map[string]int{"sssd": 995})
	passwd := "root:x:0:0:root:/root:/bin/bash\n" + sssdLine + "\nalice:x:1001:1001::/home/alice:/bin/bash\n"
	group := "root:x:0:\nsssd:x:995:" + groupMembers + "\nalice:x:1001:\n"
	if err := os.WriteFile(e.Path("/etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.Path("/etc/group"), []byte(group), 0o644); err != nil {
		t.Fatal(err)
	}
	return e
}

const stockSSSDAccount = "sssd:x:996:995:User for sssd:/run/sssd/:/sbin/nologin"

func sssdHelper(e *probetest.Env, name string, mode os.FileMode, raw []byte) *probetest.Env {
	p := "/usr/libexec/sssd/" + name
	return e.WriteOwned(p, mode, 0, 995, "x").WithXattr(p, "security.capability", raw)
}

func stockSSSDHelpers(e *probetest.Env) *probetest.Env {
	sssdHelper(e, "krb5_child", 0o750, v2(caps("cap_dac_read_search", "cap_setgid", "cap_setuid"), 0, false))
	sssdHelper(e, "ldap_child", 0o750, v2(caps("cap_dac_read_search"), 0, false))
	sssdHelper(e, "selinux_child", 0o750, v2(caps("cap_setgid", "cap_setuid"), 0, false))
	sssdHelper(e, "sssd_pam", 0o750, v2(caps("cap_dac_read_search"), 0, false))
	return e
}

func TestStockSSSDHelpersSkipped(t *testing.T) {
	e := stockSSSDHelpers(sssdHost(t, stockSSSDAccount, ""))
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("stock sssd helpers reported: %s", reason)
	}
	// The sssd account listed explicitly as a member is still stock.
	e = stockSSSDHelpers(sssdHost(t, stockSSSDAccount, "sssd"))
	if ex, reason := scan(e.Target()); ex {
		t.Fatalf("stock sssd helpers (explicit member) reported: %s", reason)
	}
}

func TestSSSDDeviationsStillReported(t *testing.T) {
	krb := v2(caps("cap_dac_read_search", "cap_setgid", "cap_setuid"), 0, false)
	cases := []struct {
		name    string
		account string
		members string
		file    string
		mode    os.FileMode
		raw     []byte
		want    string
	}{
		{"extra group member", stockSSSDAccount, "alice", "krb5_child", 0o750, krb, "members of group sssd"},
		{"sssd has a login shell", "sssd:x:996:995::/run/sssd/:/bin/bash", "", "krb5_child", 0o750, krb, "members of group sssd"},
		{"sssd is a regular UID", "sssd:x:1500:995::/run/sssd/:/sbin/nologin", "", "krb5_child", 0o750, krb, "members of group sssd"},
		{"world-executable", stockSSSDAccount, "", "krb5_child", 0o755, krb, "any user"},
		{"extra capability", stockSSSDAccount, "", "ldap_child", 0o750, v2(caps("cap_dac_read_search", "cap_sys_admin"), 0, false), "cap_sys_admin"},
		{"effective flag", stockSSSDAccount, "", "ldap_child", 0o750, v2(caps("cap_dac_read_search"), 0, true), "cap_dac_read_search=ep"},
		{"cap from another helper", stockSSSDAccount, "", "sssd_pam", 0o750, v2(caps("cap_setuid"), 0, false), "cap_setuid"},
		{"unknown helper name", stockSSSDAccount, "", "evil_child", 0o750, krb, "evil_child"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := sssdHelper(sssdHost(t, c.account, c.members), c.file, c.mode, c.raw)
			ex, reason := scan(e.Target())
			if !ex || !strings.Contains(reason, c.want) {
				t.Errorf("deviation %q must be reported mentioning %q: %v %s", c.name, c.want, ex, reason)
			}
		})
	}
}

func TestSSSDHelperOutsideStockDirReported(t *testing.T) {
	e := sssdHost(t, stockSSSDAccount, "alice")
	p := "/usr/local/libexec/sssd/krb5_child"
	e.WriteOwned(p, 0o750, 0, 995, "x").
		WithXattr(p, "security.capability", v2(caps("cap_setuid"), 0, false))
	if ex, _ := scan(e.Target()); !ex {
		t.Fatal("an sssd-named helper outside /usr/libexec/sssd must be reported")
	}
}

func TestSSSDGroupFromDirectoryServiceReported(t *testing.T) {
	// Group sssd absent from /etc/group (e.g. served by LDAP): membership cannot be
	// verified, so the stock skip does not apply.
	e := probetest.New(t)
	sssdHelper(e, "krb5_child", 0o750, v2(caps("cap_setuid"), 0, false))
	if ex, _ := scan(e.Target()); !ex {
		t.Fatal("unverifiable sssd group must not be treated as stock")
	}
}
