# T-18 — Exposed credentials in shell history, SSH keys, and config stores

ATT&CK: T1552 (Unsecured Credentials: `.001` Credentials In Files, `.003` Bash History,
`.004` Private Keys). Package: `checks/pkg/credexposure`.

> **The report contains live secrets.** By design (package comment in
> `credexposure.go`) matched secrets are printed **in clear text**, so the terminal
> output and `linumerator-report-*.log` must be handled as sensitive. There is no
> redaction.

## What it looks for
Home directories come from `/etc/passwd`, plus `/root` and every directory under
`/home` (`discoverHomes`). Five surfaces are scanned, in this order:

1. **Shell and REPL histories** (`history.go`): `.bash_history`, `.zsh_history`,
   `.ash_history`, `.sh_history`, `.ksh_history`, `.mysql_history`, `.psql_history`,
   `.rediscli_history`, `.python_history`, read up to 1 MiB each. Lines are matched
   against high-confidence patterns: a password piped to `sudo -S`, `sshpass -p`,
   inline MySQL/MariaDB passwords, `curl`/`wget` credentials, credentials embedded in a
   URL, `redis-cli -a`, `ldap* -w`, `smbclient -U user%pass`, `openssl -pass pass:`,
   secret environment variables, SQL `IDENTIFIED BY`/`WITH PASSWORD`, and well-known
   token prefixes. Placeholders and variable references are ignored (`isPlaceholder`).
2. **SSH** (`ssh.go`):
   - a `~/.ssh` directory or `authorized_keys[2]` writable by someone other than its
     owner (`t.WritableFor`, membership- and read-only-mount-aware);
   - private keys in `~/.ssh`, `/etc/ssh` and up to three levels under `/opt` and
     `/srv`, readable by someone other than the owner. PEM and OpenSSH keys are
     classified as encrypted or unencrypted;
   - **host keys** (`/etc/ssh/ssh_host_*_key`) are routed to a separate finding
     (`inspectHostKey`): exposure lets someone impersonate the server, it is not a
     login;
   - `PermitEmptyPasswords yes` in the sshd configuration **as sshd reads it**
     (`sshdConfigFiles`): `/etc/ssh/sshd_config` with each active `Include` expanded in
     place. A drop-in under `sshd_config.d/` is only read if an `Include` pulls it in,
     so on OpenSSH < 7.3 (no `Include`) it is ignored. The first occurrence wins.
3. **Credential stores** (`stores.go`): `/etc/fstab` with `password=`/`passwd=` mount
   options, `/etc/mysql/debian.cnf`, and per-home `.netrc`, `.pgpass`, `.pgpass.bak`,
   `.my.cnf`, `.git-credentials`, `.aws/credentials`, `.kube/config`,
   `.docker/config.json`.
4. **Application configs** (`stores.go`): `Environment=` secrets in systemd `.service`
   files and `.service.d/*.conf` drop-ins; `.env` files (not `.env.example` and similar
   templates), `.git/config` URLs with embedded credentials, and `terraform.tfstate`
   under `/opt`, `/srv`, `/var/www` (three levels).
5. **Process command lines** (`proccmdline.go`): every `/proc/<pid>/cmdline` is read and
   matched against the same patterns as the histories (`findHistorySecrets`). The kernel
   exposes `cmdline` as a world-readable `0444` file, so with the default `/proc` mount
   any local user can read every process's arguments (`ps`, `cat /proc/<pid>/cmdline`). A
   password passed as an argv token — `mysql -pSecret`, `curl -u user:pass`, an app
   started with a `--token` argument — is therefore visible across accounts for the whole
   life of the process. Exposure is decided by the same `readersOtherThan` used for files:
   it walks `/`, `/proc` and `/proc/<pid>`, so when `/proc` is mounted with `hidepid` the
   kernel drops the world-search bit on `/proc/<pid>`, no other user can reach the file,
   and nothing is reported. Findings from processes sharing one secret are deduplicated,
   and output is capped at 25 process findings. This replaces the former T-22 (now folded into T-21) "`/proc`
   without `hidepid`" posture note (removed in CHANGE-16) with evidence of a real secret.

**Readability** (`readersOtherThan`): a file counts as exposed when it is
world-readable, or group-readable by a group other than `root` or the owner's, **and**
that audience can search every directory on the way to it (`probe.Reach`, shared with
all checks since CHANGE-10; symlinks are followed as the kernel resolves them, and a
directory's owner always counts as able to search it). A
group-readable file whose group has no non-root member, or is an admin group, is not
exposed (`t.GroupConfersAccess`); a group missing from `/etc/group` is kept.

**High-value, directly-usable artifacts** (`highvalue.go`, gap item G-9, CHANGE-22) —
reported with the same `readersOtherThan` exposure test unless noted:
- **Kerberos keytabs** (`/etc/krb5.keytab`, `/etc/*.keytab`, format version `05 01`/`05 02`)
  readable by a non-owner — HIGH. A readable keytab lets another account authenticate as
  its principals (verified live: an unprivileged `kinit -kt` obtained a TGT).
- **Kerberos FILE credential caches** (`/tmp/krb5cc*`, `/run/user/*/krb5cc*`, version
  `05 01`..`05 04`) readable by a non-owner — HIGH, **including root's**: a TGT is a
  Kerberos network identity, not local uid 0. `KEYRING:` and `KCM:` caches (the CentOS 10
  default) are not files and are out of scope.
- **Wildcard r-services trust** (`+` in the host or user field of `/etc/hosts.equiv` or
  `~/.rhosts`; `+@netgroup` is not a wildcard). Files glibc `ruserok` refuses are skipped:
  group/world-writable, or owned by anyone but the user/root (`.rhosts`) or root
  (`hosts.equiv`). `hosts.equiv` never applies to root. Severity depends on whether
  rlogind/rshd listens (TCP 513/514 in `/proc/net/tcp{,6}`): LOW ("inert") with no
  listener; HIGH with one, CRITICAL for root's `.rhosts`.
- **Mount-option `password=`** in `/proc/mounts`, and in `/etc/mtab` only when it is a real
  file (it is a symlink to `/proc/self/mounts` on current systems) — HIGH. Current kernels'
  `cifs_show_options` omits the CIFS password, so this mainly catches legacy mtab copies and
  filesystems that print it.
- **Readable `/var/log/audit/audit.log` while `pam_tty_audit` is enabled** (an active line
  with `enable=`; comments and `disable=`-only lines do not count) — HIGH with
  `log_passwd` (passwords typed at prompts are recorded), MEDIUM without it
  (`pam_tty_audit(8)`: "By default, passwords are not logged").
- **Other users' readable mail** (`/var/mail/<u>`, `/var/spool/mail/<u>`, deduplicated
  through the symlink between them) — MEDIUM. A group-readable spool is reported only when
  the group has another member that can log in: the stock `owner:mail 0660` layout, whose
  only other group member is the `nologin` mail service account, is quiet.

## Severity

| Finding | Severity |
|---------|----------|
| History readable by others | HIGH; CRITICAL if the owner is root or the secret is a `sudo -S` password |
| History readable only by its owner | MEDIUM (hygiene: any foothold as that user gets it) |
| Writable `~/.ssh` or `authorized_keys` | computed: CRITICAL if the owner is root, HIGH otherwise |
| Unencrypted private key, known owner | CRITICAL if the owner is root, HIGH otherwise |
| Unencrypted private key under `/opt`/`/srv` (owner unknown) | HIGH |
| Passphrase-encrypted private key | MEDIUM |
| SSH host key readable by others | HIGH |
| `PermitEmptyPasswords yes` | MEDIUM (configuration weakness, not a confirmed login) |
| Credential store readable by others | HIGH; CRITICAL if it belongs to root |
| `/etc/fstab` password, `debian.cnf`, systemd `Environment=`, `.env`, `.git/config`, tfstate | HIGH |
| Secret on another account's process command line | HIGH; CRITICAL if the process owner is root |

## Not reported
- Files readable only by their owner (keys, stores, configs) — histories are the only
  owner-only finding.
- Files inside a directory other users cannot traverse (e.g. a `0644` key in a `0700`
  home).
- Group-readable files whose group is empty or an admin group — e.g. RHEL 7/8 host keys
  `0640 root:ssh_keys` with an empty `ssh_keys` group.
- Placeholder values (`changeme`, `<token>`, `$VAR`, `xxxx`, `example…`), bare
  `mysql -p`, `*_FILE`/`*_PATH`-style variable names, `.env.example`-style templates.
- `PermitEmptyPasswords yes` that sshd never reads (a drop-in with no `Include`), or
  that comes after an earlier `PermitEmptyPasswords no`.
- A process command line with no credential pattern, or whose `/proc/<pid>` the kernel
  hides from other users (`hidepid=1`/`2`). A secret on **your own** quiet process is not
  reported unless another account can reach the `cmdline` file.


## Expected output
Example secrets below are fake.

### Positive — history readable by others
Assumed: `/home/alice` is `0755`; `/home/alice/.bash_history` is `0644 alice:alice` and
its line 2 is `mysql -u dbadmin -pFakePw1234 prod`.
```
[+] T-18 - Exposed credentials in shell history, SSH keys, and config stores
[!] /home/alice/.bash_history is readable by any user on the system (0644 alice:alice) and line 2 leaks MySQL CLI inline password (mysql ... -pFakePw1234)
      severity: HIGH
      effect: harvest cleartext credentials from another account's command history
      who:    any user on the system -> alice (and target service credentials)
      abuse:  chmod 600 /home/alice/.bash_history && sed -i '2d' /home/alice/.bash_history   # defender fix: restrict permissions, purge line, and rotate credential
```
Summary line:
```
true   T-18   Exposed credentials in shell history, SSH keys, and config stores
```
Confirmed findings:
```
  T-18 /home/alice/.bash_history is readable by any user on the system (0644 alice:alice) and line 2 leaks MySQL CLI inline password (mysql ... -pFakePw1234) -> harvest cleartext credentials from another account's command history
  T-18 severity: HIGH
  T-18 who:     any user on the system -> alice (and target service credentials)
  T-18 abuse:   chmod 600 /home/alice/.bash_history && sed -i '2d' /home/alice/.bash_history   # defender fix: restrict permissions, purge line, and rotate credential
       see docs/T-18-exposed-credentials.md
```

### Positive — world-readable SSH host key
Assumed: `/etc/ssh/ssh_host_ed25519_key` is `0644 root:root`.
```
[!] /etc/ssh/ssh_host_ed25519_key private SSH host key is readable by any user on the system (0644 root:root)
      severity: HIGH
      effect: copy the private host key to impersonate this server and machine-in-the-middle its SSH clients; it is not a login key and cannot authenticate to this host
      who:    any user on the system -> the server's SSH host identity (not a login)
      abuse:  chmod 600 /etc/ssh/ssh_host_ed25519_key; chown root:root /etc/ssh/ssh_host_ed25519_key   # then regenerate the host key (ssh-keygen -A) and redistribute its public key
```

### Positive — `PermitEmptyPasswords yes`
Assumed: `/etc/ssh/sshd_config` contains `PermitEmptyPasswords yes` and no earlier
setting overrides it.
```
[!] /etc/ssh/sshd_config sets 'PermitEmptyPasswords yes'
      severity: MEDIUM
      effect: permit passwordless SSH login; exploitable only where a login-capable account has an empty password - a hardening weakness, not a confirmed login
      who:    remote or local SSH client -> login to any account that also has an empty password hash (if one exists)
      abuse:  sed -i 's/^[[:space:]]*PermitEmptyPasswords.*/PermitEmptyPasswords no/I' /etc/ssh/sshd_config && systemctl reload sshd   # defender fix
```
If the setting is in a drop-in pulled in by `Include`, the path is that drop-in (e.g.
`/etc/ssh/sshd_config.d/50-local.conf`).

### Positive — secret on a process command line
Assumed: a root process is running `mysql -pR00tLabSecret -hdbhost` and `/proc` is mounted
without `hidepid`. VM-verified on Ubuntu 16.04 and CentOS Stream 10 (2026-12-22): an
unprivileged `nobody` scan saw the same root process.
```
[!] /proc/24112/cmdline exposes MySQL CLI inline password (mysql ... -pR00tLabSecret) on the command line of sleep (PID 24112, owner root), readable by any user on the system
      severity: CRITICAL
      effect: read another account's process arguments with ps or /proc and harvest the cleartext credential
      who:    any user on the system -> root
      abuse:  tr '\0' ' ' < /proc/24112/cmdline   # secret is visible to any local user while the process runs; pass credentials via a file, environment or stdin, not an argv token, and rotate it
```
A non-root process owner lowers this to HIGH. With `hidepid=1`/`2` the finding does not
appear, because no other user can read the file.

### Clean
```
[+] T-18 - Exposed credentials in shell history, SSH keys, and config stores
```
```
false  T-18   Exposed credentials in shell history, SSH keys, and config stores
```

### Error
This check never returns `probe.Unavailable`; unreadable files are skipped. `error`
only appears on a panic.

## Confirm by hand
```sh
ls -la /root /home/* ~/.ssh /etc/ssh /etc/fstab
namei -l <file>                  # ancestor traversal
getent group <group>             # who is in the reading group
sshd -T | grep -i permitemptypasswords   # effective sshd setting (as root)
systemctl cat <service>
```

## Fix
- Restrict history and credential files (`chmod 600`), lock home directories
  (`chmod 700` or `0750`), set `HISTCONTROL=ignorespace`, and **rotate any exposed
  secret or key**.
- Host keys: `chmod 600`, `chown root:root`, then regenerate (`ssh-keygen -A`).
- Move `/etc/fstab` CIFS credentials into a `0600 root:root` file
  (`credentials=/etc/samba/creds`).
- Move systemd `Environment=` secrets into a `0600` `EnvironmentFile=` or
  `LoadCredential=`.
- Set `PermitEmptyPasswords no`.

## Known limits
- Most findings put the **defender fix** in the command field, so it prints under the
  label `abuse:`.
- History de-duplication is by secret *kind*: a second secret of the same kind is not
  counted in "(+N more secret line(s))", and a line whose first match is an
  already-seen kind stops there.
- Some rendered snippets use a fixed prefix (`mysql ... -p`, `IDENTIFIED BY '…'`) even
  when the matched command was `mysqldump`, `--password=` or `WITH PASSWORD`.
- sshd ordering: each file is scanned whole at the position of its first directive, so
  a `PermitEmptyPasswords no` placed **after** an `Include` in the same file is read
  before the included file's `yes`. `Match` blocks and `keyword=value` syntax are not
  handled.
- A directory that cannot be stat'ed, or that carries a POSIX ACL, is treated as
  "reachability unknown" and does not suppress the finding.
- Homes come from local files only (no LDAP/SSSD).

## Tests
`credexposure_test.go`:

| Test | What it proves |
|------|----------------|
| `TestCleanHostIsClear` | Bare `mysql -p`, `0600` host keys, `.env.example`, `credsStore` docker config → clean |
| `TestWorldReadableBashHistorySecretIsHighAndRedacted` | World-readable history → HIGH, secret shown in clear text (despite the test name) |
| `TestHistoryInside0700HomeIsMediumNotWorldReadable` | History inside a `0700` home → MEDIUM, not "any user" |
| `TestZshAndMysqlHistoryFormats` | zsh timestamp prefix and `.mysql_history` `\040` escapes |
| `TestSudoStdinPipeInExposedHistoryIsCritical` | `… | sudo -S` in exposed history → CRITICAL |
| `TestPlaceholdersAndVariableRefsIgnored` | Placeholders and `$VAR` ignored |
| `TestExposedUnencryptedVsEncryptedSSHKeys` | Unencrypted vs encrypted key severity |
| `TestStrayKeyUsesUserEnumerationAndIsNotRoot` | `/opt`/`/srv` key: owner unknown, not "root" |
| `TestKeyInside0700HomeNotReported` | Key in a `0700` home not reported |
| `TestWritableAuthorizedKeysIsCriticalForRoot` | Writable root `authorized_keys` → CRITICAL |
| `TestSSHDConfigPermitEmptyPasswords` | `PermitEmptyPasswords yes` → MEDIUM |
| `TestSSHDConfigDropInRequiresInclude` | Drop-in only counts when `Include`d |
| `TestFstabAndCredentialStores` | `/etc/fstab`, `.netrc`, `.pgpass` |
| `TestSystemdInlineEnvironmentAndAppSecrets` | `Environment=` secret vs `PASSWORD_FILE`; `.env`; tfstate |
| `TestHostKeyWithEmptyGroupIsNotFlagged` | `0640 root:ssh_keys` with empty group → clean |
| `TestExposedHostKeyIsImpersonationNotRootLogin` | World-readable host key → impersonation finding, no root login |
| `TestProcCmdlineSecretExposedIsReportedHigh` | A non-root process's `mysql -p…` argv → HIGH, cleartext secret and owner in the evidence |
| `TestProcCmdlineRootOwnedIsCritical` | A root process's `curl -u user:pass` → CRITICAL gaining root |
| `TestProcCmdlineHidePIDNotReported` | `/proc/<pid>` without world-search (hidepid) → nothing reported |
| `TestProcCmdlineNoSecretIsClean` | An ordinary command line → nothing |
| `TestProcCmdlineKernelThreadSkipped` | Empty `cmdline` (kernel thread) → skipped |
| `TestProcCmdlineDuplicateSecretReportedOnce` | Two processes sharing a secret → one finding |
| `TestHostKeyReadableByRealGroupMemberFires` | Host key readable by a group with a real member → reported |
| `TestKerberosKeytabWorldReadable` / `TestKerberosKeytab0600Quiet` | Readable keytab → HIGH; `0600` → quiet |
| `TestKerberosKeytabWrongMagicIgnored` | `*.keytab` without the keytab version bytes → ignored |
| `TestKerberosCcacheWorldReadable` / `TestKerberosCcacheIsHighNotCritical` | Readable ccache → HIGH, also for root |
| `TestKerberosCcacheBadVersionIgnored` | `05 05` is not a ccache version → ignored |
| `TestRhostsWildcardInertWithoutListener` | `+ +` with no rlogind/rshd → LOW, "inert" |
| `TestRhostsWildcardRootCriticalWhenRshdListens` | root `.rhosts` `+ +` with TCP 514 listening → CRITICAL |
| `TestRhostsWritableFileIgnoredByRuserok` | world-writable `.rhosts` (refused by `ruserok`) → not reported |
| `TestRhostsNetgroupIsNotWildcard` / `TestHostsEquivNoWildcardQuiet` | `+@netgroup` / named hosts → quiet |
| `TestCIFSPasswordInMounts` / `TestMtabSymlinkNotDoubleReported` | `password=` in `/proc/mounts` → HIGH, once |
| `TestTTYAuditReadableLog` / `TestTTYAuditWithoutLogPasswdIsMedium` | readable audit log: HIGH with `log_passwd`, MEDIUM without |
| `TestTTYAuditQuietWithoutPAM` / `TestTTYAuditCommentedOrDisableOnlyQuiet` | no active `enable=` line → quiet |
| `TestMailSpoolWorldReadable` / `TestMailSpool0600Quiet` / `TestMailSpoolSymlinkedDirReportedOnce` | readable spool → MEDIUM once; `0600` → quiet |
| `TestMailSpoolStock0660OwnerMailQuiet` | stock `0660 owner:mail`, only the nologin mail account in the group → quiet |
| `TestMailSpool0660WithLoginMemberInMailGroupReported` | same spool with a login account in group mail → MEDIUM |
