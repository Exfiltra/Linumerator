# T-17 — Exposed credentials in shell history, SSH keys, config stores and process command lines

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
   `.docker/config.json`, and the **developer/build credential files** `~/.npmrc`
   (`_authToken`/`_auth`), `~/.pypirc` (`password`), `~/.gem/credentials`
   (`rubygems_api_key`), `~/.bundle/config` (inline `user:password`), `~/.m2/settings.xml`
   (`<password>` — a Maven-encrypted `{…}` value is a placeholder and is skipped), and
   `~/.gradle/gradle.properties` (a password-keyed property). Each is expected to be
   private to its owner and is reported only when another account can read it
   (`readersOtherThan`), exactly as `~/.git-credentials` already is.
4. **Application and service configs** (`stores.go` walk + `appconfigs.go`): `Environment=`
   secrets in systemd `.service` files and `.service.d/*.conf` drop-ins; and, in the
   webroot walk, `.env` files (not `.env.example` and similar templates), `.git/config`
   URLs with embedded credentials, `terraform.tfstate`, and the **web/CMS/app config
   files** below. The walk covers `/opt`, `/srv`, `/var/www`, `/usr/share/nginx` and every
   `/home/*/public_html` and `/home/*/public_www`, to depth 6 (`node_modules`, `vendor`,
   `.venv`, `venv` are skipped).
   **Connection-string passwords** (`urlcreds.go`, `urlCredential`): in `.env` files,
   systemd `Environment=` lines and the app config files, a value of the form
   `scheme://[user]:password@host` (e.g. `DATABASE_URL=postgres://app:S3cret@db/app`,
   `REDIS_URL=redis://:pw@cache`) is reported whatever the key is called. Key names such
   as `*_URL`/`*_URI`/`url:` are not secret names on their own, so this check looks at
   the value. A password that is a placeholder or an unexpanded reference
   (`${DB_PASS}`, `%s`, `<password>`, `changeme`) is not reported, and neither is a URL
   with no password (`postgres://db:5432/app`, `https://user@host`). VM-verified miss
   before this change (CentOS Stream 10): a world-readable `.env` whose only secret was
   in `DATABASE_URL` was not reported.
   - **Cleartext passwords (HIGH)** in a recognised key: PHP configs `wp-config.php`
     (`DB_PASSWORD`), `configuration.php` (Joomla `$password`), `config.php`,
     `settings.php` and `*.inc.php` (`$…pass…` / `'password' =>`); Django `settings.py`
     (`DATABASES … 'PASSWORD'`); `database.yml` and `application.yml`/`.yaml`
     (`password:`); `application.properties` (`spring.datasource.password=`); Node
     `config.json` (`"password"`); `gitlab.rb` (`*_password`); `docker-compose*.yml`
     (`*_PASSWORD` in the `environment:` mapping or `- KEY=val` list); and
     `entrypoint.sh`/`docker-entrypoint.sh` (a literal `export …_PASSWORD=val`; a
     `$VAR` reference is a placeholder and is skipped).
   - **Crackable password hashes (MEDIUM)** readable by a non-owner: `.htpasswd`
     (Apache MD5/bcrypt/SHA/crypt), Bludit `bl-content/databases/users.php` (SHA-1 + salt),
     CuteNews `cdata/users/lines` (base64-serialised SHA-256). A hash is not directly
     usable — it must be cracked, and it is an application hash, not the OS shadow store.
   - **Service/appliance daemon configs** (`scanServiceConfigs`, fixed `/etc` paths),
     reported HIGH when a non-root account can read them: `/etc/zabbix/zabbix_server.conf`
     (`DBPassword`), `/etc/amportal.conf` (`AMPDBPASS`/`AMPMGRPASS`),
     `/etc/asterisk/manager.conf` (`secret`), `/etc/zm/zm.conf` (`ZM_DB_PASS`).

   A DB/app password is the service's own secret; it is reported only when a reader
   **other than the owner/service** can read the file (`readersOtherThan`), so a
   `0640`-to-service or `0600` layout stays quiet. The frequent OS-account reuse that
   makes these a full escalation cannot be confirmed by the scanner, so it is not claimed.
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
   and output is capped at 25 process findings.

**Readability** (`readersOtherThan`): a file counts as exposed when it is
world-readable, or group-readable by a group other than `root` or the owner's, **and**
that audience can search every directory on the way to it (`probe.Reach`, shared with
all checks; symlinks are followed as the kernel resolves them, and a
directory's owner always counts as able to search it). A
group-readable file whose group has no non-root member, or is an admin group, is not
exposed (`t.GroupConfersAccess`); a group missing from `/etc/group` is kept.

**High-value, directly-usable artifacts** (`highvalue.go`) —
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
| Web/CMS/app config cleartext password (wp-config.php, config.php, settings.py, database.yml, application.properties, config.json, gitlab.rb, docker-compose, entrypoint.sh) | HIGH |
| Service/appliance daemon config password (zabbix, amportal, asterisk manager.conf, zm.conf) readable by non-root | HIGH |
| Developer credential file (`.npmrc`, `.pypirc`, `.gem/credentials`, `.bundle/config`, `.m2/settings.xml`, `.gradle/gradle.properties`) readable by another user | HIGH; CRITICAL if it belongs to root |
| Crackable application password hash (`.htpasswd`, Bludit `users.php`, CuteNews `lines`) readable by a non-owner | MEDIUM |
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
- **`/proc/<pid>/environ`** (the OSCP *Analytics* "container env var leak"). Unlike
  `cmdline`, `environ` is mode `0400` owner-only **and** ptrace-gated
  (`PTRACE_MODE_READ_FSCREDS`): a non-owner cannot read it even with `hidepid` off, and
  the same-uid container case is no privilege gain. The existing reachability model
  already returns "no reader" for a `0400` file, so `environ` is inert by construction and
  is deliberately not scanned.
- **Web-server access logs** (`/var/log/apache2/*`, nginx) scanned for `?password=` in a
  query string (OSCP *Doctor*). Reading logs for a credential substring is content
  scanning across large files; the logged value cannot be confirmed usable (it may be a
  test, a rotated or a third party's value) and `adm`-group log readability is the stock
  default — this is the `*.bak`/content-scan false-positive class of LESSONS-LEARNED §6
  and is rejected.
- **`.git` commit-history secrets** (OSCP *Editorial*). Walking pack/loose objects for
  credential patterns is unbounded content scanning with a high false-positive rate (a
  committed-then-removed placeholder, a test value); only working-tree files are scanned.
- **`/etc/knockd.conf`** — a port-knock `sequence` is an access control, not a credential.
- Placeholder config values beyond the history set: `password_here`/`*_here` template
  markers, and runtime lookups (`getenv(…)`, `env(…)`, `os.environ[…]`) are not values.
- Unrecognised filenames in the webroot walk: `inspectAppConfig` gates on
  `isRecognisedAppConfig(low, parent)` before calling `readBounded`, so unrelated
  files (e.g. `.bin` blobs) are never opened.
- Non-secret UI, route, policy and validator password keys in app configs
  (`isPasswordKey`): prefixes `forgot_`, `reset_`, `change_`, `confirm_`, `min_`,
  `max_`, `allow_`, `enable_`, `require_` and suffixes such as `_reset`, `_forgot`,
  `_recovery`, `_validator(s)`, `_hasher(s)`, `_label`, `_text`, `_msg`/`_message`,
  `_hint`, `_prompt`, `_placeholder`, `_route`, `_uri`, `_endpoint`, `_page`, `_view`,
  `_template`, `_regex`, `_pattern`, `_policy`, `_age`, `_history`, `_count`,
  `_attempts` are rejected before matching `isSecretVarName` or password suffixes.


## Expected output
Example secrets below are fake.

### Positive — history readable by others
Assumed: `/home/alice` is `0755`; `/home/alice/.bash_history` is `0644 alice:alice` and
its line 2 is `mysql -u dbadmin -pFakePw1234 prod`.
```
[+] T-17 - Exposed credentials in shell history, SSH keys, config stores and process command lines
[!] /home/alice/.bash_history is readable by any user on the system (0644 alice:alice) and line 2 leaks MySQL CLI inline password (mysql ... -pFakePw1234)
      severity: HIGH
      effect: harvest cleartext credentials from another account's command history
      who:    any user on the system -> alice (and target service credentials)
      abuse:  chmod 600 /home/alice/.bash_history, purge the line, set HISTCONTROL=ignorespace, and rotate the credential
      confirm:  namei -l '/home/alice/.bash_history'
      exploit:  sed -n '2p' '/home/alice/.bash_history'   # prints the cleartext credential from the history line
```
Every finding carries a `confirm:` line (`namei -l <path>` here, which prints the mode and
owner of every path component, confirming the file is readable by others). The `abuse:` line
is the remediation; the `exploit:` line is the attacker action — reading or using the exposed
secret — printed wherever a deterministic one-liner exists. The SSH host key below shows no
`exploit:`: it is a server identity, not a login credential, so there is no account to take.

Summary line:
```
true   T-17   Exposed credentials in shell history, SSH keys, config stores and process command lines
```
Confirmed findings:
```
  T-17 /home/alice/.bash_history is readable by any user on the system (0644 alice:alice) and line 2 leaks MySQL CLI inline password (mysql ... -pFakePw1234) -> harvest cleartext credentials from another account's command history
  T-17 severity: HIGH
  T-17 who:     any user on the system -> alice (and target service credentials)
  T-17 abuse:   chmod 600 /home/alice/.bash_history, purge the line, set HISTCONTROL=ignorespace, and rotate the credential
  T-17 confirm:  namei -l '/home/alice/.bash_history'
  T-17 exploit:  sed -n '2p' '/home/alice/.bash_history'   # prints the cleartext credential from the history line
       see docs/T-17-exposed-credentials.md
```

### Positive — world-readable SSH host key
Assumed: `/etc/ssh/ssh_host_ed25519_key` is `0644 root:root`.
```
[!] /etc/ssh/ssh_host_ed25519_key private SSH host key is readable by any user on the system (0644 root:root)
      severity: HIGH
      effect: copy the private host key to impersonate this server and machine-in-the-middle its SSH clients; it is not a login key and cannot authenticate to this host
      who:    any user on the system -> the server's SSH host identity (not a login)
      abuse:  chmod 600 /etc/ssh/ssh_host_ed25519_key; chown root:root /etc/ssh/ssh_host_ed25519_key   # then regenerate the host key (ssh-keygen -A) and redistribute its public key
      confirm:  namei -l '/etc/ssh/ssh_host_ed25519_key'
```

### Positive — `PermitEmptyPasswords yes`
Assumed: `/etc/ssh/sshd_config` contains `PermitEmptyPasswords yes` and no earlier
setting overrides it.
```
[!] /etc/ssh/sshd_config sets 'PermitEmptyPasswords yes'
      severity: MEDIUM
      effect: permit passwordless SSH login; exploitable only where a login-capable account has an empty password - a hardening weakness, not a confirmed login
      who:    remote or local SSH client -> login to any account that also has an empty password hash (if one exists)
      abuse:  sed -i 's/^[[:space:]]*PermitEmptyPasswords.*/PermitEmptyPasswords no/I' /etc/ssh/sshd_config && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }   # defender fix
      confirm:  grep -nEi '^[[:space:]]*PermitEmptyPasswords[[:space:]]+yes' /etc/ssh/sshd_config
```
If the setting is in a drop-in pulled in by `Include`, the path is that drop-in (e.g.
`/etc/ssh/sshd_config.d/50-local.conf`).

### Positive — secret on a process command line
Assumed: a root process is running `mysql -pR00tLabSecret -hdbhost` and `/proc` is mounted
without `hidepid`.
```
[!] /proc/24112/cmdline exposes MySQL CLI inline password (mysql ... -pR00tLabSecret) on the command line of sleep (PID 24112, owner root), readable by any user on the system
      severity: CRITICAL
      effect: read another account's process arguments with ps or /proc and harvest the cleartext credential
      who:    any user on the system -> root
      abuse:  pass credentials via a file, environment or stdin, not an argv token, and rotate the exposed secret
      confirm:  ps -o user=,args= -p 24112   # the process exposing the secret in argv
      exploit:  tr '\0' ' ' < /proc/24112/cmdline   # prints the cleartext credential from the running process's argv
```
A non-root process owner lowers this to HIGH. With `hidepid=1`/`2` the finding does not
appear, because no other user can read the file.

### Clean
```
[+] T-17 - Exposed credentials in shell history, SSH keys, config stores and process command lines
```
```
false  T-17   Exposed credentials in shell history, SSH keys, config stores and process command lines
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
- The `abuse:` line is the **defender fix** (what to change to close the finding). The
  attacker action — reading or using the exposed secret — is the separate `exploit:` line,
  printed wherever a deterministic one-liner exists (not for the SSH host key, which is a
  server identity, not a login). Every finding also carries a `confirm:` line.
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
- The webroot walk is bounded to depth 6 and the roots above; a credential config deeper
  than that, or outside those roots, is not found. `config.json` is a generic filename —
  it is reported only when a password-keyed value is present and non-placeholder.
- CuteNews detection decodes base64 `cdata/users/lines` tokens and matches a 40/64-hex
  (SHA-1/SHA-256) hash; a CuteNews build that stores its user DB in another encoding is
  not covered.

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
| `TestURLCredentialValues` | `scheme://user:pass@host` passwords vs URLs with no password, `${VAR}`, `%s`, `<password>`, placeholders, ports |
| `TestDotEnvDatabaseURLWithInlinePassword` / `…URLWithoutPasswordQuiet` / `…URLPrivateFileQuiet` | `.env` `DATABASE_URL` inline password reported; no-password URLs and `0600` files quiet |
| `TestSystemdEnvironmentURLWithInlinePassword` | `Environment="DATABASE_URL=postgres://svc:pw@db/app"` reported |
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

`appconfigs_test.go` (web/CMS/app + service + developer configs):

| Test | What it proves |
|------|----------------|
| `TestWpConfigDbPasswordWorldReadable` / `TestWpConfig0600Quiet` / `TestWpConfigPlaceholderQuiet` | world-readable `DB_PASSWORD` → HIGH; `0600` and `password_here` → quiet |
| `TestConfigPhpArrayPassword` / `TestConfigurationPhpJoomla` | PHP `'password' =>` array and Joomla `$password` → reported |
| `TestSettingsPyDjango` / `TestDatabaseYmlRails` / `TestApplicationProperties` / `TestConfigJsonNode` / `TestGitlabRb` | Django / Rails / Spring / Node / gitlab.rb passwords → reported |
| `TestDockerComposeListForm` / `TestDockerComposeMappingForm` / `TestEntrypointShell` / `TestEntrypointVariableRefQuiet` | compose list & mapping forms, `entrypoint.sh` literal → reported; a `$VAR` reference → quiet |
| `TestHtpasswdHashReadable` / `TestBluditUsersPhpHash` / `TestCuteNewsLinesHash` | `.htpasswd`, Bludit, CuteNews hashes → MEDIUM "crackable" |
| `TestServiceZabbix` / `TestServiceAmportal` / `TestServiceAsteriskManager` / `TestServiceZmConf` / `TestServiceConfig0600Quiet` | service configs → HIGH when non-root-readable; `0600` → quiet |
| `TestKnockdNotReported` | `knockd.conf` port sequence → not reported |
| `TestNpmrcAuthToken` / `TestPypirc` / `TestGemCredentials` / `TestMavenSettings` / `TestMavenEncryptedQuiet` / `TestGradleProperties` / `TestBundleConfig` / `TestDevFile0600Quiet` | developer credential files → reported when readable; Maven `{…}` and `0600` → quiet |
| `TestAppConfigForgotPasswordQuiet` / `TestAppConfigForgotPasswordDoesNotShadowRealPassword` / `TestIsPasswordKey` / `TestIsRecognisedAppConfig` | UI/route/policy password keys rejected without shadowing `db_password`; filename/parent gate matrix |
