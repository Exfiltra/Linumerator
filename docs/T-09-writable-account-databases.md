# T-09 — Writable account databases

ATT&CK: T1098.001 / T1003.008. Package: `checks/pkg/authfiles`.

## What it looks for

T-09 inspects account and group database permissions, checks whether backup copies
that contain password hashes are readable, and audits `/etc/passwd` and `/etc/group` contents for unshadowed
hashes, empty passwords, and extra UID 0 accounts.

### 1. Account & hash database permissions

Four live files, declared in the `databases` table in `authfiles.go`, are `stat`ed in
this order (a missing file, or anything that is not a regular file, is skipped by
`t.StatFile`):

| File | Effect reported when writable | Read also matters |
|---|---|---|
| `/etc/passwd` | add or edit accounts, including a second UID 0 user | no |
| `/etc/shadow` | install a known password hash for any account, root included | yes |
| `/etc/group` | add any account to the sudo, root or wheel group | no |
| `/etc/gshadow` | take over group administration through group passwords | yes |

**Backup copies with hashes are checked for read only** (`hashBackups`):
`/etc/shadow-`, `/etc/shadow~`, `/etc/shadow.bak`, `/etc/gshadow-`, `/etc/gshadow~`,
`/etc/master.passwd`. A readable copy leaks the same crackable hashes as the live file
(HIGH). **Write access to a backup is not reported**: Linux never reads these copies
during login, `su` or `sudo`, so changing one gives nothing unless an administrator
later restores it. `/etc/passwd-` and `/etc/group-` hold no hashes and are not checked.
(`/etc/master.passwd` is the BSD hash store; Linux does not read it either.)

### 1a. Shadow-format hash backups OUTSIDE /etc (`shadowbackups.go`)

Administrators leave ad-hoc copies of the hash store under `/var/backups`, `/backup`,
`/backups`, `/root`, `/tmp` and `/var/tmp` (HTB *Sunday*: `/backup/shadow.backup`). These
are **not** matched by name (LESSONS-LEARNED §6 — a `*.bak`/`*backup*` name match has too
many harmless hits). Instead, `scanShadowBackups` walks those directories (depth 2, files
≤ 1 MiB) and reports a file only when its **content** is a shadow database: at least one
line of the form `existing-account:$id$…:` where the second field is a real `crypt()` hash
(`$1$`, `$2[abxy]$`, `$5$`, `$6$`, `$7$`, `$y$`/`$gy$` yescrypt) **and** the line has the
eight colon-separated shadow aging fields (so a two-field `user:$hash` fragment such as a
bcrypt `.htpasswd` line does not match), **and** the account exists in `/etc/passwd` (a
hash for an account not on this host is not "usable as it is"). It is reported only when a
non-root account can reach and read it (same audience/`probe.Reach` logic as the hash
stores: world-readable, a non-admin group with a confirmed unprivileged member, or a
group the local files cannot resolve - an LDAP/SSSD group - which is kept as `gid N`).
Severity HIGH; the gain is **root** when root's hash is in the file, otherwise the named
accounts (after offline cracking). A `/var/backups/shadow.bak` at the stock `0600` is
quiet.

For each file:

1. **Write.** `t.Writable(perm, db.effect)` — the membership- and mount-aware helper,
   with root as the victim. If it fires, the finding gets the table's `writeCmd` as its
   `abuse:` line and the file is not examined further for read exposure (`continue`).
2. **Read** (only for `readMatters: true` hash stores when the write test did *not*
   fire):
   - **World-readable** (`perm.Mode&0o004 != 0`): reports the hashes as exposed to
     `any user on the system` with `Gains: "root (after cracking a hash offline)"`.
   - **Group-readable** (`perm.Mode&0o040 != 0`): when `perm.Group` is a group other
     than `root` and `shadow`, and `t.GroupConfersAccess(perm.Group, "root")` returns
     `!known || confers` - an admin group or a local group with no non-root member is
     excluded, but a group **absent from `/etc/group`** is **kept** (it is typically an
     LDAP/SSSD group whose members cannot be listed locally, so it cannot be proved
     empty) - reports the hashes as exposed to `members of group <group>`, the group
     rendered `gid N` when unresolved, with a `getent group N` hint in the evidence.
     VM-verified 2026-12-31 on AlmaLinux + SSSD: a `0640 root:<LDAP gid>` `/etc/shadow`
     and its backups were read by both an LDAP user and a local user holding the LDAP
     group as a supplementary group. Membership in the dedicated `shadow` group on a
     stock `0640 root:shadow` layout is owned by T-14 (`groupprivesc`) and is not
     duplicated here.

### 2. `/etc/passwd` and `/etc/group` content checks

After checking file permissions, T-09 parses `/etc/passwd` (`scanPasswdContents`) and
`/etc/group` (`scanGroupContents`), skipping blank lines, `#` comments, NIS `+`/`-`
compat lines, and malformed records:

1. **Non-`root` UID 0 account**: any account in `/etc/passwd` with
   `fields[0] != "root"` and numeric `UID == 0`.
2. **Empty password field in `/etc/passwd`**: any account whose 2nd field (`fields[1]`)
   is `""`, which permits passwordless authentication through PAM/`su`/login.
3. **Password hash stored directly in `/etc/passwd`**: when `/etc/passwd` is
   readable by non-root users (normal `0644`), any non-empty 2nd field other than `"x"`
   or a locked/placeholder marker starting with `"!"` or `"*"` (`"*"`, `"!"`, `"!!"`,
   `"*NP*"`, `"!<hash>"`).
4. **Password hash stored directly in `/etc/group`**: when `/etc/group` is
   readable by non-root users (normal `0644`), any 2nd field other than `""`, `"x"`, or
   a marker starting with `"!"` or `"*"`. A crackable group hash lets a local user join
   that group with `newgrp <group>`.

## Severity

- **Writable live database** (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`) — `Sev` unset, `Gains` = `"root"` → **CRITICAL**.
- **World-readable or group-readable hash store** — `Sev` unset, `Gains` =
  `"root (after cracking a hash offline)"` → **HIGH**.
- **Non-`root` UID 0 account** — explicit `Sev`: **HIGH** when login-capable
  and unlocked; **MEDIUM** when the account has a nologin shell (`!CanLogIn()`) or a
  locked password (`!` / `*` in `/etc/passwd` or `/etc/shadow`).
- **Empty password field in `/etc/passwd`** — explicit `Sev`: **CRITICAL** for UID 0,
  **HIGH** for a login-capable non-root user, **LOW** when the account uses a nologin
  shell.
- **Password hash in `/etc/passwd`** — explicit `Sev`: **HIGH** for UID 0,
  **MEDIUM** for non-root accounts.
- **Password hash in `/etc/group`** — explicit `Sev`: **HIGH** for
  `probe.AdminGroups` (`root`, `sudo`, `wheel`, `admin`) and `disk`, `docker`, `lxd`,
  `lxc`, `shadow`; **MEDIUM** for any other group.

## Not reported

| Suppression | Where |
|---|---|
| A missing database/backup, a directory, or a non-regular file | `t.StatFile` |
| Write access to a backup copy (`passwd-`, `group-`, `shadow-`, `gshadow-`, `shadow~`, `gshadow~`, `shadow.bak`, `master.passwd`): never read by login, `su` or `sudo` | not checked (`hashBackups` is read-only) |
| Out-of-/etc file that only *looks* like a backup by name, or holds hashes for accounts not on this host, or is not in shadow (8-field crypt) format, or is `0600`/owner-only | `scanShadowBackups` (content + reachability gate) |
| Stock `0644 root:root` on `/etc/passwd`, `/etc/group` (and their `-` backups) | `readMatters: false`; backups without hashes are not checked |
| Group-write when the group is `root`, an admin group (`sudo`, `wheel`, `admin`), or an empty group | `probe.Target.Writers` → `GroupConfersAccess` / `AdminGroups` |
| Owner-write by `root` itself | `probe.Writers` (`perm.Owner != "root"`) |
| Any writable mode on a read-only mount | `probe.Target.Writers` (`MountOf(...).ReadOnly()`) |
| Read exposure of a file already reported as writable | `scan` (`continue` after the write finding) |
| Stock `0640 root:shadow` hash stores (handled by T-14 when `shadow` has members), `0640` admin groups, or local groups with no non-root member. An **unresolved** (LDAP/SSSD) group is NOT suppressed - it is reported as `gid N`, since it cannot be proved empty | `scan` (`perm.Group != "root" && perm.Group != "shadow"` + `GroupConfersAccess` `!known \|\| confers`) |
| Safe password placeholders in `/etc/passwd` (`x`, `*`, `!`, `!!`, `*NP*`, `!<hash>`) and `/etc/group` (`""`, `x`, `!`, `!!`, `*`) | `isSafePasswdField`, `isSafeGroupPasswdField` |
| NIS compat lines (`+...`, `-...`), comments, and malformed records | `scanPasswdContents`, `scanGroupContents` |

## Expected output

### (a1) World-writable `/etc/passwd`

Input — `/etc/passwd` at `0646 root:root`:

```text
[+] T-09 - Writable account databases
[!] /etc/passwd is writable by any user on the system (0646 root:root)
      severity: CRITICAL
      effect: add or edit accounts, including a second UID 0 user
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /etc/passwd && chmod go-w /etc/passwd (or remove it)
      exploit:  echo "r00t:$(openssl passwd -1 pw):0:0::/root:/bin/bash" >> /etc/passwd   # then: su r00t (pw)
```

### (a2) Group-writable `/etc/shadow` (group has a real member)

Input — `/etc/shadow` at `0660 root:shadow`, with account `svc` in group `shadow`:

```text
[+] T-09 - Writable account databases
[!] /etc/shadow is writable by members of group shadow (0660 root:shadow)
      severity: CRITICAL
      effect: install a known password hash for any account, root included
      who:    members of group shadow -> root
      abuse:  restrict write access: chown root:root /etc/shadow && chmod go-w /etc/shadow (or remove it)
      exploit:  sed -i "s#^root:[^:]*#root:$(openssl passwd -6 pw)#" /etc/shadow   # then: su root (pw)
```

With the same mode but an **empty** `shadow` group, nothing is reported: the group
confers access to nobody.

### (a3) World-readable or group-readable hash store (or backup)

Input — `/etc/shadow.bak` at `0644 root:root` (or `/etc/shadow` at `0640 root:devs`
where `devs` contains `alice`):

```text
[+] T-09 - Writable account databases
[!] /etc/shadow.bak is readable by anyone (0644 root:root)
      severity: HIGH
      effect: collect every password hash on the host for offline cracking
      who:    any user on the system -> root (after cracking a hash offline)
      abuse:  chmod 0600 /etc/shadow.bak && chown root:root /etc/shadow.bak   # portable: RHEL has no shadow group
      confirm:  namei -l '/etc/shadow.bak'
      exploit:  cp /etc/shadow.bak /tmp/h; john /tmp/h   # or hashcat -m 1800
```

### (a4) Dangerous `/etc/passwd` or `/etc/group` entries

Input — extra UID 0 account `r00t` and an unshadowed hash on `legacy`:

```text
[!] /etc/passwd defines non-root account 'r00t' with UID 0
      severity: HIGH
      effect: log in or run processes with UID 0 under a non-root account name (r00t)
      who:    account r00t (or anyone who compromises it) -> root
      abuse:  remove the UID 0 alias 'r00t' (give it a non-zero UID), or justify and document it
      confirm:  awk -F: '$3==0' /etc/passwd   # lists every UID 0 account; 'r00t' should not be there
      exploit:  su - r00t   # any shell as r00t runs with UID 0 (root-equivalent)
[!] /etc/passwd stores a password hash directly in /etc/passwd for account 'legacy'
      severity: MEDIUM
      effect: read password hash for 'legacy' directly from /etc/passwd and crack it offline
      who:    any user on the system -> legacy (after cracking hash offline)
      abuse:  pwconv   # move the hash out of world-readable /etc/passwd into /etc/shadow, then rotate it
      confirm:  awk -F: '$2!="" && $2!="x" && $2!~/^[!*]/' /etc/passwd   # account line carrying an inline password hash
      exploit:  awk -F: '$1=="legacy"' /etc/passwd > /tmp/pw && john /tmp/pw   # crack the hash offline
```

### (b) Clean host

The distribution default (`0644 root:root` passwd/group and their `-` backups,
`0640 root:shadow` shadow/gshadow, `0600 root:root` shadow-/gshadow-, shadowed `x`
fields, and only `root` at UID 0) produces only the header, and `Reason` is
`Not exploitable`:

```text
[+] T-09 - Writable account databases
```

```text
false  T-09   Writable account databases
```

### (c) Error / unavailable

**T-09 never returns `probe.Unavailable`.** Unreadable or missing files are skipped.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.


```sh
stat -c '%n %a %U:%G' /etc/passwd /etc/shadow /etc/group /etc/gshadow \
  /etc/shadow- /etc/shadow~ /etc/shadow.bak \
  /etc/gshadow- /etc/gshadow~ /etc/master.passwd 2>/dev/null   # backups: read access only
awk -F: '$1!="root" && $3==0' /etc/passwd            # extra UID 0 accounts
awk -F: '$2==""' /etc/passwd                         # empty password fields
awk -F: '$2!="x" && $2!="" && $2!~/^[!*]/' /etc/passwd   # hashes in /etc/passwd
awk -F: '$2!="x" && $2!="" && $2!~/^[!*]/' /etc/group    # hashes in /etc/group
findmnt -no OPTIONS -T /etc                          # read-only /etc makes write bits moot
```

## Exploit

- `/etc/passwd` writable: append a UID 0 line with a known hash, then `su` to it.
- `/etc/shadow` writable: replace root's hash field with a generated hash, then `su root`.
- `/etc/group` writable: append your account to `sudo`, log in again, `sudo -i`.
- `/etc/gshadow` writable: edit the group administrator list, then `newgrp sudo`.
- Readable hash store (`/etc/shadow`, `/etc/shadow-`, `/etc/shadow.bak`, `/etc/gshadow-`, `/etc/master.passwd`, or unshadowed hashes in `/etc/passwd` / `/etc/group`): extract the hash and crack offline (`john` / `hashcat`), then `su` or `newgrp`.
- Empty password field in `/etc/passwd`: `su - <account>` authenticates with no password.

## Fix

```sh
chown root:root /etc/passwd /etc/group /etc/passwd- /etc/group- /etc/shadow /etc/gshadow
chmod 0644 /etc/passwd /etc/group
chmod 0600 /etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- /etc/shadow.bak /etc/master.passwd 2>/dev/null
# RHEL / CentOS / AlmaLinux use 0000 root:root; Debian / Ubuntu use 0640 root:shadow (0600 root:root is safe everywhere)
chmod 0600 /etc/shadow /etc/gshadow
rm -f /etc/shadow~ /etc/gshadow~
pwconv    # migrate any inline /etc/passwd hashes into /etc/shadow
grpconv   # migrate any inline /etc/group hashes into /etc/gshadow
```

Investigate any unexpected UID 0 account (`vipw`) or empty password (`passwd -l <user>`).

## Known limits

- **A writable `/etc` itself** is reported by T-18, not here. Parent-directory
  reachability is applied to every file T-09 checks.
- **Empty password fields in `/etc/shadow` are not checked here** (requires root to read
  `/etc/shadow`; T-09 only checks field 2 of `/etc/passwd`).
- **No SELinux/immutable-flag awareness**: a `chattr +i` file is still reported as
  writable.
- **Out-of-/etc shadow backups** are only sought under `/var/backups`, `/backup`,
  `/backups`, `/root`, `/tmp`, `/var/tmp` (depth 2, ≤ 1 MiB). A copy elsewhere, a
  hash scheme not in the recognised crypt set, or a raw unsalted digest (e.g.
  `user:<md5hex>` with no `$id$`) is not matched. Verified on real hosts: Ubuntu's
  stock `/var/backups/shadow.bak` (`0600 root:shadow`) and CentOS's default
  `$y$` yescrypt hashes both behave correctly (the former quiet, the latter matched).

## Tests

`authfiles_test.go` (18 test functions):

| Test | What it pins |
|---|---|
| `TestCleanHostPasses` | default layout (including stock `0644` `passwd-`/`group-` and `0600` `shadow-`/`gshadow-`) reports `Not exploitable` |
| `TestWorldWritablePasswd` | `0646 /etc/passwd` names the audience and the UID 0 effect |
| `TestGroupWritableShadow` | `0660 root:shadow` with `svc` in `shadow` is reported, without double-reporting `0640 root:shadow` on `/etc/gshadow` |
| `TestWorldReadableShadow` | `0644 /etc/shadow` reports offline cracking, actor and gains |
| `TestRootGroupWriteIsIgnored` | `0664 root:root /etc/group` (and unresolved numeric GID on `0640` shadow) is not reported |
| `TestMissingFilesAreIgnored` | an empty root reports `Not exploitable` |
| `TestDocumentedDatabaseList` | `databases` has the 4 live files (each with `effect` and `writeCmd`) and `hashBackups` has 6 read-only entries |
| `TestWorldReadableShadowBackupsReported` | `0644` on `/etc/shadow-`, `/etc/shadow~`, `/etc/shadow.bak`, `/etc/gshadow-`, `/etc/gshadow~`, `/etc/master.passwd` is reported |
| `TestWritableBackupsNotReportedAsWritable` | `0666` `/etc/passwd-` and `/etc/group-` are silent; a `0666` `/etc/shadow-` is reported for read (hash exposure) only, never as writable |
| `TestGroupReadableShadowNonShadowGroupReported` | `0640 root:devs` on `/etc/shadow` (when `devs` has member `alice`) is reported at `HIGH` |
| `TestGroupReadableShadowEmptyOrAdminGroupNotReported` | `0640 root:sudo` and `0640` on an empty group are not reported |
| `TestNonRootUID0AccountReported` | extra interactive UID 0 account `r00t` is reported at `HIGH` |
| `TestLockedNologinUID0AccountRatedMedium` | locked/nologin extra UID 0 account `toor` is reported at `MEDIUM` |
| `TestEmptyPasswordFieldInPasswdReported` | empty password field in `/etc/passwd` is `HIGH` for login-capable user and `LOW` for nologin user |
| `TestEmptyRootPasswordFieldInPasswdRatedCritical` | empty root password field in `/etc/passwd` is `CRITICAL` |
| `TestPasswordHashInPasswdReportedAndPlaceholdersIgnored` | inline hash in `/etc/passwd` is reported (`MEDIUM`) while `x`, `*`, `!`, `!!`, `*NP*`, `!<hash>` are ignored |
| `TestRootHashInPasswdRatedHigh` | inline root password hash in `/etc/passwd` is rated `HIGH` |
| `TestGroupPasswordHashInEtcGroupReported` | inline group hash in `/etc/group` is rated `HIGH` for `sudo` and `MEDIUM` for `devs`, while empty, `x`, `!`, `*` are ignored |

`shadowbackups_test.go` (out-of-/etc hash backups):

| Test | What it pins |
|---|---|
| `TestShadowBackupInBackupDirReadable` | world-readable `/backup/shadow.backup` with an existing account's crypt hash → reported |
| `TestShadowBackupVarBackupsWithRootIsRootGain` | a backup containing root's hash → gains root |
| `TestShadowBackup0600Quiet` | a `0600` shadow backup → quiet |
| `TestShadowBackupUnknownAccountIgnored` | a hash for an account not in `/etc/passwd` → ignored |
| `TestHtpasswdFragmentNotShadow` / `TestBcryptHtpasswdNotShadow` | a two-field `user:$hash` line (incl. bcrypt) → not a shadow backup (8-field gate) |
| `TestNonShadowFileQuiet` | plain-text / non-crypt content → quiet |
