# T-09 — Writable account databases

ATT&CK: T1098.001. Package: `checks/pkg/authfiles`.

## What it looks for

Four files, declared in the `databases` table in `authfiles.go`, are `stat`ed in this
order (a missing file, or anything that is not a regular file, is skipped by
`t.StatFile`):

| File | Effect reported when writable | Read also matters |
|---|---|---|
| `/etc/passwd` | add or edit accounts, including a second UID 0 user | no |
| `/etc/shadow` | install a known password hash for any account, root included | yes |
| `/etc/group` | add any account to the sudo, root or wheel group | no |
| `/etc/gshadow` | take over group administration through group passwords | yes |

For each file:

1. **Write.** `t.Writable(perm, db.effect)` — the membership- and mount-aware helper,
   with root as the victim. If it fires, the finding gets the table's `writeCmd` as its
   `abuse:` line and the file is not examined further (`continue`).
2. **Read.** Only for the two hash stores (`readMatters`), and only when the write test
   did *not* fire: if the other-read bit is set (`perm.Mode&0o004 != 0`) the check
   reports the hashes as exposed, with `Actor: "any user on the system"` and
   `Gains: "root (after cracking a hash offline)"`.

There is no run-as victim other than root: every write finding is `-> root`, because
these files define who root is.

Findings are reported in table order; there is no sorting and no `probe.Dedupe`
(each path can produce at most one finding).

## Severity

Both finding kinds leave `Sev` unset and carry no capabilities, so
`Finding.Severity()` computes them:

- **Write finding** — `Actor` set, `Gains` = `"root"` → **CRITICAL**.
- **World-readable hash store** — `Actor` set, `Gains` =
  `"root (after cracking a hash offline)"`, which is not the literal string `root`, so
  the "gains root" test fails and the finding is rated **HIGH**. (Deliberate or not,
  that is what the code produces; the `who:` line prints the long gains string.)

## Not reported

| Suppression | Where |
|---|---|
| A missing database, a directory, or a non-regular file | `t.StatFile` |
| Group-write when the group is `root` (its members are already root) | `probe.Writers` (`perm.Group != "root"`) |
| Group-write to an admin group — `sudo`, `wheel`, `admin`, `root` — or to a group with no non-root member (e.g. an empty `shadow` group) | `probe.Target.Writers` → `GroupConfersAccess` / `AdminGroups` |
| A group the check cannot resolve locally (possibly from LDAP/SSSD) is **kept**, not suppressed | `GroupConfersAccess` returns `known=false` |
| Owner-write by `root` itself (root rewriting root's file is not an escalation) | `probe.Writers` (`perm.Owner != "root"`) |
| Any writable mode on a read-only mount | `probe.Target.Writers` (`MountOf(...).ReadOnly()`) |
| The read exposure of a file that is already reported writable | `scan` (`continue` after the write finding) |
| Group-readable hash stores (the normal `0640 root:shadow`) — only the **other** read bit counts | `perm.Mode&0o004` |

## Expected output

### (a1) World-writable `/etc/passwd`

Input — `/etc/passwd` at `0646 root:root`:

```text
[+] T-09 - Writable account databases
[!] /etc/passwd is writable by any user on the system (0646 root:root)
      severity: CRITICAL
      effect: add or edit accounts, including a second UID 0 user
      who:    any user on the system -> root
      abuse:  echo "r00t:$(openssl passwd -1 pw):0:0::/root:/bin/bash" >> /etc/passwd   # then: su r00t (pw)
```

```text
true   T-09   Writable account databases
```

```text
  T-09 /etc/passwd is writable by any user on the system (0646 root:root) -> add or edit accounts, including a second UID 0 user
  T-09 severity: CRITICAL
  T-09 who:     any user on the system -> root
  T-09 abuse:   echo "r00t:$(openssl passwd -1 pw):0:0::/root:/bin/bash" >> /etc/passwd   # then: su r00t (pw)
       see docs/T-09-writable-account-databases.md
```

### (a2) Group-writable `/etc/shadow` (group has a real member)

Input — `/etc/shadow` at `0660 root:shadow`, with account `svc` in group `shadow`:

```text
[+] T-09 - Writable account databases
[!] /etc/shadow is writable by members of group shadow (0660 root:shadow)
      severity: CRITICAL
      effect: install a known password hash for any account, root included
      who:    members of group shadow -> root
      abuse:  sed -i "s#^root:[^:]*#root:$(openssl passwd -6 pw)#" /etc/shadow   # then: su root (pw)
```

```text
true   T-09   Writable account databases
```

```text
  T-09 /etc/shadow is writable by members of group shadow (0660 root:shadow) -> install a known password hash for any account, root included
  T-09 severity: CRITICAL
  T-09 who:     members of group shadow -> root
  T-09 abuse:   sed -i "s#^root:[^:]*#root:$(openssl passwd -6 pw)#" /etc/shadow   # then: su root (pw)
       see docs/T-09-writable-account-databases.md
```

With the same mode but an **empty** `shadow` group, nothing is reported: the group
confers access to nobody.

### (a3) World-readable hash store

Input — `/etc/shadow` at `0644 root:shadow` (not writable):

```text
[+] T-09 - Writable account databases
[!] /etc/shadow is readable by anyone (0644 root:shadow)
      severity: HIGH
      effect: collect every password hash on the host for offline cracking
      who:    any user on the system -> root (after cracking a hash offline)
      abuse:  cp /etc/shadow /tmp/h; john /tmp/h   # or hashcat -m 1800
```

```text
true   T-09   Writable account databases
```

```text
  T-09 /etc/shadow is readable by anyone (0644 root:shadow) -> collect every password hash on the host for offline cracking
  T-09 severity: HIGH
  T-09 who:     any user on the system -> root (after cracking a hash offline)
  T-09 abuse:   cp /etc/shadow /tmp/h; john /tmp/h   # or hashcat -m 1800
       see docs/T-09-writable-account-databases.md
```

The remaining two write findings follow the same shape:
`[!] /etc/group is writable by …` with `effect: add any account to the sudo, root or
wheel group` and `abuse:  sed -i 's/^sudo:.*/&,$(id -un)/' /etc/group   # then log in
again: sudo -i`; `[!] /etc/gshadow …` with `effect: take over group administration
through group passwords` and `abuse:  edit the group admin list, then: newgrp sudo`.
A file **owned** by a non-root account rather than mode-writable renders as
`is owned by <owner>, who can rewrite it (<mode> <owner:group>)` with actor
`its owner <owner>`.

### (b) Clean host

The distribution default (`0644 root:root` passwd/group, `0640 root:shadow`
shadow/gshadow with no unprivileged member of `shadow`) produces only the header, and
`Reason` is `Not exploitable`:

```text
[+] T-09 - Writable account databases
```

```text
false  T-09   Writable account databases
```

### (c) Error / unavailable

**T-09 never returns `probe.Unavailable`.** It only stats files and ignores the error
from `t.StatFile`; an unreadable or missing database is simply skipped. The summary can
only show `error` if the check panics, which the runner renders as:

```text
[error] could not complete: the check panicked: <panic value>
```

```text
error  T-09   Writable account databases
```

## Confirm by hand

```sh
ls -l /etc/passwd /etc/shadow /etc/group /etc/gshadow
stat -c '%n %a %U:%G' /etc/passwd /etc/shadow /etc/group /etc/gshadow
getent group shadow            # does the writing group actually have members?
findmnt -no OPTIONS -T /etc    # a read-only /etc makes the mode moot
```

The check's verdict is reproducible from `ls -l` alone plus the group membership —
there is no content parsing and no version matching.

## Exploit

The command strings the finding prints:

- `/etc/passwd` writable: append a UID 0 line with a hash you know, then `su` to it.
- `/etc/shadow` writable: replace root's hash field with one you generated, then
  `su root`.
- `/etc/group` writable: append your account to the `sudo` line, log in again,
  `sudo -i`.
- `/etc/gshadow` writable: edit the group administrator list, then `newgrp sudo`.
- `/etc/shadow` world-readable: copy the file off the host and crack it offline
  (`john`, or `hashcat -m 1800`).

A configuration-management run (Ansible, Puppet, cloud-init, a backup script) that
copies the file as its last step is the usual reason these bits exist.

## Fix

```sh
chown root:root /etc/passwd /etc/group
chown root:shadow /etc/shadow /etc/gshadow
chmod 644 /etc/passwd /etc/group
chmod 640 /etc/shadow /etc/gshadow
```

Then find out what changed them (`ausearch -f /etc/passwd`, the install or backup
job's own logs) and review who is in `shadow`/`sudo` (`getent group shadow sudo`).

## Known limits

- **Only the other-read bit counts for exposure.** `/etc/shadow` readable through a
  group that has unprivileged members (e.g. `0640 root:devs`) is not reported, even
  though those members can read every hash.
- **No backup copies.** `/etc/passwd-`, `/etc/shadow-`, `/etc/group-`, `/etc/gshadow-`
  and `/etc/shadow.bak` hold the same material and are not inspected.
- **No parent-directory check.** A writable `/etc` lets an attacker replace any of
  these files regardless of their own mode; T-09 does not look at the directory.
- **No content review**: duplicate UID 0 accounts, empty password fields or
  `passwd`-vs-`shadow` mismatches already present on the host are not reported.
- **No SELinux/immutable-flag awareness**: a `chattr +i` file is still reported as
  writable.

## Tests

`authfiles_test.go` (7 test functions). The fixture is a distribution default:
`0644 root:root` passwd/group and `0640 root:shadow` shadow/gshadow.

| Test | What it pins |
|---|---|
| `TestCleanHostPasses` | the default layout reports `Not exploitable` |
| `TestWorldWritablePasswd` | `0646 /etc/passwd` names the audience and the UID 0 effect |
| `TestGroupWritableShadow` | `0660 root:shadow` **with `svc` in the group** is reported |
| `TestWorldReadableShadow` | `0644 /etc/shadow` reports offline cracking, actor and gains |
| `TestRootGroupWriteIgnored` | `0664 root:root /etc/group` is hardening advice, not a finding |
| `TestMissingFilesAreIgnored` | an empty root reports `Not exploitable` |
| `TestDocumentedDatabaseList` | the `databases` table still has 4 entries, each with a path under `/etc/` and an effect — a guard that this document stays in step |
