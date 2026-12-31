# T-15 — Writable directories on the command search path

ATT&CK: T1574.007. Package: `checks/pkg/pathdirs`. Covers the fixed search-path
directories and the PATH values defined in `/etc`.

## What it looks for

**Input.** A fixed list of directories, in this order: `/usr/local/sbin`,
`/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` (`searchPath`).
Each is `stat`ed, following symlinks. A missing path, or a path that is not a
directory, is skipped.

Each directory is judged with `t.Writable(perm, effect)`, which means victim
`root`, using the mount- and membership-aware writer rules in `probe`. A
directory is reported when someone other than root can write it:

| Writer | Evidence / actor |
|---|---|
| world write bit | `is writable by any user on the system (…)`; actor `any user on the system` |
| group write bit, group confers access | `is writable by members of group <g> (…)`; actor `members of group <g>` |
| both of the above | `is writable by group <g> and any other user (…)` |
| non-root owner (any mode) | `is owned by <user>, who can rewrite it (…)`; actor `its owner <user>` |

The sticky bit does not clear a finding. It stops users deleting other users'
files, not creating new ones, so a new command name can still be planted.

Every finding:

- gains `root`;
- carries the effect
  `plant or replace a binary that a root cron job, service or admin shell then runs -> run any command as root`;
- carries one `command` capability:
  `cp /tmp/payload <dir>/<name-root-runs>   # executed as root when a root process invokes <name-root-runs>`.
  The `<name-root-runs>` placeholder is literal text printed by the scanner.

### PATH values defined in `/etc`

After the fixed list, T-15 extracts every PATH value configured in these
sources (`etcPathDefs`):

| Source | What is parsed |
|---|---|
| `/etc/environment` | `PATH=` lines |
| `/etc/profile`, `/etc/profile.d/*.sh`, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/zsh/zshenv`, `/etc/zshenv` | shell `PATH=`/`export PATH=` assignments, including inside `if`/`case`/`&&` clauses; function bodies, quoted strings and comments are ignored |
| `/etc/login.defs` | `ENV_PATH`, `ENV_SUPATH` |
| `/etc/sudoers`, `/etc/sudoers.d/*` (sudo's file-name rules) | `Defaults secure_path=` |
| `/etc/crontab`, `/etc/cron.d/*` (T-07's file-name rules) | `PATH=` lines |
| `/etc/systemd/system.conf`, `/etc/systemd/system.conf.d/*.conf` | `PATH=` inside `DefaultEnvironment=` |

Shell expansions are handled conservatively: `${PATH:+$PATH:}` style defaults
are unwrapped, and segments that start with `$`, `~` or a backtick (`$PATH`,
`$HOME/bin`) are skipped rather than guessed.

Each segment produces:

| Segment | Finding (path = the defining file) |
|---|---|
| `.` | `defines PATH containing '.' (current working directory)` |
| empty (`::`, leading or trailing `:`) | `defines PATH with an empty ':' entry (searches current working directory)` |
| relative (`bin`, `tmp`) | `defines PATH containing relative entry "bin"` |
| absolute directory that someone other than root can write | the fixed-list finding for that directory, with ` (on PATH in <file>)` appended |

A directory already reported (from the fixed list or an earlier file) is
reported once.

Findings are sorted by path.

## Severity

Computed, not explicit. The finding carries a `command` capability (exec class)
and gains root, so it is always **CRITICAL**.

The `.`/empty/relative findings carry the actor
`any user who owns or can write a directory where root runs a command` and a
`command` capability, so they are also **CRITICAL**.

## Not reported

All of these come from `Target.Writers` in `probe/probe.go`:

- **Read-only mount.** The directory's mount is `ro` (`probe.go:248`).
- **Group write by group `root`** (`probe.go:251`).
- **Group write by an admin group** (`sudo`, `wheel`, `admin`): its members are
  already root (`GroupConfersAccess`).
- **Group write by a group with no non-root member.** Members are counted from
  the explicit `/etc/group` list plus any account whose primary GID is the
  group's. A group missing from the local `/etc/group` (it may come from
  LDAP/SSSD) is **kept** and reported.
- **Owner `root`, or an owner whose name cannot be resolved.** An owner UID
  missing from `/etc/passwd` is not treated as a writer.
- **Missing path, or a non-directory at a search-path name**.
- **PATH segments that are shell expansions** (`$PATH`, `${X}/bin`, `~/bin`,
  `` `cmd` ``) and absolute paths containing `$`.
- **Files the consumer ignores:** sudoers drop-ins with `.` or `~` in the
  name, cron.d names cron skips, `profile.d` files not ending in `.sh`,
  `system.conf.d` files not ending in `.conf`, commented lines, non-`PATH`
  variables (for example `MANPATH`).

## Expected output

### Positive

Assumed host state:

- `/` is `ext4 rw,relatime`.
- `/usr/local/bin` is `0777 root:root`.
- The other search-path directories are `0755 root:root`.
- `/bin` and `/sbin` are either real `0755` directories or symlinks to `0755`
  directories.

Run block:

```text

[+] T-15 - Writable directories on the command search path
[!] /usr/local/bin is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: plant or replace a binary that a root cron job, service or admin shell then runs -> run any command as root
      who:    any user on the system -> root
      gains:  run any command (as root)
        run any command:  cp /tmp/payload /usr/local/bin/<name-root-runs>   # executed as root when a root process invokes <name-root-runs>
```

Summary line:

```text
true   T-15   Writable directories on the command search path
```

Confirmed findings:

```text
Confirmed findings:
  T-15 /usr/local/bin is writable by any user on the system (0777 root:root) -> plant or replace a binary that a root cron job, service or admin shell then runs -> run any command as root
  T-15 severity: CRITICAL
  T-15 who:     any user on the system -> root
  T-15 gains:  run any command (as root)
  T-15 run any command:  cp /tmp/payload /usr/local/bin/<name-root-runs>   # executed as root when a root process invokes <name-root-runs>
       see docs/T-15-writable-path-dirs.md
```

### Positive: PATH defined in `/etc`

Assumed state: `/etc/cron.d/custom-job` defines `PATH=.:/usr/bin:/bin` and
`/etc/profile.d/custom-path.sh` appends `/opt/custom/bin` (`0777`):

```text
[+] T-15 - Writable directories on the command search path
[!] /etc/cron.d/custom-job defines PATH containing '.' (current working directory)
      severity: CRITICAL
      effect: place a trojan binary in a working directory (such as /tmp) and have root execute it when invoking a command
      who:    any user who owns or can write a directory where root runs a command -> root
      gains:  run any command (as root)
        run any command:  printf '#!/bin/sh\nid\n' > /tmp/<cmd> && chmod +x /tmp/<cmd>   # executed as root if root runs <cmd> while in /tmp (fix: remove '.' / relative entries from /etc/cron.d/custom-job)
[!] /opt/custom/bin is writable by any user on the system (0777 root:root) (on PATH in /etc/profile.d/custom-path.sh)
      severity: CRITICAL
      effect: plant or replace a binary that a root cron job, service or admin shell then runs -> run any command as root
      who:    any user on the system -> root
      gains:  run any command (as root)
        run any command:  cp /tmp/payload /opt/custom/bin/<name-root-runs>   # executed as root when a root process invokes <name-root-runs>
```

Stock `/etc` PATH definitions on standard Linux distributions are clean.

### Other evidence forms

The rest of each block is identical to the positive example.

- **Sticky world-writable.** `/usr/local/bin` is `1777 root:root`:
  `[!] /usr/local/bin is writable by any user on the system (1777 root:root)`
- **Group-writable.** `/usr/local/bin` is `0775 root:devs`, and `devs` has a
  non-root member such as `svc`:

  ```text
  [!] /usr/local/bin is writable by members of group devs (0775 root:devs)
        ...
        who:    members of group devs -> root
  ```

- **Non-root owner.** `/usr/local/bin` is `0755 svc:root`:

  ```text
  [!] /usr/local/bin is owned by svc, who can rewrite it (0755 svc:root)
        ...
        who:    its owner svc -> root
  ```

- **Merged-`/usr`.** On a merged-`/usr` host (`/bin -> usr/bin`), a writable
  `/usr/bin` produces **two** findings, `/bin` and `/usr/bin`, because `stat`
  follows the symlink and de-duplication is keyed on the requested path. The
  same applies to `/sbin` and `/usr/sbin`.

### Clean

```text

[+] T-15 - Writable directories on the command search path
```

```text
false  T-15   Writable directories on the command search path
```

### Error

T-15 never returns `probe.Unavailable`. Missing directories are skipped, and an
unreadable `/proc/mounts` just disables the read-only gate. `error` appears only
on a panic: `[error] could not complete: the check panicked: <panic value>`.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.


```sh
ls -ldL /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin   # group/world write, or a non-root owner
findmnt -T /usr/local/bin -o TARGET,OPTIONS                            # ro?  -> not reported
getent group <group>; awk -F: -v g=$(getent group <group> | cut -d: -f3) '$4==g{print $1}' /etc/passwd   # real members?
```

## Exploit

```
cp /tmp/payload /usr/local/bin/<name-root-runs>   # e.g. a name a root cron/service calls
# executed as root the next time that name is invoked on $PATH
```

## Fix

Restore `0755 root:root` on every search-path directory
(`chown root:root <dir>; chmod 755 <dir>`). Never put a world- or group-writable
directory on root's `PATH`.

## Known limits

- **Static parsing only.** PATH values are read from the configuration
  files, not from running processes. A PATH built by a script outside the
  listed sources, or by a variable expansion, is not evaluated.
- **Audience of a PATH value is not resolved.** A `.` or writable directory in
  a PATH used only by non-root logins (for example the `else` branch of
  `/etc/profile`) is still reported as root-impacting.
- **Parent directories are not checked.** For example, a writable `/usr` lets
  an attacker rename `/usr/bin`.
- **Reachability is not checked.** The check does not confirm that any root
  process actually runs a bare command name. Every writable search-path
  directory is reported as CRITICAL.
- **Duplicates on merged-`/usr`** (see above).
- **Effect wording.** The effect says "or replace". In a sticky directory an
  attacker cannot replace root's existing binaries, only add new names.

## Tests

`pathdirs_test.go`:

- `TestNoPathDirsIsClear`: an empty sandbox (no search-path dirs) is clear.
- `TestStandardPermsAreClear`: root-owned `0755` dirs are clear.
- `TestWorldWritablePathDirIsCritical`: `0777` `/usr/local/bin` is CRITICAL, `-> root`, "run any command".
- `TestStickyWorldWritablePathDirStillReported`: `1777` is still reported.
- `TestGroupWritableByNonRootGroupReported`: `0775 root:devs` with member `svc` is reported naming `devs`.
- `TestOwnedByNonRootReported`: `0755` owned by `svc` is reported naming `svc`.
- `TestFileInsteadOfDirIgnored`: a regular `0777` file at `/usr/local/bin` is ignored.
- `TestEtcPathSourcesTable`: 20 sub-cases over every `/etc` source; stock
  Debian/RHEL content clean, `.`/empty/relative entries reported against the
  defining file.
- `TestEtcIgnoredFileNamesNotParsed`: sudoers `.bak`/`~`, non-`.sh` profile.d files ignored.
- `TestWritableDirOnEtcPathReported`: `0777` directory on `secure_path` is CRITICAL with `(on PATH in /etc/sudoers)`.
- `TestEtcPathDirAlreadyInSearchPathReportedOnce`: no duplicate for a fixed-list directory repeated in `/etc/environment`.

Live-host harness: `tools/selftest/fulltest.sh` (T-15 block makes
`/usr/local/sbin` world-writable).
