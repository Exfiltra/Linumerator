# T-08 — Writable systemctl service files

ATT&CK: T1543.002. Package: `checks/pkg/systemctlservices`.

## What it looks for

`scan` lists the entries of `/etc/systemd/system`, `/usr/lib/systemd/system` and
`/lib/systemd/system` (in that order, first name wins — so an `/etc` override is
scanned instead of the vendor copy) and handles two suffixes:

**`*.service`** (`unitFindings`):

1. The unit file is read. Drop-ins are collected by `dropIns` the way systemd applies
   them: `<name>.d/*.conf` is read from **every** directory on the drop-in search path
   (`dropInDirs`, highest priority first: `/etc/systemd/system`, `/run/systemd/system`,
   `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`, `/lib/systemd/system`),
   not only the directory the unit was found in. A file name in a higher-priority
   directory masks the same name lower down, and the surviving files are applied in
   file-name order. So `/etc/systemd/system/<unit>.d/override.conf` (what
   `systemctl edit` writes) applies to a vendor unit in `/usr/lib/systemd/system`.
   Each drop-in's text is appended to the unit, so its `User=` or `Exec*` lines count.
2. **Every drop-in file** is checked with `t.WritableFor(perm, "root", "is a systemd
   drop-in for <unit>; rewrite its ExecStart= or User=")`. The victim is `root` because
   whoever writes a drop-in also chooses `User=`.
3. The **victim** is the **last** `User=` assignment in the merged text, as in systemd
   (`^[ \t]*User[ \t]*=[ \t]*([^\s#;]*)`, multi-line). An empty `User=` resets the
   victim to root. The pattern stays on one line, so a bare `User=` never takes its
   value from the next line. A commented `#User=` does not match. No `User=` means root.
   **`DynamicUser=yes`** (last boolean assignment wins, same matching rule) with no
   non-empty `User=` makes the victim the dynamic account systemd allocates, named after
   the unit prefix (`foo.service` and `foo@bar.service` → `foo`; a prefix that is not a
   valid user name — e.g. containing `.` — gets systemd's hashed name, printed as
   `_du<hash>`), shown as `as foo (DynamicUser)` and rated HIGH — but **only when the host systemd is known to be
   >= 232**. systemd 229 (Ubuntu 16.04) logs `Unknown lvalue 'DynamicUser'` and runs the
   unit as uid 0 (verified live), so on an older or undetermined systemd the victim stays
   root. `DynamicUser=yes` together with `User=svc` keeps `svc`.
4. **The unit file itself** is checked with `t.WritableFor(perm, victim, "its ExecStart
   runs as <victim>; rewrite it")` — whoever can edit it decides what runs. If the file
   is not writable, its directory is checked with `t.ReplaceableFor` (see *Writable
   directories* below), effect `defines what runs as <victim>; replace the unit file via
   its writable directory`.
5. **Every executed file**: each `Exec*` directive
   (`ExecStart`, `ExecStartPre`, `ExecStartPost`, `ExecReload`, `ExecStop`,
   `ExecStopPost`) has its key and value taken (`execLines`), and the
   systemd.service(5) prefixes are parsed (`parseExecPrefixes`, any order). Each line
   gets its own run-as account (`lineVictim`):

   | Prefix / setting | Runs as | Needs systemd | Older systemd |
   |---|---|---|---|
   | `-` (ignore failure) | unit victim | any | — |
   | `@` (next word is argv[0]) | unit victim; the argv[0] word is skipped when looking for an interpreter's script | any | — |
   | `+` (full privileges) | **root**, whatever `User=`/`DynamicUser=` say | 231 | line ignored |
   | `!` (no setuid/setgid/setgroups) | **root** | 235 | line ignored |
   | `!!` | unit victim (a no-op on kernels with ambient capabilities, Linux >= 4.3) | 235 | line ignored |
   | `:` (no `$VAR` expansion) | unit victim | 243 | line ignored |
   | `PermissionsStartOnly=yes` | **root** for every `Exec*` line except `ExecStart=` | any | — |

   "Line ignored" is systemd's own behaviour: an older parser logs `Executable path is not
   absolute, ignoring: +/…` and never runs the line (verified on systemd 229 for `+`, `!`,
   `!!` and `:`; on systemd 257 `+`/`!` ran as uid 0 and `!!` as the unit's
   `User=nobody`). With an undetermined systemd version prefixes are honoured, so a `+`
   or `!` line is reported as root rather than dropped.
   `execTargets` then returns the program when it is an absolute path, plus — when the
   program's base name is an interpreter (`sh`, `bash`, `dash`, `zsh`, `ksh`, `python*`,
   `perl`, `ruby`, `node`, `php`, `env`) — the first absolute argument, i.e. the script it
   runs. Paths that name the opening process's own objects (`/dev/stdin`, `/dev/stdout`,
   `/dev/stderr`, `/dev/fd/*`, `/proc/self/*`, `/proc/thread-self/*`) are skipped
   (`scannerRelative`): stat'ing them describes the scanner's file descriptors — live, a
   low-privileged scan resolved `ExecStart=/bin/bash /dev/fd/3` to its own report log and
   printed a CRITICAL "owned by <scanning user>" finding. `/proc/<pid>/…` is not skipped.
   Each target is checked with `t.WritableFor(perm, victim, "is executed by <unit> as
   <victim>")`. If the target is not writable, its directory is checked with
   `t.ReplaceableFor`, effect `it is executed by <unit> as <victim>; replace it via its
   writable directory`.
   **ELF loader paths** (`elfRpathFindings`, `probe.Target.ELFLoaderPaths`): for an ELF
   target, each `DT_RUNPATH` directory (or `DT_RPATH` when there is no `DT_RUNPATH`;
   `$ORIGIN` expanded from the binary's real path) that is writable, or missing under a
   writable ancestor, is reported. A binary with **no `DT_NEEDED`** entries
   (`-nostdlib`, static-pie) loads no library of its own, so its loader path is searched
   only for preloaded libraries. Verified with `LD_DEBUG=libs` on glibc 2.23 and 2.39
   (`/etc/ld.so.preload` swapped in a private mount namespace):
   - a preload named **without a `/`** (`libhook.so`), from `/etc/ld.so.preload` or
     `LD_PRELOAD`, is looked up through the executable's `DT_RUNPATH` or `DT_RPATH`
     (`find library=libvalpre.so … (RUNPATH from file nnrun)`);
   - the dependencies of any preload (e.g. `libc.so.6`) are looked up through the
     executable's `DT_RPATH`, never its `DT_RUNPATH`;
   - a line commented out with `#` (to the end of the line) preloads nothing.

   So a zero-`DT_NEEDED` binary is reported for its `DT_RPATH` when any preload is in
   effect, and for its `DT_RUNPATH` only when a bare-name preload is. Preloads come from
   `/etc/ld.so.preload` and from the unit's own `LD_PRELOAD` (`unitEnv`: `Environment=`
   with quoting, `EnvironmentFile=` with optional `-`, an empty assignment clearing
   earlier ones, file values overriding `Environment=`).
6. **Every drop-in directory** `<dir>/<name>.d` on the drop-in search path that exists
   is checked with `t.CanCreateIn(dir, "root", "is the drop-in directory for <unit>; a
   new .conf here can set ExecStart= and User=")`. A writable one lets someone add a
   new override even when every existing drop-in is read-only.

7. **Python interpreter library-path hijack** (`pythonExecTarget` →
   `probe.Target.PythonHijackFindings`, shared with T-07/T-22). When an `Exec*` line
   runs a Python interpreter on a script — either directly via a `python*` command or
   via an executable absolute path whose `#!` shebang names CPython (directly or via
   `env`, read from the first 256 bytes, skipping `scannerRelative` paths) — the
   interpreter's loadable modules are
   inspected: a writable stdlib module it loads (the script's top-level `import`s plus
   the startup set), a writable `.pth` file in a site directory, and a writable
   `sys.path` directory. The run-as account is the Exec line's `runAs`, so a `User=svc`
   service escalates to `svc`. **Version-gated** exactly as in T-07: stdlib modules
   frozen on CPython 3.11+ (`os`, `site`, `codecs`, …) are not reported, because writing
   their on-disk `.py` is inert (VM-verified on python 3.12); an undetermined
   interpreter version reports nothing. See `checks/probe/interpimports.go`.

**Writable directories** (`probe.Target.ReplaceableFor`, shared with T-07). A file
that is not itself writable is still replaceable when someone other than the victim
can rename it out of its directory and create a new file in its place:

- Non-sticky directory: the writers are resolved with `t.Writers(dir, victim)` — world
  write, group write (membership-aware), or a non-root, non-victim owner — and a
  read-only mount clears it.
- Sticky directory (`1777` and similar): only a non-root, non-victim **owner** of the
  directory can replace another account's file, so that is the only writer reported;
  a root-owned sticky directory such as `/tmp` is not a finding.
- Only the file's own (parent) directory is checked, one level.
- A directory finding is produced only when the file itself was not reported writable,
  so one file never yields both.

`t.CanCreateIn` (drop-in directories) is plain `t.WritableFor` on the directory: the
sticky bit restricts renaming and deleting, not creating, so it is no exception there.

Directory findings print a fix line instead of an abuse line:
`chown root:root <dir>; chmod 755 <dir>   # then systemctl daemon-reload`.

**`*.timer`** (`timerFindings`): the timer file itself is checked with
`t.WritableFor(perm, "root", …)`. systemd activates timers as root and a timer has no
`User=`, so rewriting `Unit=` or `OnCalendar=` runs a unit of the attacker's choosing
as root. The triggered service is covered by the `.service` pass.

Writability is always the membership- and mount-aware `t.WritableFor`. Findings for
the same path with the same evidence — one writable program run by several units, or
two binaries whose RUNPATH resolves to one directory — are merged (`mergeShared`): the
most severe one is kept (so a root unit is never hidden behind a `User=svc` unit that
shares the file) and its effect ends with `; also reached through <unit> as <victim>,
…` naming every other unit. Findings are then sorted by path then evidence and passed
through `probe.Dedupe`.

**systemd version** (`detectSystemd`), read once per scan without starting a process
where possible: systemd >= 231 installs `libsystemd-shared-<version>.so` in
`/usr/lib/systemd`, `/lib/systemd`, `/usr/lib64/systemd`, `/lib64/systemd` or a
multiarch `/usr/lib/<triplet>/systemd` (CentOS Stream 10:
`/usr/lib64/systemd/libsystemd-shared-257-37.el10.so`); the highest version found
wins. Without such a file (systemd < 231, e.g. 229 on Ubuntu 16.04) it falls back to
`systemctl --version`. If neither answers, the version is unknown.

## Severity

No T-08 finding sets `Sev`, and none carries GTFOBins capabilities, so
`Finding.Severity()` computes from the victim: **CRITICAL** when the unit runs as root
(including every `.timer`, every writable drop-in and every writable drop-in
directory finding, every `+`/`!` line, every non-`ExecStart` line under
`PermissionsStartOnly=yes`, and `DynamicUser=yes` on systemd < 232 or an undetermined
version) and **HIGH** when the effective `User=` names another account or the unit
runs as a dynamic user on systemd >= 232.

## Not reported

| Suppression | Where |
|---|---|
| Masked units (symlink to `/dev/null`) and any other non-regular file | `t.StatFile` (`Mode.IsRegular()`) |
| Dangling symlinks and unreadable units — skipped individually, the walk continues | `unitFindings` (`t.Read` error → `nil`) |
| Commented `#User=`/`;`-commented `Exec*` lines | `userLine` anchors on `^[ \t]*User`, `execLines` skips `#`/`;` lines |
| A drop-in masked by a same-named file in a higher-priority directory (neither its content nor its writability is considered) | `dropIns` |
| Drop-in files that do not end in `.conf` | `dropIns` |
| A relative or non-path `ExecStart` value (`ExecStart=true`) | `execTargets` keeps only tokens starting with `/` |
| Arguments and option values of the executed program (only the program and an interpreter's script are stat'ed) | `execTargets` |
| Directory entries in the unit directories are not parsed as units (a `.d` drop-in directory is checked only for writability, step 6) | `entry.IsDir()` |
| A program or unit file in a directory writable only by its victim, root, an admin group or an empty group | `ReplaceableFor` → `t.Writers` |
| A program or unit file in a **sticky** directory owned by root or by the victim (e.g. `/tmp`) | `ReplaceableFor` |
| A directory finding for a file that is already reported writable | `unitFindings` (`else if`) |
| The same unit name found again in a lower-priority directory | `seenUnit` / `seenTimer` |
| Group-write where the group is `root`, the victim's own group, an admin group (`sudo`, `wheel`, `admin`, `root`), or a group with no non-root member | `probe.Target.Writers` / `GroupConfersAccess` |
| Any writable mode on a read-only mount | `probe.Target.Writers` |
| An `Exec*` line whose prefix the host systemd predates (`+` < 231, `!`/`!!` < 235, `:` < 243) — systemd ignores the line | `lineVictim` |
| Scanner-relative targets (`/dev/std*`, `/dev/fd/*`, `/proc/self/*`, `/proc/thread-self/*`) | `scannerRelative` |
| The loader paths of an ELF with no `DT_NEEDED` while no library is preloaded (`/etc/ld.so.preload`, unit `LD_PRELOAD`); its RUNPATH also while every preload is named by path | `probe.Target.ELFLoaderPathsWithPreload` |
| An `Exec*` command cleared by a later empty assignment of the same key (`ExecStart=` in a drop-in), applied in unit-then-drop-in order | `execLines` |
| A stdlib Python module frozen on the host's interpreter version (`os`, `site`, … on CPython 3.11+), or a Python interpreter whose version cannot be determined | `probe.pythonFrozenIn311Plus` + `probe.Target.pythonVersion` (VM-verified on python 3.12) |

## Expected output

### (a1) A root service executes a world-writable program

Input — `/etc/systemd/system/srv.service` (`0644 root:root`) containing
`[Service]` / `ExecStart=/opt/server --port 80`, with `/opt/server` at `0777 root:root`:

```text
[+] T-08 - Writable systemctl service files
[!] /opt/server is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: is executed by srv.service as root
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /opt/server && chmod go-w /opt/server (or remove it)
      exploit:  echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /opt/server   # runs as root on restart
```

```text
true   T-08   Writable systemctl service files
```

```text
  T-08 /opt/server is writable by any user on the system (0777 root:root) -> is executed by srv.service as root
  T-08 severity: CRITICAL
  T-08 who:     any user on the system -> root
  T-08 abuse:   restrict write access: chown root:root /opt/server && chmod go-w /opt/server (or remove it)
  T-08 exploit:   echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /opt/server   # runs as root on restart
       see docs/T-08-writable-systemd-services.md
```

With `User=svc` in the unit the same input reports
`effect: is executed by srv.service as svc`, `who:    any user on the system -> svc`,
`# runs as svc on restart`, and severity **HIGH**.

### (a2) The unit file itself is writable

Input — `/etc/systemd/system/w.service` at `0666 root:root`, no `User=`:

```text
[+] T-08 - Writable systemctl service files
[!] /etc/systemd/system/w.service is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: its ExecStart runs as root; rewrite it
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /etc/systemd/system/w.service && chmod go-w /etc/systemd/system/w.service (or remove it)
      exploit:  u=/etc/systemd/system/w.service; new=$(sed 's#^ExecStart=.*#ExecStart=/bin/sh -c "cp /bin/bash /tmp/rb;chmod +s /tmp/rb"#' "$u"); printf '%s\n' "$new" > "$u"   # in-place rewrite via redirect (needs file write, not dir write); then on restart: /tmp/rb -p
```

```text
true   T-08   Writable systemctl service files
```

```text
  T-08 /etc/systemd/system/w.service is writable by any user on the system (0666 root:root) -> its ExecStart runs as root; rewrite it
  T-08 severity: CRITICAL
  T-08 who:     any user on the system -> root
  T-08 abuse:   restrict write access: chown root:root /etc/systemd/system/w.service && chmod go-w /etc/systemd/system/w.service (or remove it)
  T-08 exploit:   u=/etc/systemd/system/w.service; new=$(sed 's#^ExecStart=.*#ExecStart=/bin/sh -c "cp /bin/bash /tmp/rb;chmod +s /tmp/rb"#' "$u"); printf '%s\n' "$new" > "$u"   # in-place rewrite via redirect (needs file write, not dir write); then on restart: /tmp/rb -p
       see docs/T-08-writable-systemd-services.md
```

### (a3) A writable drop-in

Input — `/etc/systemd/system/x.service` (`0644 root:root`, `ExecStart=/usr/bin/legit`)
and `/etc/systemd/system/x.service.d/o.conf` at `0666 root:root`. The same applies when
`x.service` itself lives in `/usr/lib/systemd/system`:

```text
[+] T-08 - Writable systemctl service files
[!] /etc/systemd/system/x.service.d/o.conf is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: is a systemd drop-in for x.service; rewrite its ExecStart= or User=
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /etc/systemd/system/x.service.d/o.conf && chmod go-w /etc/systemd/system/x.service.d/o.conf (or remove it)
      exploit:  printf '[Service]\nExecStart=\nExecStart=/bin/sh -c "cp /bin/bash /tmp/rb;chmod +s /tmp/rb"\n' >> /etc/systemd/system/x.service.d/o.conf   # drop-in override; runs as the unit's user on restart
```

```text
true   T-08   Writable systemctl service files
```

### (a4) Run-as user set by a drop-in

Input — `/usr/lib/systemd/system/x.service` with `User=svc` and
`ExecStart=/opt/run.sh` (`/opt/run.sh` at `0777 root:root`), plus
`/etc/systemd/system/x.service.d/override.conf` containing `User=bob`. The last
assignment wins, so the finding names `bob`:

```text
[!] /opt/run.sh is writable by any user on the system (0777 root:root)
      severity: HIGH
      effect: is executed by x.service as bob
      who:    any user on the system -> bob
      abuse:  restrict write access: chown root:root /opt/run.sh && chmod go-w /opt/run.sh (or remove it)
      exploit:  echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /opt/run.sh   # runs as bob on restart
```

If the drop-in instead contains a bare `User=`, the victim is `root` and the severity
**CRITICAL**.

### (a5) A root service's program in a writable directory

Input — `/etc/systemd/system/app.service` (`0644 root:root`, no `User=`,
`ExecStart=/opt/app/run.sh`); `/opt/app/run.sh` is `0755 root:root`; `/opt/app` is
`0755 app:app` (owned by the app account):

```text
[+] T-08 - Writable systemctl service files
[!] /opt/app/run.sh sits in directory /opt/app writable by its owner app (0755 app:app)
      severity: CRITICAL
      effect: it is executed by app.service as root; replace it via its writable directory
      who:    its owner app -> root
      abuse:  chown root:root /opt/app; chmod 755 /opt/app   # then systemctl daemon-reload
```

```text
true   T-08   Writable systemctl service files
```

With `/opt/app` at `0777 root:root` the scope reads `writable by any user on the
system (0777 root:root)`. With `User=app` in the unit the same `0755 app:app` directory
is not reported (the only writer is the victim).

A writable drop-in directory, e.g. `/etc/systemd/system/x.service.d` at `0777
root:root`, reports `[!] /etc/systemd/system/x.service.d is writable by any user on the
system (0777 root:root)`, `effect: is the drop-in directory for x.service; a new .conf
here can set ExecStart= and User=`, CRITICAL, with the same fix line for that directory.

### (a6) A writable `.timer`

Input — `/etc/systemd/system/backup.timer` at `0664 root:ops` where group `ops` has a
non-root member:

```text
[+] T-08 - Writable systemctl service files
[!] /etc/systemd/system/backup.timer is writable by members of group ops (0664 root:ops)
      severity: CRITICAL
      effect: is a systemd timer activated as root; rewrite its Unit= or OnCalendar to run a unit you control
      who:    members of group ops -> root
      abuse:  restrict write access: chown root:root /etc/systemd/system/backup.timer && chmod go-w /etc/systemd/system/backup.timer (or remove it)
      exploit:  u=/etc/systemd/system/backup.timer; new=$(sed 's#^Unit=.*#Unit=evil.service#' "$u"); printf '%s\n' "$new" > "$u"   # in-place rewrite via redirect (needs file write, not dir write); point the timer at a .service whose ExecStart you can write (see T-08)
```

```text
true   T-08   Writable systemctl service files
```

```text
  T-08 /etc/systemd/system/backup.timer is writable by members of group ops (0664 root:ops) -> is a systemd timer activated as root; rewrite its Unit= or OnCalendar to run a unit you control
  T-08 severity: CRITICAL
  T-08 who:     members of group ops -> root
  T-08 abuse:   restrict write access: chown root:root /etc/systemd/system/backup.timer && chmod go-w /etc/systemd/system/backup.timer (or remove it)
  T-08 exploit:   u=/etc/systemd/system/backup.timer; new=$(sed 's#^Unit=.*#Unit=evil.service#' "$u"); printf '%s\n' "$new" > "$u"   # in-place rewrite via redirect (needs file write, not dir write); point the timer at a .service whose ExecStart you can write (see T-08)
       see docs/T-08-writable-systemd-services.md
```

A file **owned** by a non-root, non-victim account instead of mode-writable renders the
evidence as `is owned by <owner>, who can rewrite it (<mode> <owner:group>)`, and the
`who:` actor becomes `its owner <owner>`.

### (b) Clean host

```text
[+] T-08 - Writable systemctl service files
```

```text
false  T-08   Writable systemctl service files
```

### (c) Error / unavailable

**T-08 never returns `probe.Unavailable`.** Missing unit directories and unreadable
units are skipped silently, so the status is only ever `true`/`false` unless the check
panics, in which case the runner prints:

```text
[error] could not complete: the check panicked: <panic value>
```

```text
error  T-08   Writable systemctl service files
```

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.


```sh
systemctl cat <unit>                       # unit file plus every drop-in actually used
systemctl show -p FragmentPath -p DropInPaths -p User <unit>
ls -l <fragment path> <drop-in paths>
ls -l $(systemctl show -p ExecStart --value <unit> | sed -n 's/.*path=\([^ ;]*\).*/\1/p')
ls -l /etc/systemd/system/*.timer
```

## Exploit

Writable **executed program/script** — append and wait for a restart:
`echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> <target>`, then
`systemctl restart <unit>` (or reboot) and run `/tmp/rb -p`.

Writable **unit file** — rewrite `ExecStart=` with the read-transform-**redirect**
command the finding prints, not `sed -i`. This matters: the common case is a writable
unit file (e.g. `0666`) in a normal, non-writable directory (`/etc/systemd/system`,
`0755`). `sed -i` writes a temp file **in that directory** and renames it over the
original, so it needs *directory* write and fails with
`sed: couldn't open temporary file …: Permission denied`. The `> "$u"` redirect
truncates the existing inode in place and needs only *file* write — exactly what the
finding reports.

Writable **drop-in** — append a `[Service]` section that clears `ExecStart=` and sets a
new one (the printed `printf … >>` command), or set `User=root`; then
`systemctl daemon-reload` and a restart are needed for it to take effect. The writable `.timer` command rewrites `Unit=` the same way, pointing
the timer at a service whose `ExecStart` the attacker controls.

## Fix

`chown root:root` and `chmod 644` every unit file, drop-in and `.timer`; `chmod 755`
(root-owned) every program or script an `Exec*` line runs, the directories holding
them, and every `<unit>.d` drop-in directory. An application directory owned by the
service account must not hold a program that runs as root. Prefer vendor units in `/usr/lib/systemd/system` with overrides via
`systemctl edit` rather than hand-copied files. After fixing, `systemctl daemon-reload`.

## Known limits

- **Units are listed only from `/etc/systemd/system`, `/usr/lib/systemd/system` and
  `/lib/systemd/system`.** Drop-ins are read from the full search path, but a unit that
  exists only in `/run/systemd/system` or `/usr/local/lib/systemd/system` is not scanned.
- **No template or type-wide drop-ins.** `foo@bar.service` does not also read
  `foo@.service.d/`, and `service.d/` (applies to every service) is not read.
- **Exec resets follow the modelled load order only.** An empty `ExecStart=` (or any
  `Exec*=`) clears earlier commands of that key across the unit and its drop-ins in the
  order `dropIns` applies them; template (`foo@.service.d`) and type-wide drop-ins are not
  read (see above), so a reset there is missed.
- **Only `.service` and `.timer`.** `.socket`, `.path`, `.mount`, `.automount` and
  generator output are not scanned, nor are user units
  (`/etc/systemd/user`, `~/.config/systemd/user`).
- **No line continuations.** An `ExecStart=` split over several lines with trailing
  `\` only has its first line parsed.
- **No `EnvironmentFile=`/specifier expansion** (`%i`, `$VAR`), so a templated or
  variable-driven `ExecStart` target is not resolved; `WorkingDirectory=`,
  `ExecSearchPath=` and relative programs are not followed.
- **One directory level.** Only a file's own parent directory is checked; a writable
  grandparent (e.g. `/opt` for `/opt/app/run.sh`) is not, and neither is a directory
  that would let someone create a missing `<unit>.d`.
- **An unreadable unit directory reads as clean** (`t.Entries` returns nil for both
  "absent" and "permission denied").
- **Loader search order is not simulated.** A writable directory listed after one that
  already holds every needed library is still reported, although ld.so stops at the
  first match for the binary's own `DT_NEEDED` (a transitive dependency may still reach
  it). `LD_LIBRARY_PATH` is not considered; `LD_PRELOAD` from `PassEnvironment=`, the
  manager's own environment or specifier/variable expansion is not resolved.
- **`!!` is treated as a no-op.** On a kernel without ambient capabilities (< 4.3) it
  behaves like `!` (root); T-08 does not check the kernel and reports the unit's account.
- **The hashed dynamic user name is not computed.** An invalid prefix is labelled
  `_du<hash>` instead of systemd's actual `_du<16 hex>` name.
- **Version from the installed files.** After a package upgrade without
  `systemctl daemon-reexec`, PID 1 may still run the older version.

## Tests

`systemctlservices_test.go`:

| Test | What it pins |
|---|---|
| `TestCleanServicesPass` | `0755 root:root` ExecStart target reports nothing |
| `TestExecStartWithArguments` | the program is split from its arguments before stat |
| `TestExecStartDashPrefix` | systemd's `-` prefix is stripped |
| `TestExecStartPreIsChecked` | `ExecStartPre` is an executed directive too |
| `TestInterpreterScriptIsChecked` | `/bin/sh /opt/run.sh` flags the script |
| `TestGroupWritableExecIsReported` | `0775 root:bob` names "group bob" |
| `TestCommentedUserLineDoesNotHideRootService` | `#User=nobody` keeps the victim root |
| `TestUserToUserViaService` | `User=svc` reports `-> svc` |
| `TestWorldWritableUnitFile` | the unit file itself is a finding |
| `TestDanglingSymlinkDoesNotStopTheWalk` | a broken unit symlink does not hide later units |
| `TestDropInOverridesUser` | `*.service.d/override.conf` supplies `User=svc` |
| `TestMaskedServiceIsNotAFinding` | symlink to `/dev/null` is ignored |
| `TestWritableTimerUnitIsCritical` | a `0666` `.timer` is CRITICAL |
| `TestReadOnlyTimerIsClean` | a `0644 root:root` `.timer` passes |
| `TestLastUserLineWins` | unit `User=svc`, drop-in `User=bob` → findings name `bob` |
| `TestUserRegexDoesNotCrossLines` | bare `User=` followed by `ExecStart=` → victim `root` |
| `TestEtcDropInForVendorUnit` | `/etc/…/x.service.d/o.conf` applies to `/usr/lib/…/x.service`; its writable `ExecStart` is reported |
| `TestWritableDropInReported` | a `0666` drop-in is a finding |
| `TestExecTargetInWritableDirReported` | `0755 root:root` target in a `0777` dir → reported, evidence names the dir |
| `TestExecTargetInDirOwnedByAppUserReported` | root service, target dir `0755 app:app` → reported as `its owner app` |
| `TestExecTargetInVictimOwnedDirNotReported` | `User=app`, dir `0755 app:app` → clean |
| `TestExecTargetInStickyRootDirNotReported` | target in a `1777 root:root` dir → clean |
| `TestWritableFileSuppressesDirFinding` | file and dir both writable → one finding (the file) |
| `TestWritableDropInDirReported` | `<unit>.d` at `0777` with a `0644` conf → reported |
| `TestExecStartELFWithWritableOriginRunpathIsCritical` and the other `*Rpath*`/`*Runpath*`/`TestOriginExpandsFromSymlinkTarget` tests | ELF loader paths (the test ELF carries `DT_NEEDED libc.so.6`) |
| `TestZeroNeededRunpathNotReported` | RUNPATH, no `DT_NEEDED`, writable dir → clean |
| `TestZeroNeededRpathWithoutPreloadNotReported` / `…WithCommentOnlyPreloadNotReported` | RPATH, no `DT_NEEDED`, no (effective) `/etc/ld.so.preload` → clean |
| `TestZeroNeededRpathWithPreloadReported` | RPATH, no `DT_NEEDED`, `/etc/ld.so.preload` names a library → CRITICAL |
| `TestPreloadCommentToEndOfLineIgnored` | `# /usr/lib/libhook.so  (disabled)` preloads nothing |
| `TestBareNamePreloadFileUsesRunpath` / `TestPathPreloadFileDoesNotUseRunpath` | RUNPATH reported for a bare-name preload, not for a path preload |
| `TestUnitEnvironmentBareLDPreloadUsesRunpath` / `TestUnitEnvironmentFileLDPreloadUsesRpath` / `TestUnitEnvironmentResetClearsLDPreload` | unit `Environment=`/`EnvironmentFile=` `LD_PRELOAD`, and its reset |
| `TestExecStartResetInDropIn` / `TestExecResetClearsOnlyItsKey` / `TestExecResetFollowsDropInOrder` | empty `Exec*=` clears earlier commands of that key only, in drop-in file-name order, and a masked drop-in's reset does not apply |
| `TestDynamicUserInvalidPrefixGetsGenericLabel` | `val.c.service` → `_du<hash>` |
| `TestDynamicUserIsUnprivilegedOnModernSystemd` | `DynamicUser=yes`, systemd 256 → `-> dyn`, HIGH |
| `TestDynamicUserIsRootOnOldSystemd` / `…WhenVersionUnknown` | systemd 229 (via `systemctl --version`) or no version → root, CRITICAL |
| `TestDynamicUserTemplateNameAndDropInReset` | `worker@.service` → `worker`; drop-in `DynamicUser=no` → root |
| `TestDynamicUserWithUserKeepsUser` | `DynamicUser=yes` + `User=svc` → `svc` |
| `TestPlusPrefixRunsAsRoot` / `TestPlusPrefixOverridesDynamicUser` | `+` → root despite `User=`/`DynamicUser=` |
| `TestPlusPrefixIgnoredOnOldSystemd` | `+` line on systemd 229 → not reported |
| `TestBangPrefixesAndColon` | `!` → root, `!!` → `User=`; `!` and `:` ignored on systemd 229 |
| `TestPermissionsStartOnlyRunsPreAsRoot` | `ExecStartPre` → root, `ExecStart` → `User=` |
| `TestAtPrefixSkipsArgv0` | `@/bin/sh /bin/sh /opt/job.sh` checks `/opt/job.sh` |
| `TestScannerRelativeTargetsIgnored` | `/dev/fd/3`, `/dev/stdin`, `/proc/self/…` targets → clean |
| `TestSharedWritablePathKeepsRootVictimAndNamesAllUnits` | one finding, CRITICAL, other units named |
| `TestSharedRunpathDirNamesBothUnits` | a RUNPATH dir reached from two units names both |
| `TestServicePythonWritableStdlibModule` | a python `ExecStart` + writable stdlib module → reported |
| `TestServicePythonUserEscalation` | `User=svc` python service → escalation to `svc` |
| `TestServicePythonFrozenModuleQuietOn312` | writable frozen `os.py` on python 3.12 → clean |
| `TestServicePythonDirectShebangPy27` | `ExecStart=/opt/app/job.py` (`#!/usr/bin/python2.7`) → writable `ftplib.py` reported |
| `TestServicePythonEnvShebangPy3AndFrozenQuiet` | `ExecStart=/opt/app/job.py` (`#!/usr/bin/env python3`) → writable `ftplib.py` reported, frozen `os.py` quiet |
| `TestServiceNonPythonShebangQuiet` | `ExecStart=/opt/app/run.sh` (`#!/bin/sh`) → no python findings |
