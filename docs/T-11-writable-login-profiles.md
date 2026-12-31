# T-11 — Writable login and boot profiles

ATT&CK: T1546.004. Package: `checks/pkg/loginprofiles`.

## What it looks for

Files that a shell, PAM or init runs for *other people* — every login shell, every
interactive session, every boot. A normal account that can write one of them runs
commands as the next user to log in, which on these paths is routinely root.

**Single files** (`files` in `loginprofiles.go`):

| Path | Effect string | Needs the execute bit |
|---|---|---|
| `/etc/profile` | is sourced by every bash login shell | no |
| `/etc/bash.bashrc` | is sourced by every interactive bash shell | no |
| `/etc/bashrc` | is sourced by every interactive bash shell (RHEL family) | no |
| `/etc/zsh/zshrc` | is sourced by every interactive zsh shell | no |
| `/etc/zsh/zprofile` | is sourced by every zsh login shell | no |
| `/etc/environment` | is read by pam_env and exported into every session | no |
| `/etc/rc.local` | is executed as root at the end of boot | yes |
| `/etc/init.d/rc.local` | is executed as root at the end of boot | yes |

**Snippet directories** (`snippetDirs`) — the directory itself is checked first, then
every snippet in it:

| Directory | Snippets picked up | Effect string | Needs the execute bit |
|---|---|---|---|
| `/etc/profile.d` | names ending `.sh` | is sourced by /etc/profile at every login | no |
| `/etc/environment.d` | names ending `.conf` | is read by systemd and pam_env for every session | no |
| `/etc/update-motd.d` | any name **without a dot** (run-parts rule) | is executed as root by pam_motd during login | yes |

For a file: `t.StatFile` (regular files only), then `runs()` — a file that must be
executable is skipped unless some execute bit is set (`Mode&0o111 != 0`) — then
`t.Writable(perm, "append a command to a file that "+effect)`.

For a directory: `t.Stat` + `IsDir`, then
`t.Writable(perm, "add a new snippet that "+effect)`; the suggested new snippet name
comes from `snippetName` (`zz-evil.sh`, `zz-evil.conf`, or `zzevil` for the
run-parts directory, which would skip a dotted name).

Every victim is root (`t.Writable`), because these files are read by root sessions and
the boot/motd paths run as root outright. Findings are sorted by path; there is no
`probe.Dedupe`.

## Severity

No finding sets `Sev` and none carries capabilities, so `Finding.Severity()` computes:
`Actor` is set and `Gains` is `root` → **every T-11 finding is CRITICAL**.

## Not reported

| Suppression | Where |
|---|---|
| Any path that is absent or not a regular file | `t.StatFile` |
| `rc.local`, `init.d/rc.local` and `update-motd.d/*` **without any execute bit** — nothing ever starts them | `runs()` |
| Files in a snippet directory whose name does not match the directory's suffix (`*.sh`, `*.conf`) | `dirFindings` |
| Any dotted name in `/etc/update-motd.d` (e.g. an executable `README.txt`), which run-parts never executes | `dirFindings` (`dir.runParts && strings.Contains(name, ".")`) |
| Sub-directories inside a snippet directory | `entry.IsDir()` |
| Group-write where the group is `root`, an admin group (`sudo`, `wheel`, `admin`, `root`), or a group with no non-root member | `probe.Target.Writers` → `GroupConfersAccess` |
| Owner-write by root | `probe.Writers` |
| Any writable mode on a read-only mount | `probe.Target.Writers` |

## Expected output

### (a1) A group-writable `profile.d` snippet

Input — `/etc/profile.d/ops.sh` at `0664 root:ops`, with account `ops` in group `ops`:

```text
[+] T-11 - Writable login and boot profiles
[!] /etc/profile.d/ops.sh is writable by members of group ops (0664 root:ops)
      severity: CRITICAL
      effect: append a command to a file that is sourced by /etc/profile at every login
      who:    members of group ops -> root
      abuse:  restrict write access: chown root:root /etc/profile.d/ops.sh && chmod go-w /etc/profile.d/ops.sh (or remove it)
      exploit:  echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /etc/profile.d/ops.sh   # then: /tmp/rb -p
```

```text
true   T-11   Writable login and boot profiles
```

```text
  T-11 /etc/profile.d/ops.sh is writable by members of group ops (0664 root:ops) -> append a command to a file that is sourced by /etc/profile at every login
  T-11 severity: CRITICAL
  T-11 who:     members of group ops -> root
  T-11 abuse:   restrict write access: chown root:root /etc/profile.d/ops.sh && chmod go-w /etc/profile.d/ops.sh (or remove it)
  T-11 exploit:   echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /etc/profile.d/ops.sh   # then: /tmp/rb -p
       see docs/T-11-writable-login-profiles.md
```

### (a2) A world-writable snippet directory

Input — `/etc/profile.d` at `0777 root:root`:

```text
[+] T-11 - Writable login and boot profiles
[!] /etc/profile.d is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: add a new snippet that is sourced by /etc/profile at every login
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /etc/profile.d && chmod go-w /etc/profile.d (or remove it)
      exploit:  echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' > /etc/profile.d/zz-evil.sh   # then: /tmp/rb -p
```

```text
true   T-11   Writable login and boot profiles
```

```text
  T-11 /etc/profile.d is writable by any user on the system (0777 root:root) -> add a new snippet that is sourced by /etc/profile at every login
  T-11 severity: CRITICAL
  T-11 who:     any user on the system -> root
  T-11 abuse:   restrict write access: chown root:root /etc/profile.d && chmod go-w /etc/profile.d (or remove it)
  T-11 exploit:   echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' > /etc/profile.d/zz-evil.sh   # then: /tmp/rb -p
       see docs/T-11-writable-login-profiles.md
```

(For `/etc/environment.d` the suggested name is `zz-evil.conf`; for
`/etc/update-motd.d` it is `zzevil`, with no dot, because run-parts would skip one.)

### (a3) An executable, group-writable boot script

Input — `/etc/rc.local` at `0775 root:ops` (group `ops` has a member):

```text
[+] T-11 - Writable login and boot profiles
[!] /etc/rc.local is writable by members of group ops (0775 root:ops)
      severity: CRITICAL
      effect: append a command to a file that is executed as root at the end of boot
      who:    members of group ops -> root
      abuse:  restrict write access: chown root:root /etc/rc.local && chmod go-w /etc/rc.local (or remove it)
      exploit:  echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /etc/rc.local   # then: /tmp/rb -p
```

```text
true   T-11   Writable login and boot profiles
```

```text
  T-11 /etc/rc.local is writable by members of group ops (0775 root:ops) -> append a command to a file that is executed as root at the end of boot
  T-11 severity: CRITICAL
  T-11 who:     members of group ops -> root
  T-11 abuse:   restrict write access: chown root:root /etc/rc.local && chmod go-w /etc/rc.local (or remove it)
  T-11 exploit:   echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /etc/rc.local   # then: /tmp/rb -p
       see docs/T-11-writable-login-profiles.md
```

A writable `/etc/update-motd.d/99-evil` reads the same way with
`effect: append a command to a file that is executed as root by pam_motd during login`.
A path **owned** by a non-root account rather than mode-writable renders as
`is owned by <owner>, who can rewrite it (<mode> <owner:group>)`, with actor
`its owner <owner>`.

### (b) Clean host

Stock Debian/Kali layout — every profile and snippet `root:root`, `0644`/`0755`:

```text
[+] T-11 - Writable login and boot profiles
```

```text
false  T-11   Writable login and boot profiles
```

### (c) Error / unavailable

**T-11 never returns `probe.Unavailable`.** Missing paths and stat errors are skipped,
and `t.Entries` returns nil for an unreadable directory. `error` appears only if the
check panics:

```text
[error] could not complete: the check panicked: <panic value>
```

```text
error  T-11   Writable login and boot profiles
```

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.


```sh
ls -l /etc/profile /etc/bash.bashrc /etc/bashrc /etc/zsh/zshrc /etc/zsh/zprofile \
      /etc/environment /etc/rc.local /etc/init.d/rc.local 2>/dev/null
ls -ld /etc/profile.d /etc/environment.d /etc/update-motd.d
ls -l  /etc/profile.d/*.sh /etc/environment.d/*.conf /etc/update-motd.d/* 2>/dev/null
getent group <group named in the finding>     # does it have unprivileged members?
```

## Exploit

The command strings the finding prints:

- writable profile/snippet/boot script:
  `echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> <path>`, then wait for the next
  login (`su -`, ssh, `bash -l`) or reboot, and run `/tmp/rb -p`.
- writable snippet directory: the same command with `>` into a new file
  (`/etc/profile.d/zz-evil.sh`, `/etc/environment.d/zz-evil.conf`,
  `/etc/update-motd.d/zzevil`).

The common real-world cause is a configuration-management play that copies
`/etc/profile.d/company.sh` with the deployer's umask, leaving `0664 root:deploy`.

## Fix

```sh
chown root:root /etc/profile /etc/bash.bashrc /etc/environment /etc/rc.local
chmod 644 /etc/profile /etc/bash.bashrc /etc/environment
chmod 755 /etc/rc.local
chown root:root /etc/profile.d /etc/environment.d /etc/update-motd.d
chmod 755 /etc/profile.d /etc/environment.d /etc/update-motd.d
find /etc/profile.d /etc/environment.d -type f -exec chown root:root {} + -exec chmod 644 {} +
chown root:root /etc/update-motd.d/*; chmod 755 /etc/update-motd.d/*
```

If a package (a theme, a shell-completion installer, an EDR agent) ships the snippet
in that state, fix the mode after install and pin it with a file-integrity rule — the
next upgrade will undo it.

## Known limits

- **The `/etc/environment` exploit line does not fit the file.** `pam_env` parses
  `KEY=value` lines; it does not execute them. The reported command (`echo 'cp
  /bin/bash …' >> /etc/environment`) will not run anything — the real abuse of a
  writable `/etc/environment` (or `environment.d/*.conf`) is setting `LD_PRELOAD`,
  `PATH` or `BASH_ENV` for every session. The *finding* is correct; the suggested
  exploit command is not.
- **Fixed path list.** `/etc/zshenv`, `/etc/csh.cshrc`, `/etc/bash_completion.d`,
  `/etc/X11/Xsession.d`, `/etc/skel`, `/usr/lib/update-motd.d`, `/etc/motd.d`,
  `/etc/profile.d` equivalents on other shells, and per-user dotfiles
  (`~/.bashrc`, `~/.profile`) are not inspected.
- **Only "add a snippet" is modelled for directories.** A writable directory also lets
  an attacker replace or delete an existing root-owned snippet (T-07's
  `dirReplaceable` reasoning), and that route — including the sticky-bit exception —
  is not evaluated here. Likewise a writable `/etc/zsh` or `/etc/init.d` is never
  reported for the single files it holds.
- **The run-parts dot rule is hard-coded to the Debian form** for
  `/etc/update-motd.d`, with no `/etc/debian_version` switch like T-07's.
- **Symlinked snippets report the link path with the target's mode** (`t.StatFile`
  follows symlinks), and a writable symlink *target* outside the scanned directories
  is attributed to the snippet path.
- **No content review**: an existing snippet that already sources an attacker-writable
  file is not followed.

## Tests

`loginprofiles_test.go` (10 test functions). The fixture is a stock Debian/Kali login
layout, everything `root:root`.

| Test | What it pins |
|---|---|
| `TestCleanProfilesPass` | the stock layout reports nothing |
| `TestGroupWritableSnippet` | `0664 root:ops` snippet names the path, "group ops" and the sourcing effect |
| `TestWorldWritableProfileDirectory` | `0777 /etc/profile.d` reports the "add a new snippet" finding |
| `TestBootScriptNeedsExecuteBit` | a `0666` but non-executable `/etc/rc.local` is not a finding |
| `TestExecutableBootScriptIsReported` | `0775 root:ops /etc/rc.local` is reported with the boot effect |
| `TestMotdScriptPermissions` | a `0764 root:ops` motd script is reported, naming `pam_motd` |
| `TestRootRootGroupWriteIgnored` | `0664 root:root /etc/profile` is hardening advice only |
| `TestMissingArtifactsAreSkipped` | a root with only a clean `/etc/profile` is quiet |
| `TestDottedMotdFileIsSkipped` | an executable, writable `README.txt` in `update-motd.d` is never run, so not reported |
| `TestMotdSnippetWithoutDotIsReported` | `99-evil` (no dot) is reported |
