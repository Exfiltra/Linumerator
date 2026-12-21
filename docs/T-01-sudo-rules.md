# T-01 — Sudo rules that allow privilege escalation

ATT&CK: T1548.003. Package: `checks/pkg/sudorules` (`parse.go`, `analyze.go`; entry point `sudorules.Check` -> `scanSudo`).

## What it looks for

Sudo rules that let a non-root account run a command that escalates, either to root or
to another ordinary user named in the run-as list.

**Inputs** (`Parse`, parse.go):

- `/etc/sudoers` and every regular file in `/etc/sudoers.d`, except the names sudo
  itself ignores: anything containing a `.` or ending in `~` (`ignored`). A missing
  `/etc/sudoers.d` is fine.
- If `/etc/sudoers` itself cannot be read (the normal case for an unprivileged user,
  since it is `0440 root:root`), the check runs `sudo -n -l`, **even when some
  `/etc/sudoers.d` files are readable**. A readable drop-in is only part of the policy.
  Before this change (VM-verified on Ubuntu 16.04, 2026-12-21), a world-readable
  `Defaults` drop-in stopped the fallback, and the user's own `NOPASSWD: /usr/bin/find`
  rule in an unreadable drop-in was missed. `sudo -n -l` lists the *current user's*
  rules from every file, with groups and aliases already expanded. sudo prints them only
  when at least one of the user's rules is `NOPASSWD`; findings from this route use
  `sudo -l` as their path.
- If `sudo -n -l` gives nothing, but drop-ins with active (non-empty, non-`#`) content
  were readable (`hasActiveSudoersContent`), those drop-ins are analysed and the policy
  is marked **partial**. A partial policy with no finding returns `Unavailable`
  ("only readable /etc/sudoers.d files were analysed"), never a clean `false`. A
  comments-only file such as `/etc/sudoers.d/README` does not count. With no readable
  active content at all, the check returns `Unavailable` as before.
- For host matching (file mode only): `/etc/hostname`, and the output of `hostname`,
  `hostname -f`, `hostname -A` and `hostname -I`.

**Parsing** (file mode):

- Comment lines (`#...`) and blank lines are dropped. Backslash continuations are joined.
- `User_Alias`, `Runas_Alias`, `Host_Alias` and `Cmnd_Alias` are expanded, including
  nested aliases, with a guard against cycles.
- Each user specification `USERS HOST=(RUNAS) TAGS: CMNDS` becomes one `Rule`:
  - **Users**: a comma list. Negated `!user` entries are removed (`dropNegated`), so
    they never appear as actors.
  - **Host**: the last field before `=`, alias-expanded.
  - **Run-as**: only the user half of `(user : group)` is kept. No parentheses means
    root. `(:group)` with no user sets `RunAsSelf`, meaning the command runs as the
    invoker with a different group. That is **not** a change to root.
  - **Tags**: tags are peeled off one at a time (`NOPASSWD:`, `NOEXEC:`, `EXEC:`,
    `INTERCEPT:`, `NOINTERCEPT:`, `SETENV:`, `NOSETENV:`, ...). Tags carry forward to
    the commands after them, and concatenated tags (`SETENV:NOPASSWD:`) are handled.
    `NOEXEC` and `INTERCEPT` are both recorded as `NoExec` on the command. `EXEC:`
    sets `ExecExplicit`.
  - **Denies**: a `!cmd` (including a `!` member inside a `Cmnd_Alias`) goes into
    `Rule.Denied`, never into the granted commands.
- **Defaults**:
  - An unscoped `Defaults` line counts for everyone.
  - `Defaults:user` / `Defaults:%group` / `Defaults:ALL` count for the user running
    sudo, layered on top of the global Defaults (`NoExecScopes`).
  - `Defaults!cmd` counts for that command spec (`NoExecCmds`).
  - `noexec` or `intercept` (last occurrence wins, `!flag` turns it off) gives
    `GlobalNoExec`, a per-user noexec, or a per-command noexec.
  - `Defaults@host` and `Defaults>runas` are ignored.
- **Host filter** (`hostApplies`): a rule is dropped only when every host token is a
  concrete name, IP or CIDR that does not match this host.
  - `ALL` and `+netgroup` always match.
  - So does anything when the scanner cannot determine the local hostname or IPs at all.
  - Names are compared case-insensitively against the short name, the FQDN, the
    `hostname -A` aliases, `localhost` and `localhost.localdomain`.
  - IPs and CIDRs are compared against `hostname -I`.

**Analysis** (`scanSudo`, analyze.go).

First, **sudoers policy exposure** (`sudoersExposureFindings`)
checks `/etc/sudoers` and every non-ignored regular file in `/etc/sudoers.d`
(`t.StatFile`). When a file can be read, contains at least one active (non-empty,
non-`#`) line, and is readable by a non-admin audience — world-readable
(`perm.Mode&0o004 != 0`), group-readable (`perm.Mode&0o040 != 0`) by a non-`root` group
for which `t.GroupConfersAccess(perm.Group, "root")` is `(known && confers)` (the same
rule T-09 uses: membership that cannot be confirmed is not reported), or owned
by a non-root user (`perm.UID != 0 && perm.Owner != "" && perm.Owner != "root"`) — T-01
emits a `LOW`-severity finding on that file path (`T-02` / `scanPreload` does not emit
exposure findings).

Next, for each rule, each victim, each granted command
and each user token:

1. **Victims** (`victims`): the run-as list, or `root` when it is empty. `ALL` maps to
   `root`. A `RunAsSelf` rule has no victims, so it produces nothing.
2. **Last-match deny** (`deniedLater`): skip the command when this rule or any later
   rule, for an overlapping user list (same token, or either side `ALL`), denies the
   exact same spec or `!ALL`.
3. **Effective noexec** (`effectiveNoExec`):
   - `EXEC:` on the command means no noexec.
   - Otherwise any of these turns it on: a `NOEXEC:`/`INTERCEPT:` tag on the command,
     the global/user/`%group`/`ALL`-scoped noexec for this invoker, or a
     `Defaults!<exact spec>` noexec.
4. **Command capabilities** (`commandCaps`):
   - `ALL` gives a shell (`sudo /bin/bash`, or `sudo -u <victim> /bin/bash`). This is
     never filtered by noexec.
   - `sudoedit <path>...` (first word `sudoedit` or ending in `/sudoedit`) is handled
     by `sudoeditCaps`, before the GTFOBins branch and outside the noexec filter (no
     exec is involved). Option tokens (`-...`) are skipped. Each path is kept when it
     is sensitive for the victim (`sensitiveForVictim`):
     - victim root (or empty/`ALL` run-as): the path equals, or sits under a `/`-ending
       prefix of, `sensitiveEditTargets` — `/etc/sudoers`, `/etc/sudoers.d/`,
       `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/crontab`,
       `/etc/cron.d/`, `/var/spool/cron/`, `/etc/systemd/system/`,
       `/usr/lib/systemd/system/`, `/lib/systemd/system/`, `/etc/profile`,
       `/etc/profile.d/`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/ld.so.preload`,
       `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, `/etc/pam.d/`, `/etc/doas.conf`,
       `/etc/ssh/sshd_config`, `/root/`.
     - another victim: the path is under that account's home directory.

     If any path is kept, the rule gets one `file-write` capability whose command is
     `sudoedit [-u <victim>] <kept paths>   # edit access as <victim>; review whether
     this grant is needed`.
   - When the arguments are attacker-controllable (`argsControllable`): the command
     maps to its GTFOBins capabilities (`gtfobins.SudoCapabilities`). Arguments count
     as controllable when the spec is a bare program, contains `*`, `?` or `[`, or the
     program is a pager or editor whose escape ignores its arguments: `less more most
     pg man vi vim view rvim rview nvim ex ed`.
   - When the arguments are pinned: only a `systemctl`/`journalctl` invocation that
     reaches a pager (`pagerBreakout`/`reachesPager`) gives an `inherit` capability.
     For `systemctl`, the subcommand must be `status`, `show`, `cat`, `help` or
     `list-*`, and there must be no `--no-pager`. For `journalctl`, there must be no
     `--no-pager`, `--rotate`, `--flush`, `--sync`, `--relinquish-var` or `--vacuum*`.
   - Under noexec, the exec-type capabilities (`shell`, `command`, `inherit`,
     `reverse-shell`, `bind-shell`, `privilege-escalation`) are removed. In-process
     ones (`file-read`, `file-write`, `library-load`, `upload`, `download`) stay.
   - If nothing is left: when the program is an absolute path to a regular file that
     someone **other than the victim** can write (`Target.WritableFor`, which accounts
     for mounts and group membership), it gives a `shell` capability that overwrites
     the binary. This also applies under noexec.
5. **Actors** (`actors`). The set of admin users is built first with `t.AdminUsers()`:
   every account in `sudo`, `wheel`, `admin` or `root`, by explicit membership or
   primary GID. These accounts already hold root, so a grant to them is not an
   escalation.
   - `ALL` becomes "any user with sudo access".
   - `%group` (not an admin group) becomes "group G (members)", listing only the
     non-root members who are **not** admin users. If the group has no members at all
     it becomes "members of group G (no members currently)" (a latent grant). If every
     member is an admin user, the rule produces no actor.
   - A plain user becomes "user U", unless U is an admin user.
6. Findings are deduplicated on path + actor + victim + evidence, then sorted by victim,
   then by path, then by evidence (`dedupeAndSort`).

## Severity

Rule-escalation findings leave `Finding.Sev` unset, so their severity is computed from
the capabilities and the victim (`probe.Finding.Severity`). Sudoers policy exposure
findings (`sudoersExposureFindings`) explicitly set `Finding.Sev = probe.SevLow` (**LOW**):

| Finding / Capabilities left after filtering | Victim root | Victim another user |
|---|---|---|
| any exec class (`ALL` shell, GTFOBins shell/command/inherit/..., pager `inherit`, writable-binary shell) | CRITICAL | HIGH |
| best is write (`file-write`, `upload`), e.g. a `NOEXEC:` `find`, or `sudoedit` of a sensitive file | HIGH | MEDIUM |
| best is read (`file-read`, `download`), e.g. a `NOEXEC:` `vim` | MEDIUM | LOW |
| readable `/etc/sudoers` or `/etc/sudoers.d/<file>` with active policy (`SevLow`) | LOW | LOW |

## Not reported

- **Admin groups**: a rule for `%sudo`, `%wheel`, `%admin` or `%root` (`probe.AdminGroups`
  in `actors`). Members already hold root.
- **Admin users**: a rule for a user who is in `sudo`/`wheel`/`admin`/`root`
  (`t.AdminUsers()` in `actors`), e.g. `alice ALL=(ALL) NOPASSWD: /usr/bin/find` with
  `alice` in `sudo`. The same users are left out of a `%group` rule's member list, and a
  `%group` rule whose members are all admin users is not reported. This matches T-15
  and T-17. On the `sudo -n -l` route the parsed user is the account running the tool,
  so an admin running it as themselves sees T-01 clean for their own rules.
- **Root or uid-0 actors**: user `root`, or any account whose uid in `/etc/passwd` is 0
  (`actors`).
- **Impersonating yourself**: the actor is the victim, e.g. `alice ALL=(alice) ...` (`actors`).
- **Group-only run-as** `(:adm)`: `RunAsSelf`, so `victims` returns nil.
- **Rules for other hosts**: a host list that resolves and does not match this host
  (`Parse` -> `hostApplies`).
- **Denied commands**: a `!cmd` in the same or a later rule for an overlapping user,
  exact spec or `!ALL` (`deniedLater`). A denial of one command does not mask an `ALL`
  grant on the same line.
- **Pinned, non-pager arguments**: e.g. `/usr/bin/systemctl restart nginx` or
  `/usr/bin/find -name foo` (`argsControllable` is false, `pagerBreakout` is false).
- **`--no-pager`** and systemctl action subcommands (`reachesPager`).
- **Noexec, exec-only programs**: under `NOEXEC:`, `INTERCEPT:`, `Defaults noexec`,
  `Defaults intercept`, `Defaults:<user> noexec` or `Defaults!<cmd> noexec`, a program
  whose only capabilities are exec-type (e.g. `su`) is dropped (`withoutExecCaps`).
  `EXEC:` cancels this.
- **Non-GTFOBins, non-writable commands**: e.g. `/bin/true`, `/usr/bin/id`.
- **`sudoedit` on a non-sensitive file**: e.g. `alice ALL=(root) sudoedit
  /var/www/site/config.php`, or `alice ALL=(bob) sudoedit /srv/shared/notes` (outside
  bob's home) (`sensitiveForVictim`).
- **Binaries only the victim can write**: e.g. `alice ALL=(svc) /opt/svc.sh` with the
  script owned by `svc`, mode 0755 (`WritableFor(perm, victim, ...)`).
- **Ignored drop-ins**: `/etc/sudoers.d` files with a `.` or a trailing `~` in their names.
- **Untrusted sudoers sources**: `/etc/sudoers` or a drop-in that sudo itself would
  refuse — world-writable, not owned by uid 0, or group-writable by a non-root group
  (`sudoersHonoured`, `probe.TrustSudo`). sudo ignores such a file, so its rules are
  not live; parsing them would report a NOPASSWD rule that never takes effect. A
  world-writable `/etc/sudoers` disables sudo entirely, so the main file being
  untrusted drops to the `sudo -n -l` fallback and, failing that, `error` — never a
  fabricated policy. Verified on Ubuntu, CentOS, Kali and AlmaLinux. (The separate
  low-severity "sudoers readable by others" finding is independent of this.)
- **Stock sudoers file modes (`0440`)**: `/etc/sudoers` and `/etc/sudoers.d/*` at `0440`
  owned by `root:root`, `root:<admin-group>` (`sudo`, `wheel`, `admin`), or a group with
  no unprivileged members (`GroupConfersAccess` returns `false, true`).
- **Comments-only or empty sudoers files**: e.g. `/etc/sudoers.d/README` at `0644`
  containing only `#` comments and blank lines (`hasActiveSudoersContent` is false).

## Expected output

### Positive

Assumed input. `/etc/sudoers` is readable (scan run as root). `alice` (uid 1001) and
`bob` (uid 1002) exist and are not uid 0:

```
alice ALL=(root) NOPASSWD: /usr/bin/find
alice ALL=(bob) NOPASSWD: /usr/bin/vim
```

Run block (sorted by victim, so `bob` comes before `root`):

```

[+] T-01 - Sudo rules that allow privilege escalation
[!] /etc/sudoers user alice may run '/usr/bin/vim' as bob with no password
      severity: HIGH
      who:    user alice -> bob
      gains:  spawn a shell; run a command with inherited privileges; read any file (as bob)
        spawn a shell:  sudo -u bob vim -c ':!/bin/sh'
        run a command with inherited privileges:  sudo -u bob vim -c ':py ...'
        read any file:  sudo -u bob vim -c ':redir! >/path/to/output-file | echo "DATA" | redir END | q'
[!] /etc/sudoers user alice may run '/usr/bin/find' as root with no password
      severity: CRITICAL
      who:    user alice -> root
      gains:  spawn a shell; write any file; read any file (as root)
        spawn a shell:  sudo find . -exec /bin/sh \; -quit
        write any file:  sudo find / -fprintf /path/to/output-file DATA -quit
        read any file:  sudo find /path/to/input-file -exec cat {} \;
```

Summary line:

```
true   T-01   Sudo rules that allow privilege escalation
```

Confirmed findings:

```
Confirmed findings:
  T-01 /etc/sudoers user alice may run '/usr/bin/vim' as bob with no password
  T-01 severity: HIGH
  T-01 who:     user alice -> bob
  T-01 gains:  spawn a shell; run a command with inherited privileges; read any file (as bob)
  T-01 spawn a shell:  sudo -u bob vim -c ':!/bin/sh'
  T-01 run a command with inherited privileges:  sudo -u bob vim -c ':py ...'
  T-01 read any file:  sudo -u bob vim -c ':redir! >/path/to/output-file | echo "DATA" | redir END | q'
  T-01 /etc/sudoers user alice may run '/usr/bin/find' as root with no password
  T-01 severity: CRITICAL
  T-01 who:     user alice -> root
  T-01 gains:  spawn a shell; write any file; read any file (as root)
  T-01 spawn a shell:  sudo find . -exec /bin/sh \; -quit
  T-01 write any file:  sudo find / -fprintf /path/to/output-file DATA -quit
  T-01 read any file:  sudo find /path/to/input-file -exec cat {} \;
       see docs/T-01-sudo-rules.md
```

Notes:

- The vim "read any file" command is printed exactly as it appears in the generated
  GTFOBins data (`gtfobins_data.go`), even though it is a `redir` write template.
- GTFOBins commands use the program's base name (`sudo find`), not the path in the rule.
- Without `NOPASSWD`, the evidence ends in `with their own password` instead.
- Through the `sudo -n -l` fallback, the path is `sudo -l` instead of `/etc/sudoers`.

### Positive — `sudoedit` on a sensitive file

Assumed input: `alice ALL=(root) NOPASSWD: sudoedit /etc/sudoers.d/app`, `alice` not
in an admin group.

```
[!] /etc/sudoers user alice may run 'sudoedit /etc/sudoers.d/app' as root with no password
      severity: HIGH
      who:    user alice -> root
      gains:  write any file (as root)
        write any file:  sudoedit /etc/sudoers.d/app   # edit access as root; review whether this grant is needed
```

The capability label is the generic `write any file`; the command line names the
exact file(s) the grant covers. For a non-root victim (e.g. `(bob) sudoedit
/home/bob/.profile`) the command carries `-u bob` and the severity is MEDIUM.

### Positive — Readable sudoers drop-in

Assumed input: `/etc/sudoers.d/custom` is `0644 root:root` and contains
`Defaults lecture=never`:

```
[!] /etc/sudoers.d/custom is readable by any user on the system (0644 root:root), exposing sudoers policy
      severity: LOW
      effect: read sudoers policy rules directly without authenticating to sudo
      who:    any user on the system -> sudoers policy contents (allowed commands, run-as accounts and NOPASSWD rules)
      abuse:  cat /etc/sudoers.d/custom   # confirm exposure (fix: chmod 0440 /etc/sudoers.d/custom && chown root:root /etc/sudoers.d/custom)
```

### Clean

Assumed input:

```
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
```

```

[+] T-01 - Sudo rules that allow privilege escalation
```

```
false  T-01   Sudo rules that allow privilege escalation
```

### Positive: `sudo -n -l` with a readable drop-in (VM-verified)

Captured on Ubuntu 16.04 (2026-12-21), scanning as the non-admin seed user `zzlinum`.
`/etc/sudoers` is `0440`, `/etc/sudoers.d/zz-linum-rule` (`0440`) holds
`zzlinum ALL=(root) NOPASSWD: /usr/bin/find`, and `/etc/sudoers.d/zz-linum-defaults`
(`0644`) holds `Defaults:zzlinum !lecture`. Before the fix, only the LOW exposure was
reported. After it:

```text
[!] sudo -l user zzlinum may run '/usr/bin/find' as root with no password
      severity: CRITICAL
[!] /etc/sudoers.d/zz-linum-defaults is readable by any user on the system (0644 root:root), exposing sudoers policy
      severity: LOW
```

On CentOS Stream 10, `/etc/sudoers.d` is `0750`, so the non-admin user cannot list it.
The fallback ran there before and after the fix, and reported the `find` rule.

### Unavailable

Assumed state: `/etc/sudoers` and `/etc/sudoers.d/*` are unreadable, and `sudo -n -l`
fails or prints no `may run the following commands` listing (e.g. `sudo: a password is
required`):

```

[+] T-01 - Sudo rules that allow privilege escalation
[error] could not complete: /etc/sudoers is not readable and 'sudo -n -l' gave nothing (it needs a password, or sudo is unavailable); run as root, or run 'sudo -l' by hand
```

```
error  T-01   Sudo rules that allow privilege escalation
```

Partial policy (main file unreadable, `sudo -n -l` empty, a readable but not exposed
drop-in, no finding):

```text
[error] could not complete: /etc/sudoers is not readable and 'sudo -n -l' gave nothing; only readable /etc/sudoers.d files were analysed, so rules in the unreadable files are unknown; run as root, or run 'sudo -l' by hand
```

## Confirm by hand

- As root: `cat /etc/sudoers /etc/sudoers.d/*` and `sudo -l -U <user>`. As the user: `sudo -l`.
- Check the run-as list (a `(:group)`-only run-as is not a user change) and the host field
  against `hostname`, `hostname -f` and `hostname -I`.
- Check whether a later line denies the command with `!`.
- Look the program up on GTFOBins. Check whether its arguments are pinned.
- For a writable-binary finding: `ls -l <binary>` and check who other than the run-as
  account can write it.
- For a sudoers exposure finding: `stat -c '%n %a %U:%G' /etc/sudoers /etc/sudoers.d/*`
  and verify the file contains active non-comment directives (`grep -vE '^\s*(#|$)' <file>`).

## Exploit

Run the command printed on the finding's `spawn a shell` line (or any other capability
line). For example:

```
sudo find . -exec /bin/sh \; -quit            # alice ALL=(root) /usr/bin/find
sudo -u bob vim -c ':!/bin/sh'                # alice ALL=(bob) /usr/bin/vim
sudo /bin/bash                                # ... ALL
sudo /usr/bin/systemctl status nginx   # at the pager prompt: !/bin/sh (needs a pager without secure mode)
printf '#!/bin/sh\n/bin/sh' > /opt/x; chmod +x /opt/x; sudo /opt/x   # writable target binary
```

The pager escape fails when systemd runs its pager in secure mode under sudo (newer
systemd sets `SYSTEMD_PAGERSECURE`).

## Fix

- Remove the rule, or narrow its run-as list.
- Pin the arguments of non-pager commands.
- Replace GTFOBins programs with wrappers that cannot spawn a shell, or add `NOEXEC:`
  (this blocks exec escapes only, not file read/write).
- Make target binaries writable only by root.
- Never grant `ALL` to non-admins.
- Restrict `/etc/sudoers` and every file in `/etc/sudoers.d` to `0440 root:root`
  (`chmod 0440 /etc/sudoers /etc/sudoers.d/* && chown root:root /etc/sudoers /etc/sudoers.d/*`).

## Known limits

- **Admin status is assumed from group membership.** Membership of
  `sudo`/`wheel`/`admin`/`root` is taken to mean root on this host, as in T-15/T-17. A
  host where `%sudo` has no sudoers grant would have such a user's own rules hidden.
  Membership comes from `/etc/group` and `/etc/passwd` only (no LDAP/SSSD).
- **No host filter on the `sudo -l` route.**
- **`sudo -l` per-command defaults are ignored.** The "Runas and Command-specific
  defaults" block is not parsed, so `Defaults!cmd noexec` is not honoured on that route.
- **Denies match exact text only.** `deniedLater` ignores run-as and host, and does not
  resolve users through groups. It also looks at denies that appear *before* the grant
  on the same line (`!/usr/bin/vim, /usr/bin/vim` is suppressed, although sudo would
  allow vim).
- **Cmd-scoped `!noexec` is overridden.** `effectiveNoExec` checks the user-scoped
  noexec first, so `Defaults!cmd !noexec` cannot undo a global `noexec`.
- **`NOPASSWD` is per rule, not per command.** `NOPASSWD:` anywhere on the line marks
  every command on it, and a later `PASSWD:` tag does not reset it.
- **Negated hosts are treated as positive.** `ALL, !thishost` is kept.
- **FQDN mismatches drop rules.** A rule naming the FQDN is dropped when only the short
  name can be resolved.
- **Rule finding paths do not name the drop-in.** Escalation-rule findings always report
  `/etc/sudoers` (or `sudo -l`), even when the rule came from `/etc/sudoers.d/<file>`
  (policy-exposure findings do report the exact `/etc/sudoers.d/<file>` path).
- **Not followed or not recognised:** `@include`/`@includedir` outside `/etc/sudoers.d`,
  digest-prefixed specs (`sha256:... /path`), and inline `#` comments.
- **`sudoedit` sensitivity is a fixed list.** Only the paths in `sensitiveEditTargets`
  (and, for another victim, their home directory) count. A grant on some other file that
  root executes or trusts (an application's startup script, a `/usr/local/bin`
  program) is not reported, and a wildcard such as `/etc/*` matches none of the
  prefixes.
- **`sudoedit` severity is HIGH, not CRITICAL.** It uses the `file-write` capability,
  although editing `/etc/sudoers.d/` or `/etc/shadow` as root is direct root.
- **The installed sudo version is not checked** for `sudoedit` handling; review the
  distro package's patch level by hand.
- **GTFOBins commands use the base name.** When a rule grants a non-standard path (e.g.
  `/opt/x/find`), the printed `sudo find ...` may resolve to a different binary and be
  refused.

## Tests

`checks/pkg/sudorules/sudorules_test.go` (T-01 cases call `scanSudo`):

- `TestCleanSudoersPasses`: the stock root + `%sudo` sudoers produces nothing.
- `TestExplicitRootRunAs`: `(root) NOPASSWD: /usr/bin/find` is reported with `sudo find . -exec`.
- `TestRuleWithoutRunAsDefaultsToRoot`: an empty run-as list means root.
- `TestRuleGrantedToNonAdminGroup`: `%devs` is reported as `group devs`.
- `TestRuleGrantedToAdminGroupIsNotEscalation`: `%sudo` is not reported.
- `TestDirectRuleForAdminUserNotReported`: `alice` in `sudo` with a direct `find` rule is not reported.
- `TestGroupRuleListsOnlyNonAdminMembers`: `%ops` = `alice` (in `sudo`), `bob` is reported with `bob` only.
- `TestSudoeditSudoersReported`: `sudoedit /etc/sudoers.d/app` as root is reported.
- `TestSudoeditNonSensitiveNotReported`: `sudoedit /var/www/site/config.php` is not reported.
- `TestSudoeditOtherUserHome`: `(bob) sudoedit /home/bob/.profile` is reported as alice -> bob.
- `TestSudoeditUnderNoexecStillReported`: `Defaults noexec` does not suppress a `sudoedit` grant.
- `TestSudoeditAdminUserNotReported`: `alice` in `sudo` with a `sudoedit` grant is not reported.
- `TestCmndAliasExpansion`: a `Cmnd_Alias` is expanded.
- `TestUserAndRunasAliasExpansion`: `User_Alias` and `Runas_Alias` are expanded (alice -> svc).
- `TestUserToUserEscalation`: `(bob)` vim gives `user alice -> bob` and `sudo -u bob vim`.
- `TestImpersonatingYourselfIsNotEscalation`: `alice ALL=(alice)` is not reported.
- `TestSafeFixedCommandIsNotEscalation`: `/bin/true` is not reported.
- `TestIgnoredDropInFiles`: a dotted drop-in (`disabled.bak`) is not parsed.
- `TestMissingSudoersDirDoesNotPanic`: no `/etc/sudoers.d` still works.
- `TestUnreadableSudoersIsError`: no files and no sudo gives the `not readable` unavailable reason.
- `TestSudoListFallbackWhenFileUnreadable`: the `sudo -n -l` listing is used (find->root, vim->zz_bob, `ALL` gives `sudo /bin/bash`).
- `TestSudoListPasswordRequiredStaysError`: `sudo: a password is required` stays unavailable.
- `TestNopasswdTagNotParsedAsCommand`: `NOPASSWD:` is never treated as a command, and there is exactly one finding.
- `TestFixedArgsNotExploitable`: `systemctl restart nginx` is not reported.
- `TestBareProgramStillExploitable`: bare `systemctl` is reported.
- `TestArgAgnosticPagerExploitableWithPinnedArgs`: `vim /etc/hosts` is reported.
- `TestWildcardArgsExploitable`: `find *` is reported.
- `TestNoexecSuppressesShellKeepsRead`: `NOEXEC:` vim keeps only `read any file`.
- `TestNoexecExecOnlyProgramNotReported`: `NOEXEC:` su is not reported.
- `TestNegatedCommandNotReported`: `!/usr/bin/su` alone is not reported.
- `TestNegatedCommandDoesNotMaskAll`: `ALL, !/usr/bin/su` still reports `ALL`.
- `TestGlobalNoexecSuppressesShell`: `Defaults noexec` removes the shell.
- `TestGlobalInterceptSuppressesShell`: `Defaults intercept` removes the shell.
- `TestGlobalNoexecDisabledStillReports`: `Defaults !noexec` suppresses nothing.
- `TestScopedDefaultsNoexecNotGlobal`: `Defaults:bob noexec` does not affect alice.
- `TestNegatedAliasMemberNotReported`: a `!` member of a `Cmnd_Alias` is not reported.
- `TestAliasNonNegatedMemberStillReported`: the alias's granted member is still reported.
- `TestSystemctlStatusPagerReported`: `systemctl status nginx` is reported (pager).
- `TestSystemctlRestartNotReported`: `systemctl restart nginx` is not reported.
- `TestJournalctlPinnedArgsReported`: `journalctl -u nginx` is reported.
- `TestSystemctlStatusNoPagerNotReported`: `--no-pager` is not reported.
- `TestGlobalNoexecDoesNotHideAll`: `Defaults noexec` still reports `ALL`.
- `TestNoexecDoesNotHideWritableBinary`: a global noexec still reports a world-writable target.
- `TestPerCommandNoexecDoesNotHideWritableBinary`: `NOEXEC:` still reports a writable target.
- `TestVictimOwnedBinaryNotReported`: a binary writable only by the run-as victim is not reported.
- `TestNonVictimWritableBinaryReported`: a world-writable binary run as svc is reported.
- `TestGroupOnlyRunAsNotRoot`: `(:adm)` is not reported.
- `TestRuleForOtherHostDropped`: `OTHERHOST=` is dropped when `/etc/hostname` is `thisbox`.
- `TestRuleForThisHostKept`: `thisbox=` is kept.
- `TestNetgroupHostKept`: `+servers=` is kept.
- `TestNegatedUserDropped`: `alice,!bob` reports alice and never `!bob`.
- `TestLaterDenialCancelsGrant`: a later `!/usr/bin/vim` cancels the grant.
- `TestScopedNoexecSuppressesFindForThatUser`: `Defaults:alice noexec` removes `find . -exec`.
- `TestPerCommandNoexecSuppressesBreakout`: `Defaults!/usr/bin/find noexec` removes the break-out.
- `TestExecTagReenablesUnderGlobalNoexec`: `EXEC:` re-enables find under a global noexec.
- `TestWorldReadableSudoersDropInReported`: a `0644` drop-in with active `Defaults` is reported at `LOW` severity (and ignored by `scanPreload`).
- `TestWorldReadableCommentsOnlyReadmeNotReported`: a `0644` comments-only `/etc/sudoers.d/README` is not reported.
- `TestStockModeRootAndAdminGroupNotReported`: `0440 root:root`, `0440 root:sudo`, and `0440` on an empty group are not reported.
- `TestGroupReadableSudoersNonAdminGroupReported`: `0440 root:devs` when `devs` contains unprivileged user `alice` is reported at `LOW` severity.
- `TestExposedDropInReportedWhenMainSudoersMissing`: a readable `0644` drop-in with active content is reported even when `/etc/sudoers` is absent/unreadable and `sudo -n -l` is unavailable.
- `TestReadableDropInDoesNotSuppressSudoListFallback`: regression for the VM finding; the `sudo -l` rule (find, CRITICAL) and the `0644` drop-in exposure are both reported.
- `TestPartialPolicyWithoutFindingsIsUnavailable`: T-01 and T-02 return `Unavailable` with the partial-policy message.
- `TestGroupReadableSudoersUnknownMembershipNotReported`: a `0440` file owned by a GID missing from `/etc/group` is not reported.

The LD_PRELOAD tests in the same file belong to T-02.
