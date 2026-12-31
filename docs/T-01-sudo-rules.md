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
  `/etc/sudoers.d` files are readable**. A readable drop-in is only part of the policy:
  a readable `Defaults` drop-in must not stop the fallback, or a user's own
  `NOPASSWD: /usr/bin/find` rule in an unreadable drop-in would be missed. `sudo -n -l` lists the *current user's*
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
  A line that starts with a `#uid` user token (`#1004 ALL=(root) NOPASSWD: /x`, matched
  by `^#[0-9]+[\s,]`) is a user specification, not a comment: sudo parses it that way
  (visudo -c accepts it, `sudo -l` lists it; VM-verified on Ubuntu 16.04 / sudo 1.8.16).
  `#uid` tokens in user and run-as lists are resolved to the account name through
  `/etc/passwd` (`resolveUIDTokens`); an unknown uid stays `#uid` and is still reported.
- Include directives are followed in place (`includes.go`): `#include FILE`,
  `@include FILE`, `#includedir DIR` and `@includedir DIR`, in the main file and in
  drop-ins, recursively (depth cap 8, plus a seen-set so loops terminate). A relative
  path resolves against the including file's directory (sudo >= 1.9.1); a quoted path
  and `%h` (short host name) are handled. In an includedir, names with a `.` or a
  trailing `~` are skipped and files are read in lexical order. Files sudo would refuse
  (`sudoersHonoured`: bad owner or mode) are skipped. A file already read through the
  main file's `#includedir /etc/sudoers.d` is not read again by the drop-in pass.
  VM-verified on CentOS Stream 10 (sudo 1.9.17p2) with `@include` of an absolute file
  outside `/etc/sudoers.d`, a relative `@include ../x/y`, and an `@includedir` holding a
  dotted file that sudo (and T-01) ignore.
- Each command records its own `NOPASSWD` state (`Cmnd.NoPasswd`): tags carry forward
  across the comma list until a `PASSWD:` tag resets them.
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
    sudo, layered on top of the global Defaults (`NoExecScopes`, `SecurePathScopes`).
  - `Defaults!cmd` counts for that command spec (`NoExecCmds`).
  - `noexec` or `intercept` (last occurrence wins, `!flag` turns it off) gives
    `GlobalNoExec`, a per-user noexec, or a per-command noexec.
  - `secure_path=` / `!secure_path` are evaluated in order (`securePathIn`), so a
    later scoped `Defaults:user !secure_path` overrides a global
    `Defaults secure_path=...`. The in-effect value also folds in the installed
    sudo's compiled-in `--with-secure-path` build (`securePathFrom` over the
    `sudo -V` baseline), so a build-time secure_path counts even with no
    `Defaults secure_path` line.
  - `env_reset` / `env_keep` / `env_delete` / `env_check` decide whether the
    caller's exported `PATH` survives into the command (`pathenv.go`,
    `PathKept` / `PathKeptScopes`). The sudoers `Defaults` are replayed on top of
    the installed sudo's baseline — read from `sudo -V` as root, else upstream's
    defaults (env_reset on, `PATH` in `env_keep`, no compiled secure_path). Under
    `env_reset`, `PATH` is kept only while `env_keep` still matches it; `=` replaces
    the list and so drops `PATH` (RHEL/CentOS stock `env_keep = "COLORS ..."`),
    `+=`/`-=`/`!env_keep` adjust it. Under `!env_reset`, `PATH` is kept unless
    `env_delete`/`env_check` matches it.
  - `setenv` (a `Defaults setenv`, `SETENV:` tag, or `NOSETENV:` override;
    `SetenvKept`) lets the caller pass `PATH` on the sudo command line, which
    bypasses both `env_keep` and `secure_path`.
  - `exempt_group=` (`ExemptGroup`) exempts its members from `secure_path`, so a
    member keeps their own `PATH`.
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
     for mounts and group membership), **and** the rule's invoker overlaps that writer
     audience (`invokerCanAccess`; skipped when the invoker is `ALL`, empty, or
     `the current user`), it gives a `shell` capability that overwrites the binary.
     `invokerCanAccess` decides from the path's own ownership and mode for each
     candidate account that can traverse to it: the invoker **owns** it (an owner can
     always chmod and rewrite), the world bits allow write, or the invoker is a member
     of the owning group and the group bits allow write (for a directory, write and
     search). It does **not** rely only on the single audience `WritersReach` names,
     because that audience names the group (or world) instead of the owner when both
     can write: an invoker-owned `0775 owner:othergroup` target was missed that way
     (VM-confirmed 2026-12-31). The rendered audience is still consulted for POSIX ACL
     grants (named users/groups), and under an ACL the owning-group test is left to it,
     since the group bits are then the mask. Kept as possible (not provable from local
     files): a `+netgroup`, `%:group`, unknown `%group`/`%#gid` or unknown `#uid`
     invoker, a group-writable path whose group is not in `/etc/group`, and a target
     writable through a POSIX **ACL group** the local files cannot resolve (an LDAP/SSSD
     gid, rendered `gid N`) - the invoker may hold it as a supplementary group
     (VM-verified 2026-12-31). This also applies under noexec.
   - **Missing target with a writable ancestor** (`missingTargetCap`, the Nibbles
     case): when the absolute program **does not exist**, the nearest existing
     ancestor directory is found (via `t.Stat`, walking up), and if someone other
     than the victim can create entries there (`t.CanCreateIn`) **and** the rule's
     invoker overlaps that creator audience (`invokerCanAccess`), it gives a `shell`
     capability — the actor creates the file and any missing parents, then sudo runs
     it. Not reported when the nearest existing ancestor is not creatable by the
     invoker (e.g. a root-owned `/usr/local/bin`, or another user's `0700` home).
   - **Relative command when the invoker controls PATH** (`relativeCommandCaps`, the
     Previse case): only reached when `NOEXEC`/`INTERCEPT` is **not** in effect for
     the command (`!noExec`). When the program is a readable shell script (a `/bin/sh`
     or `/bin/bash` shebang) that invokes a command by a bare (relative) name, it is
     hijackable only when `pathRoute` (`pathenv.go`) says the caller controls the
     PATH sudo runs with, by one of two routes:
       - **`kept`**: no `secure_path` applies **and** the exported `PATH` survives
         sudo's environment handling (`PathKept`). The actor prepends a writable
         directory to `PATH` and the script runs their binary as the victim —
         `PATH=/tmp/val:$PATH sudo <script>`.
       - **`setenv`**: a `SETENV:` tag or `Defaults setenv` lets the caller pass
         `PATH` on the sudo command line, skipping both `env_keep` and `secure_path`
         — `sudo PATH=/tmp/val:$PATH <script>`.

     VM-verified on both sudo versions, including a ground-truth hijack attempt:
     with `secure_path` set, sudo overrides the caller's PATH (even `env_keep += PATH`
     does not re-enable it); and with `secure_path` absent, PATH is hijackable only
     where the baseline keeps it — Ubuntu 16.04 (sudo 1.8.16, `PATH` in the compiled
     `env_keep`) **is** exploitable, while CentOS Stream 10 (sudo 1.9.17p2, stock
     `Defaults env_keep = "COLORS ..."` replaces the list and drops `PATH`) is **not**,
     so the relative call there is correctly not reported. `firstRelativeCommand`
     strips heredoc bodies (leaving
     `<<<`), skips shell redirections and their targets, skips `for`/`select`/`case`
     headers and `case` pattern labels (including multiline `pat)` and `pat1|pat2)`),
     skips function definition headers (`name()`), builtins, keywords, script-defined
     functions, assignments and absolute paths, while still extracting and scanning
     `$(...)` and `` `...` `` command-substitution bodies. (Unsafe sinks —
     `os.system`, `eval`, `pickle`, `YAML.load` — are **not** implemented: confirming
     attacker-controlled input needs data-flow analysis that would be
     false-positive-prone.)

**Git-hook escalation** (`gitHookFindings`, the Bitlab case). A separate pass
reports a sudo rule that permits `git` with a pinned hook-triggering subcommand
(`pull`/`merge`/`rebase`/`checkout`/`switch`/`clone`/`commit`/`cherry-pick`/
`revert`/`am`, mapped to the hook each runs; `fetch` runs no hook and is excluded).
Option parsing (`parseGitSpec`) consumes separate value arguments after `-C`, `-c`,
`--git-dir`, `--work-tree`, `--namespace`, `--super-prefix` and `--exec-path` (as
well as `=`/attached forms). A bare `git` and a wildcarded `git *` are left to the
GTFOBins branch above; only the pinned-subcommand case, which that branch does not
reach, is added here. It honours the same `deniedLater`, `effectiveNoExec` (a hook
is an exec, so `NOEXEC` blocks it) and actor suppression as the main pass.

When `-C <dir>` or `--git-dir` pins an absolute repository path on disk, the check
resolves its `.git` directory (or bare repo directory) and inspects `.git/config`,
`.git/hooks`, and executable non-`.sample` hooks for invoker writability:

- **Pinned repo, `.git` owned by `root` or `victim`, and writable by invoker** →
  **confirmed** (even on git ≥ 2.35.2, because `safe.directory` allows
  root/victim-owned repos), referencing `<gitdir>/hooks/<hook>` (or `.git/config`)
  and `sudo [runas] <spec>`.
- **Pinned repo, `.git` owned by another user, and writable by invoker** → version-
  and `safe.directory`-gated (confirmed on < 2.35.2 or `safe.directory = *`, LOW
  unconfirmed otherwise).
- **Pinned repo exists and is not writable by invoker** → **no finding** (no
  unapplicable `mktemp -d` suggestion is emitted).

When no repository path is pinned, the verdict is **version-derived** from
`git --version` (VM-verified on git 2.7.4 and 2.52.0):

- **git < 2.35.2**: no `safe.directory` ownership check, so the attacker crafts a
  repository they own with a malicious hook and `sudo git <sub>` runs it →
  **confirmed** (CRITICAL root / HIGH other).
- **git ≥ 2.35.2 with `safe.directory = *`** (double- or single-quoted) in
  `/etc/gitconfig` or root's global config → **confirmed** (the ownership check is
  bypassed).
- **git ≥ 2.35.2 without a covering `safe.directory`** → **LOW unconfirmed**: the
  "dubious ownership" check refuses an attacker-owned repo, so the path remains only
  against a root-owned repo with an actor-writable `.git/hooks`/`.git/config`, or if
  `safe.directory` is broadened.
- **git version undetermined** → **LOW unconfirmed** (the `error != false` rule).
5. **Actors** (`actors`). The set of admin users is built first with `t.AdminUsers()`:
   every account in `sudo`, `wheel`, `admin` or `root`, by explicit membership or
   primary GID. An admin user is left out only when the grant gives them nothing new:
   - they already hold a `NOPASSWD` grant of `ALL` commands as root
     (`hasAllAsRoot(..., true)`, through their name, `#uid`, a `%group`, or `ALL`, not
     cancelled by a later `!ALL`), or
   - this grant needs a password and they already hold a password-required `ALL` grant
     as root (assumed when only drop-ins were readable, `Partial`).
   So a `NOPASSWD` break-out or writable-target grant to a `sudo`/`wheel` member whose
   own `ALL` grant needs a password **is** reported: it is a passwordless root path
   (VM-confirmed 2026-12-31 on Ubuntu 16.04: `sudo -n id` asked for a password while
   `sudo -n find /etc/hostname -exec id -u \;` printed 0).
   - `ALL` becomes "any user with sudo access".
   - `%group` (including `%sudo`/`%wheel`) becomes "group G (members)", listing only the
     non-root, non-victim members who gain something by the rule above. A non-admin
     group with no members at all becomes "members of group G (no members currently)"
     (a latent grant). If no member gains anything, the rule produces no actor.
   - A plain user (or `#uid`) becomes "user U", unless U gains nothing by the rule above.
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

- **Admin users and groups who gain nothing**: a grant to a `sudo`/`wheel`/`admin`/`root`
  member (directly or via `%group`) who already holds `NOPASSWD: ALL` as root, or a
  password-required grant to a member who already holds a password-required `ALL` as
  root (e.g. stock `%sudo ALL=(ALL:ALL) ALL` plus `alice ALL=(root) /usr/bin/find`).
  An admin group with no members is not reported. A `NOPASSWD` grant to a member whose
  own `ALL` needs a password **is** reported (see Actors).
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
- **Missing target under a non-creatable ancestor**: a non-existent sudo target
  whose nearest existing ancestor directory the actor cannot write
  (`missingTargetCap` returns false), e.g. `/usr/local/bin/absent.sh` under a
  root-owned `0755` `/usr/local/bin`.
- **Relative command when the invoker cannot control PATH**: a readable sudo script
  that calls a relative command is **not** reported when `secure_path` is in effect
  for the invoker (and no `setenv`), **or** when sudo's environment handling wipes the
  caller's `PATH` — e.g. the RHEL/CentOS stock `Defaults env_keep = "COLORS ..."`,
  which replaces the keep list and drops `PATH` even with no `secure_path`
  (VM-verified: the hijack fails, the system `gzip` runs). An `exempt_group` member,
  conversely, keeps their `PATH` despite `secure_path` and **is** reported.
  Absolute-only and builtins-only scripts are never reported, with or without
  `secure_path`.
- **A `git` hook subcommand without a writable repo on modern git**: `sudo git pull`
  on git ≥ 2.35.2 with no covering `safe.directory` drops to **LOW unconfirmed**, not
  a confirmed finding (the ownership check blocks an attacker-owned repo). A `git
  fetch` or `git status` grant is not reported at all (no hook). A `NOEXEC:` git rule
  is not reported (the hook exec is blocked).
- **Package-manager install pinned to a specific package**: `snap install
  /opt/pinned.snap` (no wildcard) is not reported; the wildcard form `snap install *`
  (and `dpkg -i *`, `rpm -i *`, `pip install *`, `apt-get install *`, `yum
  localinstall *`) is, because the wildcard makes the package attacker-controllable.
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
      abuse:  chmod 0440 /etc/sudoers.d/custom && chown root:root /etc/sudoers.d/custom
      exploit:  cat /etc/sudoers.d/custom   # read the sudoers policy directly without authenticating to sudo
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

### Positive: `sudo -n -l` fallback with a readable drop-in

Assumed state: scanning as non-admin user `alice` when `/etc/sudoers` is `0440`,
`/etc/sudoers.d/alice-rule` (`0440`) holds `alice ALL=(root) NOPASSWD: /usr/bin/find`,
and `/etc/sudoers.d/alice-defaults` (`0644`) holds `Defaults:alice !lecture`. The scan
reports both the rule (via `sudo -n -l`) and the readable drop-in exposure:

```text
[!] sudo -l user alice may run '/usr/bin/find' as root with no password
      severity: CRITICAL
[!] /etc/sudoers.d/alice-defaults is readable by any user on the system (0644 root:root), exposing sudoers policy
      severity: LOW
```

Where `/etc/sudoers.d` is `0750` (as on RHEL/CentOS), a non-admin user cannot list the
drop-in directory, and the `sudo -n -l` fallback still reports the `find` rule.

### Unavailable

Assumed state: `/etc/sudoers` and `/etc/sudoers.d/*` are unreadable, and `sudo -n -l`
fails or prints no `may run the following commands` listing (e.g. `sudo: a password is
required`):

```

[+] T-01 - Sudo rules that allow privilege escalation
[error] could not complete: /etc/sudoers is not readable and 'sudo -n -l' gave nothing (it needs a password, or sudo is unavailable); run as root, or run 'sudo -l' by hand. If the current account is in sudo/wheel/admin, sudo likely works but is password-gated; that is not a passwordless escalation - confirm it interactively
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

The scanner prints this verification as each finding's `confirm:` line: `sudo -n -l` —
run as the named account it lists the commands that account may run, and as whom.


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

- **Admin "nothing new" is read from the policy.** Whether an admin member already holds
  `ALL` (with or without a password) is read from the parsed rules; on a partial policy
  (drop-ins only) a password-required `ALL` is assumed. `Defaults !authenticate`
  (global or scoped) is not modelled, so it does not turn a password-required grant
  into a passwordless one. Membership comes from `/etc/group` and `/etc/passwd` only
  (no LDAP/SSSD).
- **No host filter on the `sudo -l` route.**
- **`sudo -l` per-command defaults are ignored.** The "Runas and Command-specific
  defaults" block is not parsed, so `Defaults!cmd noexec` is not honoured on that route.
- **Denies match exact text only.** `deniedLater` ignores run-as and host, and does not
  resolve users through groups. It also looks at denies that appear *before* the grant
  on the same line (`!/usr/bin/vim, /usr/bin/vim` is suppressed, although sudo would
  allow vim).
- **Cmd-scoped `!noexec` is overridden.** `effectiveNoExec` checks the user-scoped
  noexec first, so `Defaults!cmd !noexec` cannot undo a global `noexec`.
- **`NOPASSWD` is per command for T-01 rule findings** (`Cmnd.NoPasswd`, reset by
  `PASSWD:`); T-02's LD_PRELOAD route still uses the rule-level `Rule.NoPasswd`.
- **Negated hosts are treated as positive.** `ALL, !thishost` is kept.
- **FQDN mismatches drop rules.** A rule naming the FQDN is dropped when only the short
  name can be resolved.
- **Rule finding paths do not name the drop-in.** Escalation-rule findings always report
  `/etc/sudoers` (or `sudo -l`), even when the rule came from `/etc/sudoers.d/<file>`
  (policy-exposure findings do report the exact `/etc/sudoers.d/<file>` path).
- **Not recognised:** digest-prefixed specs (`sha256:... /path`) and inline `#`
  comments. Included files outside `/etc/sudoers.d` are parsed for rules but are not
  checked by the policy-exposure (readable sudoers) finding.
- **`/etc/sudoers.d` is read even when no `#includedir` names it** (pre-existing; can
  over-report a drop-in sudo would not load).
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
- **Relative-command detection is static and shell-only.** `relativeCommandCaps` reads
  the script directly executed by sudo (a shell shebang); `sudo bash x.sh` — where the
  script is an *argument*, not the program — is not followed, and a command the script
  reaches only through a variable or substitution is not detected. The PATH-route
  gate (`pathRoute`) is per-invoker but has no host filter on the `sudo -l` route. On
  a non-root scan the compiled-in baseline is not visible, so upstream sudo's defaults
  are assumed (`PATH` kept); a non-default build (e.g. no `PATH` in the compiled
  `env_keep`) could then be slightly over-reported from `sudo -l` alone.
- **Git-hook detection assumes the live `git`.** The version comes from `git
  --version` on the target; a rule naming a non-standard `git` path, or a target where
  `git` cannot be run, yields a LOW unconfirmed verdict. `safe.directory` is checked
  only in `/etc/gitconfig` and root's global config, and only for the `*` wildcard; a
  specific-path `safe.directory` matching the attacker's repo is not modelled.
- **Password-gated sudo is context, never a finding.** When the sudoers file is
  unreadable and `sudo -n -l` needs a password (the Payday case), the check returns
  `error`; its message notes that admin-group (`sudo`/`wheel`/`admin`) membership means
  sudo is likely available but password-gated — explicitly *not* a passwordless
  escalation. Membership alone is never reported as a finding (LESSONS-LEARNED §3).

## Tests

`checks/pkg/sudorules/sudorules_test.go` (T-01 cases call `scanSudo`):

- `TestCleanSudoersPasses`: the stock root + `%sudo` sudoers produces nothing.
- `TestExplicitRootRunAs`: `(root) NOPASSWD: /usr/bin/find` is reported with `sudo find . -exec`.
- `TestRuleWithoutRunAsDefaultsToRoot`: an empty run-as list means root.
- `TestRuleGrantedToNonAdminGroup`: `%devs` is reported as `group devs`.
- `TestRuleGrantedToAdminGroupIsNotEscalation`: `%sudo` is not reported.
- `TestDirectRuleForAdminUserNotReported`: `alice` in `sudo` with `NOPASSWD: ALL` and a direct `find` rule is not reported.
- `TestNoPasswdRuleForPasswordAdminReported`: `alice` in `sudo` (password `ALL`) with `NOPASSWD: find` is reported.
- `TestPasswordRuleForPasswordAdminNotReported`, `TestPasswdTagResetsNoPasswdForAdmin`: password-required grants to that admin are not reported.
- `TestAdminGroupNoPasswdBreakoutReported`: `%sudo ... NOPASSWD: find` next to `%sudo ALL=(ALL:ALL) ALL` is reported as `group sudo (alice)`.
- `TestGroupRuleListsOnlyNonAdminMembers`: `%ops` = `alice` (in `sudo`, `NOPASSWD: ALL`), `bob` is reported with `bob` only.
- `TestInvokerOwnedGroupWritableTargetReported`, `TestInvokerOwnedGroupAndWorldWritableTargetReported`, `TestMissingTargetInvokerOwnedGroupWritableDirReported`, `TestUIDInvokerTokenOwnedTargetReported`: an invoker-owned `0775`/`0777` target (or ancestor dir) whose group excludes the invoker is reported; `TestUnrelatedInvokerGroupWritableTargetNotReported` is the negative control.
- `TestUIDUserSpecLineParsed`, `TestUnknownUIDUserSpecKept`, `TestCommentsStillIgnored`: `#uid` user specs are parsed; real comments are not.
- `TestIncludeDirectivesFollowed`, `TestIncludeFromDropInAndLoop`, `TestIncludedWorldWritableFileIgnored`: `@include`/`#includedir` are followed (relative, dotted-name skip, loop, refused file).
- `TestSudoeditSudoersReported`: `sudoedit /etc/sudoers.d/app` as root is reported.
- `TestSudoeditNonSensitiveNotReported`: `sudoedit /var/www/site/config.php` is not reported.
- `TestSudoeditOtherUserHome`: `(bob) sudoedit /home/bob/.profile` is reported as alice -> bob.
- `TestSudoeditUnderNoexecStillReported`: `Defaults noexec` does not suppress a `sudoedit` grant.
- `TestSudoeditAdminUserNotReported`: `alice` in `sudo` (password `ALL`) with a password-required `sudoedit` grant is not reported.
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
- `TestReadableDropInDoesNotSuppressSudoListFallback`: the `sudo -l` rule (find, CRITICAL) and the `0644` drop-in exposure are both reported.
- `TestPartialPolicyWithoutFindingsIsUnavailable`: T-01 and T-02 return `Unavailable` with the partial-policy message.
- `TestGroupReadableSudoersUnknownMembershipNotReported`: a `0440` file owned by a GID missing from `/etc/group` is not reported.

Missing-target tests (`missingtarget_test.go`):

- `TestMissingTargetWritableAncestorReported`: a non-existent target under a writable `/home/nibbler` is reported with a `mkdir -p` command.
- `TestMissingTargetNonWritableAncestorNotReported`: a non-existent target under a root-owned `/usr/local/bin` is not reported.
- `TestExistingTargetWritableStillReported`: the existing-writable-binary branch is unchanged.
- `TestInvokerWriterOverlapPeerHomeNotReported`: existing and missing targets inside another user's `0700` home are not reported for `val28_low`.
- `TestInvokerWriterOverlapUnrelatedOwnerInReadableDir`: an unrelated user is not reported for a peer-owned `0755` script.
- `TestInvokerWriterOverlapGroupAndAll`: matching `%group` and `ALL` rules stay reported; a non-member is not.

Relative-command tests (`relcmd_test.go`):

- `TestPreviseRelativeCommandNoSecurePathReported`: a readable shell script calling a relative command with no `secure_path` is a PATH hijack.
- `TestPreviseSecurePathSuppresses` / `TestPreviseScopedSecurePathSuppresses`: a global or scoped `secure_path` suppresses it.

PATH-route tests (`pathenv_test.go`), covering the compiled-in baseline and `env_keep`/`setenv`/`exempt_group` handling:

- `TestParseSudoVUbuntu1816` / `TestParseSudoVCentOS10` / `TestParseSudoVNonRootIsNotObserved`: parsing the root `sudo -V` baseline across Debian/Ubuntu and RHEL/CentOS builds, and falling back to upstream defaults when it is not observable (non-root, or `sudo -l` output).
- `TestPathInList` / `TestPathKeptInEnvResetAndDelete`: `=` replace (RHEL `env_keep = "COLORS ..."` drops `PATH`), `+=`/`-=`/`!env_keep`, wildcard and `=value` entries, and `!env_reset` with `env_delete`/`env_check`.
- `TestPreviseRHELEnvKeepWithoutSecurePathNotReported`: the motivating case — no `secure_path` but the stock `env_keep =` drops `PATH`, so **not** reported. `TestPreviseRHELEnvKeepPlusPathReported` (a later `env_keep += PATH` re-enables it) and `TestPreviseRHELNoEnvResetReported` (`!env_reset` keeps `PATH`) are the matching positives.
- `TestPreviseSetenvTagBeatsSecurePath` / `TestPreviseDefaultsSetenvWithRHELEnvKeepReported` / `TestPreviseNoSetenvTagOverridesDefaultsSetenv`: the `setenv` route, with the `sudo PATH=... <cmd>` command form, and `NOSETENV:` overriding it.
- `TestPreviseExemptGroupBypassesSecurePath`: an `exempt_group` member keeps `PATH` despite `secure_path`.
- `TestPreviseCompiledSecurePathSuppresses` / `TestPreviseObservedKeepWithoutPathSuppresses`: a `--with-secure-path` build, and an observed baseline whose keep list lacks `PATH`, both suppress from `sudo -V` alone.
- `TestSanitizedForDiscardsRootScopedLeaks` / `TestPreviseRootScopedLeakIgnored`: a `Defaults:root` change that leaks into root's `sudo -V` is not taken as the baseline for other users.
- `TestPreviseScopedEnvKeepPathOnlyForThatUser`: a `Defaults:<user> env_keep += PATH` re-enables the hijack for that user only.
- `TestPreviseSudoLRHELEnvKeepNotReported` / `TestPreviseSudoLUpstreamReported` / `TestPreviseSudoLSecurePathNotReported`: the non-root `sudo -l` route reading `env_keep`/`secure_path` from the Matching Defaults block over the upstream baseline.
- `TestPreviseAbsoluteCommandsOnlyNotReported`, `TestPreviseBuiltinsOnlyNotReported`, `TestPreviseNoShebangNotReported`: the negative cases.
- `TestSecurePathNegationOrderSensitive`: order-sensitive `secure_path=` / `!secure_path` handling, including scoped `Defaults:alice !secure_path` overriding a global `secure_path`.
- `TestPreviseNoExecSuppressesRelativeCommand`: per-command `NOEXEC:` and global `Defaults noexec` suppress relative-command findings.
- `TestFirstRelativeCommandShellParsingCoversLiveFPs`: heredocs, here-strings, redirections, `for`/`select`/`case` headers and patterns, function headers, arithmetic expansion, and command-substitution extraction (`$(...)` and `` `...` ``).

Package-manager tests (`pkgmgr_test.go`):

- `TestPackageManagerWildcardsExploitable`: `snap install *`, `dpkg -i *`, `rpm -ivh *`, `pip install *`, `apt-get install *`, `yum localinstall *` are matched.
- `TestPackageManagerPinnedFileNotExploitable`: a pinned specific package is not.

Git-hook tests (`githooks_test.go`):

- `TestGitPullOldGitConfirmed`: git 2.7.4 + `git pull` is CONFIRMED (post-merge).
- `TestGitCheckoutOldGitPostCheckout`: `git checkout` maps to post-checkout.
- `TestGitPullNewGitUnconfirmedLow`: git 2.52.0 without `safe.directory` is LOW unconfirmed.
- `TestGitPullNewGitSafeDirectoryWildcardConfirmed` / `TestGitPullNewGitSafeDirectorySingleQuotedConfirmed`: double- or single-quoted `safe.directory = *` on modern git is CONFIRMED.
- `TestGitPullUnknownVersionLow`: no `git` command → LOW unconfirmed.
- `TestGitFetchNotReported`, `TestGitStatusNotReported`, `TestGitPullNoexecNotReported`, `TestGitPullAdminUserNotReported`: the negative cases.
- `TestGitDashCWithWritableRootRepoConfirmedOnModernGit`, `TestGitDashCWithWritableConfigReported`: pinned root-owned repo with writable `.git/hooks` or `.git/config` is CONFIRMED even on git 2.52.0.
- `TestGitDashCWithCleanRootRepoNotReported`: clean root-owned pinned repo emits no finding.
- `TestGitDashCWithOtherOwnerVersionGated`: non-root/non-victim pinned repo follows the git version / `safe.directory` gate.
- `TestGitDashCAndDashCOptionParsing`: `-C`, `-c`, `--work-tree`, `--git-dir=` parsing and unpinned `-c` fallback.
- `TestGitDashCOtherUserWritableNotReported`: pinned repo writable only by another user is not reported.

The LD_PRELOAD and interpreter-variable tests in the same package belong to T-02.
