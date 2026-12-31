# T-03 — Sudo token hijack via ptrace (sudo caching)

ATT&CK: T1548.003. Package: `checks/pkg/sudotoken` (entry point `sudotoken.Check` -> `scan`).

## The vector

sudo caches a credential ("token") for a short window after a successful authentication
(`timestamp_timeout` minutes, default 15, scoped to the terminal by default). The
nongiach **sudo_inject** technique abuses it: when `kernel.yama.ptrace_scope` is 0, a
process may `ptrace` other processes of the same user, so an attacker with a shell as a
sudo-capable user can inject into one of that user's shells that holds a live token,
re-validate a token for their own shell, and run `sudo -i` as root with no password.

## What it looks for

**Inputs read:**

- `/proc/sys/kernel/yama/ptrace_scope` (`ptraceScope`).
- `id` output, for the invoking uid and group names (`currentIdentity`).
- `/etc/os-release` `ID=` (`osID`), for the gdb package manager and the hardened-default note.
- `sudo -n -v` exit status (`liveToken`), only in the foothold case.
- As root: `/etc/passwd` and `/etc/group` (via `UnprivilegedMembers`), `/etc/sudoers`
  and `/etc/sudoers.d/*` for the timestamp policy (`timestampSettings`), and the token
  store `/run/sudo/ts` or `/var/run/sudo/ts` (`tsTokenUsers`).

**Gate (`scan`).** If `ptrace_scope` is readable and non-zero, the vector is closed and
the check returns a clean verdict with the reason `ptrace_scope=<n> restricts ptrace to
child processes; the sudo token hijack is blocked`. Scope 0, or the file absent (no Yama
at all), is the enabling condition. The scope evidence string is
`scopeEvidence(known) + scopeContext(...)`:

- known 0: `ptrace_scope is 0 (a process may ptrace other processes of the same user)`
- absent: `the Yama ptrace_scope control is absent (ptrace is unrestricted)`
- plus, when scope is a known 0 and the distro is ubuntu/debian/arch/manjaro: ` (note:
  <distro> ships ptrace_scope=1 by default, so it was lowered on this host)`

**Foothold audit** (`footholdAudit`, when uid is not 0 or identity is unknown):

1. If `sudo -n -v` succeeds, a token is cached for this session -> a CRITICAL finding,
   command `sudo -i`.
2. Else if the user is in an admin group (`sudo`/`wheel`/`admin`/`root`) -> a HIGH
   finding, conditional on a live token existing, command = the sudo_inject recipe.
3. Else nothing: an unprivileged process cannot prove the user is a sudoer.

**Root audit** (`rootAudit`, when uid is 0): enumerate non-root members of the admin
groups plus any user with a file in the token store, fold in the timestamp policy, and
emit one finding naming all of them.

## Severity

T-03 sets `Finding.Sev` explicitly on every finding:

- **Live cached token** (foothold): `SevCritical`.
- **Admin-group foothold**: `SevHigh`.
- **Root audit**: `SevHigh`, raised to `SevCritical` when the timestamp window is wide —
  `timestamp_type=global`, or a negative `timestamp_timeout` (`timestampSettings`
  returns `wide`).

## Not reported

- **`ptrace_scope` 1, 2 or 3** — the gate returns a clean verdict (`scan`).
- **A foothold user who is not demonstrably a sudoer** — no admin-group membership and no
  live token; the sudoers policy and token store are root-only (`footholdAudit` default).
- **Root audit with no non-root sudoer** — no admin-group members and no token files
  (`rootAudit` returns `ptrace unrestricted, but no non-root sudoer was found to hijack`).
- **Commented timestamp settings** — `uncommented` drops whole-line comments, so a
  `# Defaults timestamp_type=global` does not raise severity.
- **The root account in the sudoer list** — skipped in both audits.

## Expected output

### Positive (foothold, admin group)

Assumed state: `/proc/sys/kernel/yama/ptrace_scope` is `0`, `/etc/os-release` has
`ID=ubuntu`, `id` shows the user in group `sudo`, and `sudo -n -v` fails (no cached
token):

```

[+] T-03 - Sudo token hijack via ptrace (sudo caching)
[!] /proc/sys/kernel/yama/ptrace_scope the current user is in sudo-capable group sudo, and ptrace_scope is 0 (a process may ptrace other processes of the same user) (note: ubuntu ships ptrace_scope=1 by default, so it was lowered on this host)
      severity: HIGH
      effect: if any of this user's shells holds a live sudo token (they ran sudo within timestamp_timeout), inject into it to run sudo as root without their password
      who:    the current user -> root
      abuse:  set Defaults timestamp_timeout=0 and tty_tickets; raise kernel.yama.ptrace_scope
      confirm:  id; cat /proc/sys/kernel/yama/ptrace_scope   # admin group present, and 0 means ptrace of same-user shells is allowed
      exploit:  git clone https://github.com/nongiach/sudo_inject && cd sudo_inject && bash exploit.sh   # needs gdb (sudo apt-get install -y gdb) and a live token in one of your shells; then: sudo -i
```

Summary line:

```
true   T-03   Sudo token hijack via ptrace (sudo caching)
```

Confirmed findings:

```
Confirmed findings:
  T-03 /proc/sys/kernel/yama/ptrace_scope the current user is in sudo-capable group sudo, and ptrace_scope is 0 (a process may ptrace other processes of the same user) (note: ubuntu ships ptrace_scope=1 by default, so it was lowered on this host) -> if any of this user's shells holds a live sudo token (they ran sudo within timestamp_timeout), inject into it to run sudo as root without their password
  T-03 severity: HIGH
  T-03 who:     the current user -> root
  T-03 abuse:   set Defaults timestamp_timeout=0 and tty_tickets; raise kernel.yama.ptrace_scope
  T-03 exploit:  git clone https://github.com/nongiach/sudo_inject && cd sudo_inject && bash exploit.sh   # needs gdb (sudo apt-get install -y gdb) and a live token in one of your shells; then: sudo -i
       see docs/T-03-sudo-token-hijack.md
```

Variants:

- **Live token** (`sudo -n -v` succeeds): evidence `a sudo credential is cached for this
  session ('sudo -n -v' succeeded), and ...`, severity `CRITICAL`, effect `run 'sudo -i'
  now for a root shell with no password; ptrace of same-user shells also exposes any
  other cached token`, exploit `sudo -i   # token already cached for this session`.
- **Root audit**: actor `sudoers (<name>, ...)`, evidence `<scope evidence>, so any
  process can ptrace other processes of the same user[; <amplifier>][; sudo currently
  holds cached-credential files for: <names>]`, effect `a co-process run by a sudoer who
  holds a live sudo token can inject into it (sudo_inject) and run sudo as root without a
  password`, severity `HIGH` or `CRITICAL`.
- The gdb install hint tracks the distro: `sudo dnf install -y gdb` (centos/rhel/fedora/
  rocky/almalinux/ol), `sudo pacman -S --noconfirm gdb` (arch/manjaro), `sudo apk add
  gdb` (alpine), otherwise `sudo apt-get install -y gdb`.

### Clean

Assumed state: `/proc/sys/kernel/yama/ptrace_scope` is `1`:

```

[+] T-03 - Sudo token hijack via ptrace (sudo caching)
```

```
false  T-03   Sudo token hijack via ptrace (sudo caching)
```

The reason recorded is `ptrace_scope=1 restricts ptrace to child processes; the sudo
token hijack is blocked`. A non-sudoer foothold or an empty root audit are also clean,
with their own reasons above.

### Unavailable

This check never returns `probe.Unavailable`: a missing Yama file is read as
"unrestricted", and a missing `id` falls through to the foothold audit with no groups,
which is clean. So there is no `[error]` line and no `error` summary status for T-03.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `sudo -n -v && echo 'token cached'` when a
token is already cached for this session, or `id; cat /proc/sys/kernel/yama/ptrace_scope` for
the admin-group case (the group is present, and `0` means ptrace of same-user shells is allowed).


- `cat /proc/sys/kernel/yama/ptrace_scope` (0 or absent = exposed).
- `id` (sudo/wheel/admin membership).
- `sudo -n -v` (success = a token is cached for this session now).
- As root: `ls /run/sudo/ts` (who holds a token) and
  `grep -R 'timestamp_type\|timestamp_timeout' /etc/sudoers /etc/sudoers.d/`.

## Exploit

```
sudo -i                               # when a token is already cached for this session
git clone https://github.com/nongiach/sudo_inject && cd sudo_inject && bash exploit.sh
# needs gdb and a live token in one of the user's shells; then: sudo -i
```

## Fix

Set `kernel.yama.ptrace_scope` to 1 or higher and persist it (`/etc/sysctl.d/`).
Optionally reduce `timestamp_timeout`, and never set `timestamp_type=global`.

## Known limits

- **No `sysctl.d` audit.** Only the live `/proc` value is read; a config file that would
  reset it on reboot is not inspected.
- **Group membership comes from `id` text.** `currentIdentity` parses the `groups=...`
  field of `id`; a group that is not listed there (unusual) is missed.
- **The admin set is the fixed `probe.AdminGroups`.** A sudoer granted by a direct
  `/etc/sudoers` rule rather than a group is only caught in the root audit, and only if
  they also hold a token file.
- **The timestamp policy is matched with simple regexps** that do not honour per-user
  `Defaults:` scoping or the real sudoers precedence; the first match wins.
- **`liveToken` depends on `sudo` being runnable** by the target; the sandbox models this
  by whether a `sudo` command stub is provided.
- **No check that sudo is actually installed** before printing the recipe.

## Tests

`checks/pkg/sudotoken/sudotoken_test.go`:

- `TestScopeRestrictedNotExploitable`: `ptrace_scope=1` closes the vector.
- `TestScopeTwoNotExploitable`: `ptrace_scope=2` closes it.
- `TestFootholdAdminGroupScopeZeroHigh`: scope 0 + wheel member -> HIGH, names wheel and sudo_inject.
- `TestFootholdLiveTokenCritical`: `sudo -n -v` success -> CRITICAL with `sudo -i`.
- `TestFootholdNonSudoerNotReported`: no group, no token -> nothing.
- `TestScopeAbsentTreatedAsUnrestricted`: a missing Yama file is treated as unrestricted and says `absent`.
- `TestUbuntuLoweredScopeNoted`: a lowered scope on Ubuntu is called out.
- `TestRootAuditEnumeratesSudoers`: a wheel member (alice) is listed HIGH, a non-sudoer (bob) is not.
- `TestRootAuditNoSudoersNotReported`: an empty wheel and no token files -> nothing.
- `TestRootAuditGlobalTimestampCritical`: `timestamp_type=global` raises to CRITICAL.
- `TestRootAuditNegativeTimeoutCritical`: `timestamp_timeout=-1` raises to CRITICAL.
- `TestRootAuditCommentedTimestampIgnored`: a commented global setting does not raise severity.
- `TestRootAuditTokenFilesCorroborate`: a uid-named token file resolves to the account name and never leaks the raw uid.
