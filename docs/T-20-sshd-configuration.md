# T-20 — SSH daemon configuration and writable sshd config files

ATT&CK: T1021.004 (Remote Services: SSH), T1543 / T1574 (Writable daemon configuration).
Covers writable `sshd_config` / `sshd_config.d` and `StrictModes no`. Package: `checks/pkg/sshdconfig`.

## What it looks for
Audits `/etc/ssh/sshd_config` and every drop-in file actively pulled in by an `Include`
directive, separating direct local privilege escalation from daemon security configuration:

1. **Absence vs unreadable (`error` != `false`)**:
   - If `/etc/ssh/sshd_config` does not exist (`ENOENT`), OpenSSH server is treated as not
     installed: the check still inspects `/etc/ssh` and `/etc/ssh/sshd_config.d` for
     insecure write permissions, and otherwise returns `false` (`Not exploitable`).
   - If `/etc/ssh/sshd_config` (or an `Include`-matched drop-in file/directory) exists
     but cannot be read (e.g. `0600 root:root` on RHEL/Fedora when running unprivileged),
     writability checks via `Stat` still run first; if a writable path is found it is
     reported (`CRITICAL`), otherwise the check returns `probe.Unavailable` (`error`)
     rather than silently claiming the daemon is secure.
   - When `/etc/ssh/sshd_config` exists but is unreadable, each `*.conf` file in
     `/etc/ssh/sshd_config.d` the actor can list and modify is also reported
     (`checkDropInFilesUnverified`). The `Include` cannot be confirmed, but the
     distribution default `Include /etc/ssh/sshd_config.d/*.conf` (RHEL 9+, Fedora,
     Debian 12+, Ubuntu 22.04+) is near-universal, so the evidence says
     `(Include of /etc/ssh/sshd_config.d/*.conf not confirmed: /etc/ssh/sshd_config is
     not readable)`. This keeps a world-writable drop-in from being hidden behind
     the `error` verdict.
2. **Writable sshd configuration (CRITICAL)**:
   - Checks `/etc/ssh` (`t.Writable`), `/etc/ssh/sshd_config` (`t.Writable` and
     `t.ReplaceableFor`), every directory targeted by an `Include` directive
     (`t.CanCreateIn`), `/etc/ssh/sshd_config.d` (`t.CanCreateIn` / `t.Writable`), and
     every `Include`-matched drop-in file (`t.Writable` and `t.ReplaceableFor`,
     suppressing duplicate `ReplaceableFor` findings when the parent directory was already
     reported writable).
   - Writing or replacing `sshd_config` or an included drop-in lets a local user set
     `AuthorizedKeysCommand` (with `AuthorizedKeysCommandUser root`) or `ForceCommand` to execute arbitrary commands as `root`.
3. **OpenSSH configuration parsing (`Include` + first-match-wins + `Match` blocks)**:
   - Expands `Include` directives **line-by-line in place** (relative patterns resolve
     against `/etc/ssh`, glob matches sort lexically, active-stack + depth `<= 16` guard
     prevents cycles). Unreferenced files in `/etc/ssh/sshd_config.d/` are ignored, just
     as `sshd` ignores them when no `Include` directive is present.
   - Accepts both `Keyword value` and `Keyword=value` syntax (case-insensitive directive
     names, double-quoted arguments, and trailing `#` comments).
   - Applies OpenSSH **first-match-wins** semantics across the flattened global stream: an
     earlier directive in an `Include`d drop-in wins over a later directive in
     `/etc/ssh/sshd_config`.
   - Honours `Match <criteria>` blocks: directives after `Match` apply only to matching
     connections (they do **not** satisfy or pollute global defaults for unmatched
     connections), `Match all` / `Match final all` / `Match canonical all` restores global
     scope, and a `Match` block inside an `Include`d drop-in scopes only the remainder of
     that drop-in without leaking back into the parent file. `StrictModes no` inside a
     `Match` block is reported with the `Match` condition and file path.
4. **`StrictModes no` (MEDIUM)**, globally or inside a `Match` block. sshd then
   accepts `~/.ssh` and `authorized_keys` that other users can write. Any user who can
   write to a victim's home or `.ssh` folder can add their own key and log in as the
   victim; when the victim is root or an admin, that is a path to root.

Remote-login policy is not reported; see "Not reported".

## Severity

| Finding | Severity |
|---------|----------|
| Writable or replaceable `/etc/ssh`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d`, or included drop-in | CRITICAL |
| `StrictModes no` (global or inside `Match`) | MEDIUM |

The `StrictModes` finding omits `Actor`/`Gains` (no `who:` line). Writable
configuration findings populate `Actor` and `Gains: "root"` (CRITICAL).

## Not reported
- Hosts where `/etc/ssh/sshd_config` does not exist and `/etc/ssh` / `/etc/ssh/sshd_config.d`
  are not writable.
- Drop-in files under `/etc/ssh/sshd_config.d/` when `/etc/ssh/sshd_config` has no
  matching `Include` directive.
- Later global directives overridden by an earlier occurrence in an `Include`d drop-in or
  earlier line in `sshd_config` (first-match-wins).
- Remote-login policy is not reported. These
  settings decide how people log in over the network; none gives a local user a path
  to root, and the auditor can read them with `sshd -T`:
  - `PermitRootLogin yes`, and `prohibit-password` with root keys present;
  - `PasswordAuthentication yes` (explicit or the OpenSSH default);
  - `PermitUserEnvironment` other than `no` (it only affects the logging-in user's own
    session);
  - `X11Forwarding yes`, `AllowAgentForwarding yes`.
- Omitted `StrictModes` (OpenSSH default `yes`).
- `PermitEmptyPasswords yes` (reported by **T-17** in `checks/pkg/credexposure`).
- Group-writable `/etc/ssh/sshd_config*` when the group is an admin group (`sudo`,
  `wheel`, `admin`, `root`) or has no non-root members (`t.Writers`), or when `/etc/ssh`
  resides on a read-only mount.

## Expected output

### Positive — writable `/etc/ssh/sshd_config` (CRITICAL)
Assumed: `/etc/ssh/sshd_config` is `0666 root:root`.
```
[+] T-20 - SSH daemon configuration and writable sshd config files
[!] /etc/ssh/sshd_config is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: inject AuthorizedKeysCommand or ForceCommand into sshd_config to execute commands as root
      who:    any user on the system -> root
      abuse:  chmod 600 /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config
      confirm:  namei -l '/etc/ssh/sshd_config'
      exploit:  printf '\nAuthorizedKeysCommand /tmp/pwn\nAuthorizedKeysCommandUser root\n' >> /etc/ssh/sshd_config   # sshd runs /tmp/pwn as root on each login
```
Summary line:
```
true   T-20   SSH daemon configuration and writable sshd config files
```

### Positive — `StrictModes no` (MEDIUM)
Global `StrictModes no` in `/etc/ssh/sshd_config`:
```
[!] /etc/ssh/sshd_config sets 'StrictModes no'
      severity: MEDIUM
      effect: disable sshd ownership and permission checks on ~/.ssh and authorized_keys, accepting keys stored in group- or world-writable directories
      abuse:  sed -i 's/^[[:space:]]*StrictModes[[:space:]=].*/StrictModes yes/I' /etc/ssh/sshd_config && sshd -t && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }   # defender fix
      confirm:  grep -nEi '^[[:space:]]*StrictModes' '/etc/ssh/sshd_config'
```
In an included drop-in:
```
[!] /etc/ssh/sshd_config.d/00-local.conf sets 'StrictModes no'
      severity: MEDIUM
      effect: disable sshd ownership and permission checks on ~/.ssh and authorized_keys, accepting keys stored in group- or world-writable directories
      abuse:  sed -i 's/^[[:space:]]*StrictModes[[:space:]=].*/StrictModes yes/I' /etc/ssh/sshd_config.d/00-local.conf && sshd -t && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }   # defender fix
      confirm:  grep -nEi '^[[:space:]]*StrictModes' '/etc/ssh/sshd_config.d/00-local.conf'
```
Inside a `Match` block the evidence reads `sets 'StrictModes no' inside 'Match User deploy'`
and `abuse:` names the file and line.

### Clean
Assumed: `/etc/ssh`, `sshd_config` and its drop-ins are root-owned and not writable by
others, and `StrictModes` is `yes` or omitted (or `sshd_config` is absent). Stock
Ubuntu 16.04 and CentOS Stream 10 are clean as root, even though they ship
`PermitRootLogin yes`, `PasswordAuthentication yes` and `X11Forwarding yes`.
```
[+] T-20 - SSH daemon configuration and writable sshd config files
```
```
false  T-20   SSH daemon configuration and writable sshd config files
```

### Positive — writable drop-in behind an unreadable `sshd_config`

Assumed: scanning as a non-root user when `/etc/ssh/sshd_config` is `0600 root:root`
(unreadable), `/etc/ssh/sshd_config.d` is `0755`, and `/etc/ssh/sshd_config.d/zz-local.conf`
is `0666`:

```text
[!] /etc/ssh/sshd_config.d/zz-local.conf is writable by any user on the system (0666 root:root) (Include of /etc/ssh/sshd_config.d/*.conf not confirmed: /etc/ssh/sshd_config is not readable)
      severity: CRITICAL
      effect: modify an sshd drop-in config to set AuthorizedKeysCommand or ForceCommand and execute commands as root
      who:    any user on the system -> root
      abuse:  chmod 600 /etc/ssh/sshd_config.d/zz-local.conf && chown root:root /etc/ssh/sshd_config.d/zz-local.conf
      confirm:  namei -l '/etc/ssh/sshd_config.d/zz-local.conf'
      exploit:  printf '\nAuthorizedKeysCommand /tmp/pwn\nAuthorizedKeysCommandUser root\n' >> /etc/ssh/sshd_config.d/zz-local.conf   # sshd runs /tmp/pwn as root on the next login
```

When `sshd_config.d` is `0700 root:root` (the stock RHEL/CentOS layout), a non-root user
cannot list or open the drop-ins, and `error` is returned instead.

### Error (`probe.Unavailable`)
Assumed: `/etc/ssh/sshd_config` exists with mode `0600 root:root` and the scan runs as an
unprivileged user (with no writable `/etc/ssh*` findings).
```
[+] T-20 - SSH daemon configuration and writable sshd config files
[error] could not complete: /etc/ssh/sshd_config is not readable; run as root to audit SSH daemon posture
```
```
error  T-20   SSH daemon configuration and writable sshd config files
```

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>` for writable
configuration paths (confirming writability and parent-directory reachability in one
command), or `grep -nEi '^[[:space:]]*StrictModes' <path>` for `StrictModes no`.

```sh
ls -ld /etc/ssh /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ssh/sshd_config.d/*
sshd -T | grep -i '^strictmodes'
sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 | grep -i '^strictmodes'
```

## Fix
- Lock configuration ownership and permissions:
  ```sh
  chown root:root /etc/ssh /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ssh/sshd_config.d/*.conf
  chmod 755 /etc/ssh /etc/ssh/sshd_config.d
  chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf
  ```
- Place an authoritative early drop-in (e.g. `/etc/ssh/sshd_config.d/00-security.conf`
  when `Include /etc/ssh/sshd_config.d/*.conf` appears at the top of `sshd_config`) or
  update `/etc/ssh/sshd_config`:
  ```ssh-config
  StrictModes yes
  ```
- Validate before reloading: `sshd -t && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }`.

## Known limits
- Static parser does not invoke `sshd -T`, so a distribution patch that changes the
  compiled-in `StrictModes` default is not inferred unless written in `sshd_config` or a
  drop-in.
- `Include` globbing resolves wildcards in the filename component (`dir/*.conf`); wildcard
  characters in intermediate directory segments (e.g. `/etc/ssh/*/*.conf`) are not
  expanded.
- **Directory reachability is checked** (`probe.Reach`). On CentOS
  Stream 10 a `0666` drop-in inside the stock `0700 root:root` `/etc/ssh/sshd_config.d`
  is not reported, matching the kernel (a write as an unprivileged user is denied). The mode is still a
  deviation an auditor may note, but it is not reachable by non-root users.

## Tests
`sshdconfig_test.go`:

| Test | What it proves |
|------|----------------|
| `TestAbsentSSHDConfigIsClean` | Missing `/etc/ssh/sshd_config` → `false`, not `Unavailable` |
| `TestAbsentSSHDConfigStillReportsWritableDropInDir` | Missing `sshd_config` + `0777` `/etc/ssh/sshd_config.d` → `CRITICAL` |
| `TestUnreadableSSHDConfigReturnsUnavailable` | Existing unreadable `/etc/ssh/sshd_config` → `probe.Unavailable` (`error`), never silent `false` |
| `TestUnreadableSSHDConfigStillReportsWritableParentDir` | Unreadable `sshd_config` inside `0777` `/etc/ssh` → reports `CRITICAL` writability |
| `TestUnreadableSSHDConfigStillReportsWritableDropInFile` | Unreadable `sshd_config` + `0666` `sshd_config.d/zz-local.conf` → `CRITICAL` with the unconfirmed-Include note; `0644` drop-ins and non-`.conf` files not reported |
| `TestUnreadableSSHDConfigWithSafeDropInsStaysUnavailable` | Unreadable `sshd_config` with only `0644` drop-ins → `probe.Unavailable`, not `false` |
| `TestUnreadableIncludedDropInReturnsUnavailable` | Dangling/dir symlinks ignored; unreadable included drop-in → `probe.Unavailable` |
| `TestSecureSSHDConfigIsClean` | Secure configuration (+ `PermitEmptyPasswords yes` left to T-17) → clean `false` |
| `TestKeyEqualsValueSyntaxAndCaseInsensitivity` | `strictmodes=NO`, `STRICTMODES = "no"`, tab separator, trailing `#` comment → `MEDIUM`; `"yes"` clean |
| `TestIncludeFirstMatchWinsSecureDropInOverridesMain` | `00-secure.conf` `StrictModes yes` before main `StrictModes no` wins → clean |
| `TestIncludeFirstMatchWinsWeakDropInOverridesMain` | Relative `Include`; `10-weak.conf` `StrictModes no` wins over later main `yes` → `MEDIUM`, attributed to the drop-in |
| `TestUnincludedDropInDirectoryIsIgnored` | `sshd_config.d/99-bad.conf` without `Include` in `sshd_config` → ignored |
| `TestIncludeCycleGuardDoesNotHang` | Mutual `a.conf` ↔ `b.conf` `Include` cycle terminates cleanly |
| `TestStrictModesNoIsMedium` | `StrictModes no` → `MEDIUM` |
| `TestMatchBlockScopingAndMatchAllReset` | `Match` `StrictModes no` reported once with its condition (first match in the block wins); a `Match` `yes` does not hide a global `no`; `Match all` and drop-in `Match` scoping match `sshd` |
| `TestRemoteLoginPolicyNotReported` | `PermitRootLogin`, `PasswordAuthentication`, `PermitUserEnvironment`, `X11Forwarding`, `AllowAgentForwarding` at their weakest (global and in `Match`, root keys present), and all-defaults → clean |
| `TestWritableSSHDConfigAndDropInsAreCritical` | Writable `sshd_config`, writable `sshd_config.d` (no duplicate `ReplaceableFor`), writable drop-in, and non-root owner → `CRITICAL` |
