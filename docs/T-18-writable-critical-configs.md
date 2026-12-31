# T-18 — Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)

ATT&CK: T1556.003 (PAM), also T1548.003 (sudoers), T1546 (event-triggered
execution: udev, APT/DNF hooks). Package: `checks/pkg/writableconfigs`.

## What it looks for

Configuration that root reads and acts on, outside the files T-07 to T-11, T-16
and T-20 already cover. Every target is judged with the mount- and
membership-aware writer rules in `probe` (victim `root`): `t.Writable` for
files, `t.CanCreateIn` for directories (create or replace a file there), and
`t.ReplaceableFor` for a read-only file in a writable, non-sticky parent.

1. **`/etc` itself.** A writable `/etc` is one finding; per-file
   "replaceable" findings beneath it are then suppressed as duplicates. The root
   path is `/etc/ld.so.preload`: a library listed there is loaded into every
   setuid-root binary, and the loader honours the file and the library even when
   they are owned by the attacker (VM-verified: an attacker-owned preload ran as
   euid 0 via setuid `su`). Replacing `/etc/sudoers` does **not** work — the new
   file is attacker-owned and sudo refuses it — so the finding describes the
   `ld.so.preload` primitive instead.
2. **Single files:** `/etc/sudoers`, `/etc/pam.conf`, `/etc/apt/apt.conf`,
   `/etc/dnf/dnf.conf`, `/etc/yum.conf`, `/etc/logrotate.conf`,
   `/etc/sysctl.conf`, `/etc/systemd/system.conf`, `/boot/grub/grub.cfg`,
   `/boot/grub2/grub.cfg`, `/etc/default/grub`.
3. **Drop-in directories** (the directory itself, then each active file in it):

   | Directory | Files considered active |
   |---|---|
   | `/etc/sudoers.d` | sudo's `#includedir` rule: no `.` in the name, no trailing `~` |
   | `/etc/pam.d`, `/etc/apt/apt.conf.d`, `/etc/logrotate.d`, `/etc/grub.d` | not hidden, not `#…`/`…~`, not `README*`, no package backup suffix |
   | `/etc/security` | `*.conf` except `limits.conf`, `access.conf`, `time.conf`, `pwquality.conf`, `faillock.conf` (no root path; see "Not reported"). Subdirectories such as `limits.d` are not scanned |
   | `/etc/modprobe.d`, `/etc/yum/pluginconf.d`, `/etc/sysctl.d`, `/etc/systemd/system.conf.d` | `*.conf` |
   | `/etc/polkit-1/rules.d`, `/etc/udev/rules.d` | `*.rules` |
   | `/etc/dnf/plugins` | `*.conf`, `*.py` |

   Package backup suffixes never count as active: `.dpkg-old/-dist/-new/-bak/-tmp`,
   `.ucf-old/-dist/-new`, `.rpmsave`, `.rpmnew`, `.rpmorig`, `.bak`, `.orig`,
   `.disabled`.
4. **Polkit local authority:** `/etc/polkit-1/localauthority` and its
   `*.d/*.pkla` subdirectories.
5. **Helper programs root executes:**
   - every absolute path passed to `pam_exec.so` in `/etc/pam.conf` or an
     active `/etc/pam.d` file (commented lines ignored);
   - every absolute program in `RUN+=`, `RUN=`, `RUN{program}+=` of the udev
     rules in `/etc/udev/rules.d`, `/lib/udev/rules.d` and
     `/usr/lib/udev/rules.d` (`RUN{builtin}` ignored). For an interpreter
     (`/bin/sh script`), the script operand is the target.

   A helper is reported when it is writable, replaceable, or missing in a
   directory the actor can create files in.

   **Append-only (`chattr +a`, `FS_APPEND_FL`) helpers.** A helper file whose
   inode carries the append-only attribute (read with the `FS_IOC_GETFLAGS`
   ioctl) can only be appended to — it cannot be truncated, overwritten, renamed
   or deleted, even by its owner (VM-verified on ext4 and XFS: the owning
   non-root user appended with `>>` but was refused `>` and `mv`). So:
   - a writable append-only **script** (first line `#!`) is still a root path —
     appending a line runs when the script does, so the finding stays CRITICAL
     but the exploit command appends (`>>`) rather than truncates;
   - a writable append-only helper that the config runs as an **interpreter's script
     operand** (udev `RUN+="/bin/sh /path/x"`, `pam_exec.so /bin/sh /path/x`) is a root
     path even with no `#!` line: the interpreter runs every line, including an
     appended one (VM-verified, Ubuntu 16.04: an appended line in a `chattr +a`,
     shebang-less script run by `sh` as root ran as `uid=0`). Reported CRITICAL with
     an appending (`>>`) exploit;
   - a writable append-only **non-script** run directly (e.g. an ELF, or a shebang-less
     text file executed by `execve`, which fails with `ENOEXEC`) is inert — it cannot be
     overwritten and appended bytes never execute — so it is **not reported**;
   - the "replace via a writable parent directory" path is **suppressed** for an
     append-only file, because the rename it relies on is refused;
   - an append-only writable target that cannot be read (so cannot be confirmed a
     script) is reported **LOW, "unconfirmed"**.
6. **`/etc/security/capability.conf` grants.** Each dangerous capability
   granted to a non-root, non-admin user, a group with a non-admin member, or
   `*`, **but only when a PAM file loads `pam_cap.so`** on an uncommented line.
   Without `pam_cap.so` the file is never read, so a grant there is dormant.
7. **fail2ban action hooks (`/etc/fail2ban/`).** `fail2ban-server` runs as root
   (no `User=` in the stock unit) and, when it bans an IP, runs each referenced
   action's `actionban` command as root — which an attacker can trigger (failing
   authentication, or `fail2ban-client set <jail> banip`). A writable action an
   enabled jail loads is therefore root code execution. Reported only when:
   - the server is **running** (its socket or pidfile is present) **or enabled**
     (a systemd `*.wants` symlink, or a SysV `S` rc link); and
   - the action is **actually loaded by an enabled jail** — resolved from the
     merged `jail.conf`/`jail.local`/`jail.d/*` configuration (fail2ban's
     `%(...)s` interpolation, including `%(default/x)s` and `%(__name__)s`, plus
     one level of action `[INCLUDES]`). An unreferenced `action.d` file is never
     loaded, so it is not a finding (LESSONS-LEARNED §1).

   Targets: a writable `action.d/<name>.conf` or `action.d/<name>.local` of a
   loaded action; or a writable `action.d` directory, which lets the actor create
   an active action's `.local` override (or, with a writable jail surface too,
   define and enable a new action). `.local` overrides `.conf`, and fail2ban does
   not validate the owner/mode of its config, so a writable file it reads is
   honoured (VM-verified on CentOS Stream 10 / fail2ban 1.1.0: a referenced
   action's `actionban` ran as uid 0; `action.d/*.local` overrode `*.conf`). The
   victim is the service's `User=` (root by default).

## Severity

Writable, replaceable and creatable targets are computed from the finding
(gains `root`, exec-class command): **CRITICAL**. fail2ban action hooks and
append-only pam_exec/udev script helpers are also **CRITICAL** (code execution
as the service user / root); an append-only writable helper that cannot be
confirmed a script is **LOW, unconfirmed**.

**GRUB targets are HIGH** (`/boot/grub/grub.cfg`, `/boot/grub2/grub.cfg`,
`/etc/default/grub`, `/etc/grub.d` and its scripts). The change only takes effect
after `update-grub`/`grub-mkconfig` and a reboot, which the writer usually cannot
trigger.

`capability.conf` grants (explicit):

| Grant | Severity |
|---|---|
| `^cap_x` (ambient, libcap ≥ 2.49): the capability is held by every program the user runs | the capability's T-06 tier: **CRITICAL** for `all`, `cap_setuid`, `cap_setpcap`, `cap_sys_admin`, `cap_sys_module`, `cap_sys_rawio`, …; **HIGH** for `cap_setgid` |
| `cap_x` (inheritable only): effective only in a program whose file inheritable set also names the capability | **MEDIUM**, gains annotated `(only through a program whose file inheritable set includes cap_x)` |

## Not reported

- Anything `Target.Writers` excludes: read-only mounts; group write by `root`,
  an admin group, or a group with no non-root member; root-owned files.
- `/etc/polkit-1/rules.d` access limited to the `polkitd` account or a
  `polkitd` group with no other non-admin member (stock RHEL/Arch packaging,
  `0700 polkitd:root`).
- Files in a drop-in directory that the consumer ignores (see the table).
- **A writable `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/logrotate.conf` or
  `/etc/logrotate.d/*`, and a writable `/etc/sudoers.d` or `/etc/logrotate.d`
  directory.** sudo and logrotate validate the trust of their own config and
  refuse a file an unprivileged user could alter: sudo ignores a sudoers file that
  is world-writable, not owned by root, or group-writable by a non-root group
  (it honours group-`root` write, but those writers are already root-equivalent
  admins); logrotate is stricter still and refuses any group- or world-writable or
  non-root-owned file. A file planted in a writable drop-in directory is
  attacker-owned, which both refuse. So these are not root paths and are
  suppressed (`configFile.trust`, `configDir.trust`). Verified on Ubuntu, CentOS,
  Kali and AlmaLinux. **POSIX ACL exception:** a named-user POSIX ACL
  granting write on a `root:root` sudoers file *is* honoured by `sudo` (which
  checks `st_mode` only), and `probe` now decodes `system.posix_acl_access` on
  target files (`checks/probe/acl.go`), so that case is flagged as a root path.
- A file finding whose directory was already reported for the same audience.
- `capability.conf` grants when no PAM stack loads `pam_cap.so`; grants to
  `root`, admin users, or UID 0 accounts; `none`; bounding-set drops
  (`!cap_x`); capabilities not on T-06's dangerous list.
- Writable `/etc/security/limits.conf`, `access.conf`, `time.conf`,
  `pwquality.conf`, `faillock.conf` and anything under `limits.d`. These set resource
  limits, login access and time rules, password quality and lockout. Changing them
  weakens defences but runs no code and grants no privilege as root. The files that
  do lead to root stay: `pam_env.conf` (environment such as `LD_PRELOAD` for logins),
  `namespace.conf` (its init script runs as root), `group.conf` (grants groups at
  login), `capability.conf`, and a writable `/etc/security` directory, where those
  files could be created.
- `/etc/modules-load.d`. It can only name kernel modules already installed under
  `/lib/modules`, which only root can write, so it does not run attacker code.
  (`/etc/modprobe.d` is still checked: its `install` lines run commands as root.)
- **fail2ban that bans nothing or runs nothing the actor controls:** the server
  neither running nor enabled; an `action.d` file no enabled jail references; a
  writable `jail.conf`/`jail.local`/`jail.d/*` on its own (the stock actions it
  can enable are root-owned, so it cannot inject an arbitrary command without
  also controlling an action); `fail2ban.conf` (sets logging/socket/db, not a
  command) and `filter.d/*` (failregex only — fail2ban escapes the `<ip>` and
  `<matches>` tags passed to actions, so a crafted filter is not code execution).
- **Append-only helper cases that cannot execute:** a writable append-only
  non-script (appended bytes never run), and the replace-via-parent path for any
  append-only file (the rename is refused).
- `/etc/sudoers` *readability* (T-01), `/etc/ld.so.preload` and
  `ld.so.conf.d` (T-10), cron (T-07), systemd units (T-08), login profiles and
  `rc.local` (T-11), doas (T-16), `sshd_config` (T-20).

## Expected output

Assumed state: `/etc/pam.d/custom-auth` is `0666`, `/etc/udev/rules.d/99-custom.rules`
contains `RUN+="/opt/custom/udev.sh"` where `/opt/custom/udev.sh` is `0777`, and
`/etc/security/capability.conf` grants `cap_setuid` while no PAM file loads `pam_cap.so`
(so the dormant `capability.conf` grant is not reported):

```text
[+] T-18 - Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)
[!] /etc/pam.d/custom-auth is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: prepend pam_permit.so or pam_exec.so to PAM service file to authenticate or run code as root
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /etc/pam.d/custom-auth && chmod go-w /etc/pam.d/custom-auth (or remove it)
      confirm:  namei -l '/etc/pam.d/custom-auth'
      exploit:  sed -i '1i auth sufficient pam_permit.so' /etc/pam.d/custom-auth   # then trigger PAM service (e.g. su -)
[!] /opt/custom/udev.sh is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: is executed as root by systemd-udevd via RUN+= (/etc/udev/rules.d/99-custom.rules)
      who:    any user on the system -> root
      abuse:  restrict write access: chown root:root /opt/custom/udev.sh && chmod go-w /opt/custom/udev.sh (or remove it)
      confirm:  namei -l '/opt/custom/udev.sh'
      exploit:  printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\n' > /opt/custom/udev.sh && chmod +x /opt/custom/udev.sh   # runs as root on matching udev event, then: /tmp/rb -p
```

```text
true   T-18   Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)
```

**`capability.conf` with `pam_cap.so` loaded** (unit test
`TestCapabilityConfAmbientGrantIsCritical`):

```text
[!] /etc/security/capability.conf grants ^cap_setuid to alice (ambient; pam_cap.so loaded by /etc/pam.d/su)
      severity: CRITICAL
```

### Clean

Stock Ubuntu 16.04 and CentOS Stream 10, as root and as uid 1000:

```text
false  T-18   Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)
```

### Error

T-18 never returns `probe.Unavailable`. Unreadable PAM or udev files are
skipped for helper extraction; their own writability is still checked by
`stat`.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.


```sh
find /etc/sudoers /etc/sudoers.d /etc/pam.conf /etc/pam.d /etc/security /etc/polkit-1 /etc/udev \
     /etc/modprobe.d /etc/apt /etc/dnf /etc/yum* /etc/logrotate* /etc/sysctl* \
     /etc/systemd/system.conf* /etc/default/grub /etc/grub.d /boot/grub*/grub.cfg \
     \( -perm -o+w -o -perm -g+w -o ! -user root \) -exec ls -ld {} + 2>/dev/null
grep -rhoE 'pam_exec\.so[^#]*' /etc/pam.d /etc/pam.conf 2>/dev/null       # then ls -l each program
grep -rhoE 'RUN(\{program\})?\+?="[^"]+"' /etc/udev/rules.d /lib/udev/rules.d /usr/lib/udev/rules.d 2>/dev/null
grep -rl '^[^#]*pam_cap\.so' /etc/pam.d /etc/pam.conf 2>/dev/null; grep -v '^#' /etc/security/capability.conf
lsattr /path/to/pam_exec-or-udev-helper 2>/dev/null          # 'a' = append-only (writable only via >>)
# fail2ban: server up? which actions does an enabled jail load? are their files writable?
test -S /var/run/fail2ban/fail2ban.sock && echo running; systemctl is-enabled fail2ban 2>/dev/null
fail2ban-client status <jail>; fail2ban-client get <jail> actions
find /etc/fail2ban/action.d \( -perm -o+w -o -perm -g+w -o ! -user root \) -exec ls -ld {} + 2>/dev/null
```

## Exploit

- Writable sudoers or sudoers.d: add `user ALL=(ALL) NOPASSWD: ALL`, then `sudo -i`.
- Writable PAM file for an attacker-reachable service (`su`, `sshd`, `login`,
  `common-auth`): prepend `auth sufficient pam_permit.so`, then `su -`.
- Writable `pam_exec.so` helper: replace it; it runs as root on the next
  authentication through that stack.
- Writable APT/DNF hook or plugin: runs as root on the next package operation.
- Writable modprobe/udev/sysctl configuration: root code at module load, device
  event or next boot.
- Writable GRUB configuration: kernel options such as `init=/bin/sh`, or commands in
  a `/etc/grub.d` script, after the next `update-grub` and reboot.
- Writable `pam_env.conf`: `LD_PRELOAD` or `PATH` for every login session, root
  included.
- Writable fail2ban action (`action.d/<name>.conf`/`.local`, or the `action.d`
  directory): set `actionban` to your command; it runs as root on the next ban,
  which you can trigger with `fail2ban-client set <jail> banip 192.0.2.1` or by
  failing authentication. `.local` overrides `.conf`.
- Writable append-only (`chattr +a`) pam_exec/udev script helper: `echo
  'payload' >> helper` — the appended line runs when the script does (overwrite
  and rename are refused, so `>>` is the only way in).

## Fix

Restore `root:root` ownership with `0644` for files and `0755` for directories
(`0440` for sudoers files, `0600` for `grub.cfg` where the distribution uses
it). Remove `pam_exec.so`/udev helper programs from writable locations, and
keep `capability.conf` grants out of production unless `pam_cap.so` use is
documented and limited to ambient-free inheritable grants.

## Known limits

- **Service reachability is not checked.** A writable `/etc/pam.d/<name>` is
  reported even if no program uses service `<name>`; a udev helper is reported
  even if the matching device event is not attacker-triggerable.
- **Directory reachability is checked** (`probe.Reach`). A writable file
  inside a directory the actor cannot search (for example `0700 root:root`) is not
  reported, and a `0750 root:G` parent narrows the actor to the members of `G`,
  with the restricting directory named in the evidence. When reachability cannot be
  worked out (a POSIX ACL on a directory, a group not in the local files) the
  finding is kept as the mode bits name it.
- **`@include` chains** in PAM are not followed when deciding whether
  `pam_cap.so` is loaded; any active PAM file that names it counts.
- **fail2ban active-action resolution** follows `%(...)s` interpolation and one
  level of action `[INCLUDES]`, from the statically parsed config; it does not
  query the live server, and does not follow deeper include chains, so a writable
  action reached only through a longer chain may be under-reported (never
  over-reported). Enabled jails are read from the config, not from the running
  server's loaded jail list.
- **Append-only detection** computes `FS_IOC_GETFLAGS` as `_IOR('f', 1, long)`
  using `unsafe.Sizeof(uintptr(0))` (`0x80046601` on 32-bit Linux, `0x80086601` on
  64-bit Linux). When the file cannot be opened (e.g. unreadable to a
  low-privilege scan) or the filesystem does not support the ioctl, the attribute
  is treated as absent and the ordinary writability logic applies.
- The sweep is a curated list, not a walk of all of `/etc`.

## Tests

`writableconfigs_test.go` (35 tests).

**Append-only pam_exec helpers (machine "Late"):**
`TestAppendOnlyPamExecScriptAppends` (writable `+a` script → CRITICAL, `>>`),
`TestAppendOnlyNonScriptSuppressed` (writable `+a` ELF → not reported),
`TestAppendOnlyReplaceViaParentSuppressed` (`+a` file in writable dir → not
reported), `TestAppendOnlyUnreadableIsLowUnconfirmed`,
`TestFsIOCGetFlagsMatchesArch` (`0x80046601` on 32-bit / `0x80086601` on 64-bit).

**fail2ban action hooks (machine "Fail"):**
`TestFail2banWritableActionIsCritical`,
`TestFail2banActionWritableByGroupIsCritical` (members of group `fail2ban`),
`TestFail2banWritableDirPlantsLocalOverride`,
`TestFail2banUnreferencedActionNotReported`,
`TestFail2banInactiveServiceNotReported`, `TestFail2banDisabledJailNotReported`,
`TestFail2banStockLayoutIsClean`.

**Earlier tests:**
`TestStockLayoutIsClean`, `TestEmptySandboxIsClean`,
`TestWorldWritablePamServiceFileIsCritical`,
`TestWorldWritableSudoersDropInDirIsCritical`,
`TestWritableDirSuppressesDuplicateFileFindings`,
`TestGroupWritableByAdminGroupNotReported`,
`TestGroupWritableByUnprivilegedGroupReported`,
`TestWritablePamExecHelperIsCritical`, `TestCommentedPamExecHelperIgnored`,
`TestWritableUdevRunHelperIsCritical`, `TestUdevBuiltinRunIgnored`,
`TestWritableGrubConfigIsHigh`, `TestWritableAptHookDirIsCritical`,
`TestSecurityConfWithoutRootPathNotReported`, `TestSecurityConfWithRootPathReported`,
`TestModulesLoadDirNotReported`,
`TestCapabilityConfDormantWithoutPamCap`,
`TestCapabilityConfCommentedPamCapIsDormant`,
`TestCapabilityConfAmbientGrantIsCritical`,
`TestCapabilityConfInheritableGrantIsMedium`,
`TestCapabilityConfAdminAndHarmlessGrantsIgnored`.
