# T-20 — Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)

ATT&CK: T1556.003 (PAM), also T1548.003 (sudoers), T1546 (event-triggered
execution: udev, APT/DNF hooks). Package: `checks/pkg/writableconfigs`.

## What it looks for

Configuration that root reads and acts on, outside the files T-07 to T-11, T-17
and T-23 already cover. Every target is judged with the mount- and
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
6. **`/etc/security/capability.conf` grants.** Each dangerous capability
   granted to a non-root, non-admin user, a group with a non-admin member, or
   `*`, **but only when a PAM file loads `pam_cap.so`** on an uncommented line.
   Without `pam_cap.so` the file is never read, so a grant there is dormant.

## Severity

Writable, replaceable and creatable targets are computed from the finding
(gains `root`, exec-class command): **CRITICAL**.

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
  Kali and AlmaLinux. **POSIX ACL exception (CHANGE-20):** a named-user POSIX ACL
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
- `/etc/sudoers` *readability* (T-01), `/etc/ld.so.preload` and
  `ld.so.conf.d` (T-10), cron (T-07), systemd units (T-08), login profiles and
  `rc.local` (T-11), doas (T-17), `sshd_config` (T-23).

## Expected output

Captured on Ubuntu 16.04 (2026-12-21), scanning as the non-admin seed user
`zzlinum`. The fixtures were a `0666` `/etc/pam.d/zz-linum-test`, a udev rule
`RUN+="/opt/linumtest/udev.sh"` with a `0777` helper, and
`cap_setuid zzlinum` in `/etc/security/capability.conf` (no PAM file loads
`pam_cap.so` on either VM, so this grant is correctly not reported):

```text
[+] T-20 - Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)
[!] /etc/pam.d/zz-linum-test is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: prepend pam_permit.so or pam_exec.so to PAM service file to authenticate or run code as root
      who:    any user on the system -> root
      abuse:  sed -i '1i auth sufficient pam_permit.so' /etc/pam.d/zz-linum-test   # then trigger PAM service (e.g. su -)
[!] /opt/linumtest/udev.sh is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: is executed as root by systemd-udevd via RUN+= (/etc/udev/rules.d/99-zz-linum.rules)
      who:    any user on the system -> root
      abuse:  printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod +s /tmp/rb\n' > /opt/linumtest/udev.sh && chmod +x /opt/linumtest/udev.sh   # runs as root on matching udev event, then: /tmp/rb -p
```

```text
true   T-20   Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)
```

CentOS Stream 10 produced the same two findings, as root and as `zzlinum`.

**`capability.conf` with `pam_cap.so` loaded** (unit test
`TestCapabilityConfAmbientGrantIsCritical`):

```text
[!] /etc/security/capability.conf grants ^cap_setuid to alice (ambient; pam_cap.so loaded by /etc/pam.d/su)
      severity: CRITICAL
```

### Clean

Stock Ubuntu 16.04 and CentOS Stream 10, as root and as uid 1000:

```text
false  T-20   Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)
```

### Error

T-20 never returns `probe.Unavailable`. Unreadable PAM or udev files are
skipped for helper extraction; their own writability is still checked by
`stat`.

## Confirm by hand

```sh
find /etc/sudoers /etc/sudoers.d /etc/pam.conf /etc/pam.d /etc/security /etc/polkit-1 /etc/udev \
     /etc/modprobe.d /etc/apt /etc/dnf /etc/yum* /etc/logrotate* /etc/sysctl* \
     /etc/systemd/system.conf* /etc/default/grub /etc/grub.d /boot/grub*/grub.cfg \
     \( -perm -o+w -o -perm -g+w -o ! -user root \) -exec ls -ld {} + 2>/dev/null
grep -rhoE 'pam_exec\.so[^#]*' /etc/pam.d /etc/pam.conf 2>/dev/null       # then ls -l each program
grep -rhoE 'RUN(\{program\})?\+?="[^"]+"' /etc/udev/rules.d /lib/udev/rules.d /usr/lib/udev/rules.d 2>/dev/null
grep -rl '^[^#]*pam_cap\.so' /etc/pam.d /etc/pam.conf 2>/dev/null; grep -v '^#' /etc/security/capability.conf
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
- **Directory reachability is checked** (`probe.Reach`, CHANGE-10). A writable file
  inside a directory the actor cannot search (for example `0700 root:root`) is not
  reported, and a `0750 root:G` parent narrows the actor to the members of `G`,
  with the restricting directory named in the evidence. When reachability cannot be
  worked out (a POSIX ACL on a directory, a group not in the local files) the
  finding is kept as the mode bits name it.
- **`@include` chains** in PAM are not followed when deciding whether
  `pam_cap.so` is loaded; any active PAM file that names it counts.
- The sweep is a curated list, not a walk of all of `/etc`.

## Tests

`writableconfigs_test.go` (21 tests; passing locally and on both VMs):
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
