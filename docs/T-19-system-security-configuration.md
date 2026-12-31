# T-19 — System security configuration

No single ATT&CK technique (host security configuration). Package:
`checks/pkg/sysconfig` (entry point `sysconfig.Check` -> `scan`).

This check covers three posture surfaces: kernel sysctls (including ASLR), Mandatory
Access Control (SELinux/AppArmor) enforcement, and `login.defs` defaults.

## What it looks for

T-19 reads `/proc/sys`, `/sys` and `/etc` directly, without running external
binaries. Every finding is a host-configuration note (`Actor` and `Gains` empty, so
no `who:` line) with an explicit severity.

### 1. Kernel sysctls (`/proc/sys`)

| Path | Reported when | Severity | What a local user gains |
|---|---|---|---|
| `fs/protected_symlinks` | `0` | MEDIUM | Plant a symlink in a shared sticky directory (`/tmp`); a root process that follows a predictable name there is redirected to a file of the attacker's choosing. |
| `fs/protected_hardlinks` | `0` | MEDIUM | Hard-link to a file they do not own (a setuid binary, a root-owned file), keeping a vulnerable copy alive or redirecting a root write. |
| `fs/suid_dumpable` | `1` (debug) | HIGH | Crash a setuid program and read its core dump, which can hold password hashes or key material. |
| `kernel/randomize_va_space` | `0` (ASLR off) | LOW | Address-space layout randomisation is off, making memory-corruption exploits far more reliable. |

### 2. Mandatory Access Control (SELinux / AppArmor)

- **SELinux:** reads `/sys/fs/selinux/enforce` (`1` enforcing, `0` permissive). If that
  file is absent, falls back to `SELINUX=` in `/etc/selinux/config`.
- **AppArmor:** reads `/sys/module/apparmor/parameters/enabled`; when `Y`, reads
  `/sys/kernel/security/apparmor/profiles` (readable+empty → MEDIUM; readable+non-empty
  → active; unreadable, the normal non-root case → treated as active).
- **Result:** one MEDIUM finding when neither is enforcing and the MAC state could be
  inspected.

### 3. World-writable default `UMASK` (`/etc/login.defs`)

| Condition | Severity | Why |
|---|---|---|
| `UMASK` leaves the world-write bit open (e.g. `000`, `020`) | HIGH | New files and home directories are created writable by every local user. |

## Not reported

| Item | Why |
|---|---|
| `kernel.yama.ptrace_scope` | T-03 reports the exploitable case (sudo session tokens present). |
| `fs.suid_dumpable = 2` | The Ubuntu/RHEL default; dumps are root-only or go to a root crash handler. |
| `kernel.randomize_va_space = 1` | Library randomisation is still on; only `0` is reported. |
| `kernel.kexec_load_disabled`, `kernel.sysrq`, `fs.protected_regular`, `fs.protected_fifos`, `vm.mmap_min_addr`, `kptr_restrict`, `dmesg_restrict`, unprivileged BPF, user namespaces, `perf_event_paranoid` | Need root or a console, only widen kernel attack surface, or are narrow `/tmp` tricks already covered by the symlink/hardlink protections. |
| Mount options (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/boot`) | `noexec` is trivially bypassed; users cannot create root setuid files or device nodes; `/boot` is root-only. |
| `/proc` without `hidepid` | The real risk — credentials on other users' process command lines — is reported with evidence by **T-17** (`/proc/<pid>/cmdline`). |
| `UMASK 022`, `ENCRYPT_METHOD`, `PASS_MIN_LEN` | The stock default, or decided by PAM on current systems. |

## Expected output

### Positive

```
[+] T-19 - System security configuration (kernel sysctls, ASLR, SELinux/AppArmor, login.defs)
[!] /proc/sys/fs/protected_symlinks is 0 (expected: 1)
      severity: MEDIUM
[!] /proc/sys/fs/suid_dumpable is 1 (debug mode; expected: 0 or 2)
      severity: HIGH
[!] /proc/sys/kernel/randomize_va_space is 0 (ASLR disabled; expected: 2)
      severity: LOW
[!] /sys/fs/selinux/enforce is 0 (SELinux is in permissive mode, logging denials without blocking them)
      severity: MEDIUM
[!] /etc/login.defs sets UMASK 000 (leaves world-write bit unmasked; expected: 022 or stricter)
      severity: HIGH
```

### Clean

Stock Ubuntu 16.04 (AppArmor enforcing, ASLR 2, link protections on, `UMASK 022`) and
CentOS Stream 10 (SELinux enforcing) are clean, as root and as a normal user:

```
false  T-19   System security configuration (kernel sysctls, ASLR, SELinux/AppArmor, login.defs)
```

### Error (`Unavailable`)

When no kernel sysctl is readable, the MAC state cannot be inspected, and
`/etc/login.defs` cannot be read (for example inside a restricted container):

```
[error] could not complete: kernel sysctls, /sys MAC state and /etc/login.defs are all unreadable; cannot evaluate system security configuration
```

If at least one surface is readable, the check evaluates what it can and returns a
verdict rather than `error`.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `cat <path>` for sysctl, SELinux/AppArmor
status files, and `/etc/login.defs` (reading the setting's value directly rather than
`namei -l`), or `{ getenforce 2>/dev/null || true; }; { grep -H . /sys/module/apparmor/parameters/enabled 2>/dev/null || echo 'AppArmor not enabled'; }`
when neither SELinux nor AppArmor is enforcing.


```sh
sysctl fs.protected_symlinks fs.protected_hardlinks fs.suid_dumpable kernel.randomize_va_space
cat /sys/fs/selinux/enforce /sys/module/apparmor/parameters/enabled 2>/dev/null
grep -E '^[[:space:]]*UMASK' /etc/login.defs
```

## Fix

```sh
# /etc/sysctl.d/99-security.conf
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.suid_dumpable = 0
kernel.randomize_va_space = 2
```
Then `sysctl --system`. Enable SELinux (`SELINUX=enforcing`) or AppArmor
(`systemctl enable --now apparmor`), and set `UMASK 022` or stricter in `/etc/login.defs`.

## Known limits

- **Live values only.** `/etc/sysctl.conf` and `/etc/sysctl.d` are not parsed, so a value
  set with `sysctl -w` that would revert on reboot is judged as it is now.
- **No proof of a vulnerable root process.** With the link protections off, the attack
  still needs a root process that uses predictable names in a shared directory; the
  finding reports the missing protection, not that such a process exists.
- **PAM overrides.** `pam_umask.so` can override the `login.defs` `UMASK`.
- **AppArmor complain mode, non-root.** A non-root scan cannot tell enforcing profiles
  from complain-only profiles.

## Tests

`checks/pkg/sysconfig/sysconfig_test.go`:

- `TestAllInputsMissingIsUnavailable`, `TestCorruptSysctlWithNothingElseIsUnavailable`:
  `error` only when no surface is readable.
- `TestSecureSysctlsAloneClean`, `TestSecureAcrossAllSurfacesClean`: secure values clean.
- `TestLinkProtectionsOffAreMediumAndOmitWhoLine`: both link protections off → two
  MEDIUM, no `who:` line.
- `TestSuidDumpableOnlyDebugModeReported`: `1` HIGH, `2` silent.
- `TestASLRReportedOnlyWhenDisabled`: `0` LOW; `1` and `2` silent.
- `TestRemovedSysctlsNotReported`: every removed sysctl at its weakest value → nothing.
- `TestSELinuxPermissiveAndConfigFallback`,
  `TestSELinuxConfigEnforcingAndPermissiveWhenSysAbsent`,
  `TestAppArmorEnabledUnreadableProfilesCleanAndEmptyProfilesMedium`,
  `TestNeitherMACActiveWhenSysInspectable`: MAC states.
- `TestLoginDefsWorldWritableUmaskHighOnly`, `TestRemovedLoginDefsItemsNotReported`: UMASK.
- `TestAllThreeSurfacesInsecureAreMergedIntoOneCheck`: a sysctl, ASLR, MAC and UMASK
  finding all come from the single merged check.
