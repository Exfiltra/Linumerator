# linumerator self-test harnesses

Two pairs of scripts that plant real privilege-escalation scenarios on a
**disposable VM** and then remove them. Both are distro-aware (Debian/Ubuntu vs
RHEL/CentOS) and end with a drift check.

> **VM only.** These scripts create users and real misconfigurations (writable
> system files, setuid binaries, sudoers/doas rules, weakened sysctls). Run them only
> on a throwaway host, and always run the matching revert script afterwards. All
> four need root.

## `fulltest.sh` / `fulltest-revert.sh` — every check (T-01..T-18)

Plants positive cases for every check, plus the known false-positive cases as
"must NOT be flagged" negatives. It does **not** run the scanner: it prints a
manifest saying what each check should and should not report, and which identity can
see it. You run the scanner yourself and compare.

```sh
sudo ./fulltest.sh            # plant + print the manifest
# run the scanner as root (full view), as stt01 (sudo/doas rules, T-01/T-02/T-17),
# and as stsudo (sudo-group foothold, T-03)
sudo ./fulltest-revert.sh     # undo + drift check (exit 0 = zero drift)
```

Test users:

| User | Purpose |
|------|---------|
| `stt01` | sudo and doas **rule** user; kept out of every admin group so T-01/T-17 rules are not suppressed |
| `stsudo` | member of `sudo`/`wheel` for the T-03 token-hijack case |
| `stlow` | plain unprivileged user to run a low-privilege scan |
| `stvic` | cron/service run-as victim (T-07, T-08) |
| `stmem` | group-membership user (T-12, T-15) |

Original modes, sysctl values and a pre-existing `/etc/doas.conf` are saved under
`/opt/st/.orig` and restored by the revert. `fulltest.sh` refuses to run twice (it
checks for `/opt/st/.state`), so the saved originals are never overwritten.

Notes:
- The `PermitEmptyPasswords` case (T-18) is only exercised where `sshd_config` has an
  `Include` for `sshd_config.d` (OpenSSH ≥ 7.3). On older sshd, neither sshd nor the
  scanner reads the drop-in, and the script says so.
- The `/var/log` redirect case (T-07) only matters on Ubuntu, where `/var/log` is
  `0775 root:syslog`; on CentOS it is `0755` and nothing can fire either way.
- The script prints exactly what each check should show; the per-check expected output
  format is in `docs/T-*.md` under "Expected output".

## `selftest.sh` / `selftest-revert.sh` — T-07 and T-15 regression

The older, narrower harness. It plants seven cases, **runs the scanner itself as root**
and grades the output.

```sh
sudo ./selftest.sh /path/to/linumerator     # plant + run + report (exit 0 = all pass)
sudo ./selftest-revert.sh                    # clean up + drift check (exit 0 = zero drift)
```

Default binary path is `/opt/linumerator` if none is given.

| TC | Check | Scenario | Expect |
|----|-------|----------|--------|
| TC1 | T-07 | per-user crontab (0600) runs a world-writable script | detected |
| TC2 | T-07 | root-owned 0755 script in a writable **non-sticky** dir | detected |
| TC3 | T-07 | crontab `PATH=` includes a writable dir + a relative command | detected |
| TC4 | T-15 | a user in the `disk` group | detected |
| TC5 | T-15 | a human user in the `adm` group | detected |
| TC6 | T-07 | root 0755 script in a **sticky** writable dir (`1777`) | **not** flagged |
| TC7 | T-15 | the vendor-default group account (`adm`/`syslog` in `adm`) | **not** flagged |

TC1 needs a root run: the per-user cron spool is `0700 root`.
