# linumerator self-test harnesses

Three pairs of scripts that plant real privilege-escalation scenarios on a
**disposable VM** and then remove them. All are distro-aware (Debian/Ubuntu vs
RHEL/CentOS) and end with a drift check.

> **VM only.** These scripts create users and real misconfigurations (writable
> system files, setuid binaries, sudoers/doas rules, weakened sysctls). Run them only
> on a throwaway host, and always run the matching revert script afterwards. All
> scripts need root.

## `impacttest.sh` / `impacttest-revert.sh` — end-to-end impact verification (all 20 checks)

Plants misconfigurations (plus selected negative controls) for every check in
`checks/registry.go` (`T-01`..`T-23`), runs the scanner (`SCAN`), and executes a
**benign, non-destructive OS-level verification** as the stated actor (`IMPACT`) to
confirm whether the stated impact actually occurs on the host. It prints a summary
matrix and calls out any **IMPACT MISMATCH** (`SCAN=PASS` and `IMPACT=FAIL`).

```sh
sudo ./impacttest.sh /path/to/linumerator                        # all 20 checks + auto-revert
sudo ./impacttest.sh /path/to/linumerator --only T-01,T-07,T-21  # subset of checks
sudo ./impacttest.sh /path/to/linumerator --no-wait              # skip waiting for cron tick
sudo ./impacttest.sh /path/to/linumerator --no-revert            # keep state for inspection
sudo ./impacttest-revert.sh                                      # undo + zero-drift check
```

Default binary path is `/opt/linumerator` if none is given. Optional prerequisites
(`gcc`, `setcap`/`getcap`, `readelf`, `docker`, `exportfs`/`nfs-server`, `doas`,
`pamtester`, `udevadm`, `systemd`) are auto-detected without installing packages;
missing prerequisites are reported as `SKIP`.

Safety & isolation:
- Uses only benign canary files (`0400`) and UID marker files under `/opt/st_impact/`.
  No interactive shells, no password changes, no live `sshd` restarts, and raw-syscall
  constructors for `LD_PRELOAD` / `ld.so.preload` tests.
- Runs in two phases: **Phase A** plants non-interfering checks together; **Phase B**
  isolates sensitive/mutually-interfering checks (`T-09`, `T-10`, `T-15d`, `T-17b`,
  `T-20`, `T-21`, `T-23`) and restores each immediately after verification.
- Backs up original modes, sysctls, config files, and `/etc/{passwd,group,shadow,gshadow,subuid,subgid}`
  along with their `-` backup files (per `CHANGE-12`) under `/opt/st_impact/.orig/`.

Test users: `stimp_sudo` (non-admin rule user), `stimp_adm` (`sudo`/`wheel` for `T-03`),
`stimp_low` (unprivileged actor), `stimp_vic` (non-root target victim), and `stimp_mem`
(group-membership user).

Exit status: `0` when zero `SCAN=FAIL` and zero `IMPACT=FAIL`; `1` otherwise.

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
