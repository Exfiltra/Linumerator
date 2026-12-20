# T-06 — Dangerous Linux file capabilities

ATT&CK: T1548.001. Package: `checks/pkg/capabilities`.

## What it looks for

A file capability is a slice of root granted to one binary and stored in its
`security.capability` xattr. One generous capability is equivalent to root, and
it carries no SUID bit, so T-04 and SUID-only alerting never see it.

**Input.** One `getcap -r` run over the directories in `searchPaths`:

| Group | Directories |
|---|---|
| system binaries | `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin` |
| libraries and helper programs | `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/usr/local/lib` |
| application and data locations | `/opt`, `/srv`, `/home`, `/root`, `/snap` |
| scratch | `/tmp`, `/var/tmp`, `/dev/shm` |

- A directory that does not exist is left out of the command, so `getcap` prints no
  error for it.
- Each directory is resolved with `filepath.EvalSymlinks`; one whose real path was
  already added is skipped. On a merged-`/usr` host (`/bin -> usr/bin`) each binary
  directory is therefore scanned, and reported, once.
- `getcap` is run by absolute path when one of `/usr/sbin/getcap`, `/sbin/getcap`,
  `/usr/bin/getcap`, `/bin/getcap` exists (`getcapBinary`), and through `$PATH`
  otherwise. So a low-privilege run works even when its `$PATH` has no `/usr/sbin`.
- A directory the scanner cannot read (e.g. `/root` as non-root) only adds error text
  to the output; the rest of the run is used.

The output is combined stdout and stderr.

**Parsing** (`parse`, `splitLine`, `parseClause`):

- **Line selection.** A line counts only if its first field starts with `/`.
  Everything else, such as error text, is ignored.
- **Namespaced capabilities.** A line whose capability text contains `[rootid=`
  (libcap ≥ 2.41, e.g. `/x cap_setuid=ep [rootid=1000]`) is skipped. Such a
  capability applies only inside the user namespace whose root is that uid, not on
  the host.
- **Capability text.** The remaining fields form the capability text. A leading
  `=` field is dropped (the libcap < 2.41 form `/x = cap_setuid+ep`). Each
  space-separated clause is parsed separately.
- **Clause split.** A clause splits at the first `=`, `+` or `-`. An empty name
  or `all` means every capability. Otherwise the names are split on commas and
  lower-cased.
- **Effective or permitted.** The flag actions are replayed (`=`, `+` and `-`
  over `e`, `p` and `i`). The clause counts only if `e` or `p` is set at the
  end. Inheritable-only (`cap_x=i`) and removed (`cap_x=-`) clauses are
  ignored.
- **Findings.**
  - All capabilities (`=ep`, `all=ep`) give one finding with evidence
    `carries <clause> (all capabilities)`.
  - Each name in `dangerous` gives one finding per capability with evidence
    `carries <cap> (<clause>)`. So `cap_dac_override,cap_sys_ptrace+ep` yields
    two findings.
- **De-duplication and order.** Findings are de-duplicated on path + evidence.
  Any finding on a `nosuid` mount is then dropped. The rest are sorted by path,
  then by evidence.

**Actor** is always `any user who can execute the file`. A file capability is
gated only by execute permission; no sudo rule or group is involved.

The reported capabilities (`dangerous` in `capabilities.go`):

| Capability | Effect (printed) | Gains (printed after `->`) | Severity |
|---|---|---|---|
| `cap_setuid` | call setuid(0) and become root | root | CRITICAL |
| `cap_setgid` | set its gid to any group, including shadow and docker | a privileged group (disk/shadow/docker), then root | HIGH |
| `cap_setpcap` | grant itself any other capability, cap_setuid included | root | CRITICAL |
| `cap_sys_admin` | mount filesystems, ptrace and reboot: effectively root | root | CRITICAL |
| `cap_sys_module` | load a kernel module, whose code runs as root | root | CRITICAL |
| `cap_sys_rawio` | read and write physical memory | root | CRITICAL |
| `cap_dac_override` | read and write any file, /etc/shadow included | root | CRITICAL |
| `cap_dac_read_search` | read any file, /etc/shadow included | root-level read of any file (e.g. /etc/shadow, then crack offline) | MEDIUM |
| `cap_sys_ptrace` | inject code into any debuggable process, root's included | root | CRITICAL |
| `cap_chown` | hand a protected file to yourself and rewrite it | root | CRITICAL |
| `cap_fowner` | bypass file-ownership checks: chmod or clear the immutable flag on any file, e.g. make /etc/passwd world-writable and add a root user | root | CRITICAL |
| `=ep` / `all` | hold every capability at once, which is unconstrained root | root | CRITICAL |

The `abuse:` line describes what the capability enables **through that binary**
(e.g. `<bin> can attach to a root-owned process and inject code that runs as
root`). It is not a fabricated invocation, because a capability-carrying binary
may not be an interpreter.

## Severity

Severity is **explicit** (`Sev`) on every T-06 finding and comes from the table
above. The computed model is never used.

## Not reported

- **Capabilities not in `dangerous`.** For example `cap_net_raw` (ping, fping,
  mtr-packet), `cap_net_admin` and `cap_net_bind_service` (dumpcap, nmap),
  `cap_sys_nice` (gstreamer), `cap_ipc_lock`, `cap_sys_time`. These ship with
  ordinary packages.
- **Inheritable-only or removed sets** (`grantsEffectiveOrPermitted`).
- **Namespaced capabilities** (`[rootid=N]` suffix) — they do not apply on the host.
- **Any capability on a `nosuid` mount** (`scan`). `nosuid`
  disables file capabilities on exec exactly as it disables the setuid bit.
- **Packaged rootless-container helpers** (`expectedCaps` / `allowlistedCap`):
  - `newuidmap` carrying `cap_setuid`;
  - `newgidmap` carrying `cap_setgid`.

  The binary must be in `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin`. These ship
  this way on RHEL/Fedora. They only write uid/gid maps inside the caller's
  root-granted `/etc/subuid` / `/etc/subgid` range, and they refuse to map 0.
  The allowlist is pinned to basename, capability **and** directory. A copy in
  `/tmp` or `/usr/local/bin`, a look-alike name, a different dangerous
  capability on the helper, or `newuidmap` carrying `cap_setgid`, are all still
  reported. The all-capabilities form (`=ep`) is never allowlisted.
- **Lines whose first field is not an absolute path.**

## Expected output

### Positive

Assumed host state:

- `/` is `ext4 rw,relatime` with no `nosuid`, and `/tmp` is a `nosuid` tmpfs.
- `getcap -r …` prints:

```text
/usr/bin/ping cap_net_raw=ep
/usr/bin/newuidmap cap_setuid=ep
/usr/bin/reader cap_dac_read_search=ep
/usr/local/bin/pycap cap_setuid=ep
/tmp/evilcap cap_setuid=ep
```

Result: `ping` is not dangerous, `newuidmap` is allowlisted, and `/tmp/evilcap`
is on a `nosuid` mount. Two findings remain.

Run block:

```text

[+] T-06 - Dangerous Linux file capabilities
[!] /usr/bin/reader carries cap_dac_read_search (cap_dac_read_search=ep)
      severity: MEDIUM
      effect: read any file, /etc/shadow included
      who:    any user who can execute the file -> root-level read of any file (e.g. /etc/shadow, then crack offline)
      abuse:  /usr/bin/reader can read any file, /etc/shadow included, to crack offline
[!] /usr/local/bin/pycap carries cap_setuid (cap_setuid=ep)
      severity: CRITICAL
      effect: call setuid(0) and become root
      who:    any user who can execute the file -> root
      abuse:  /usr/local/bin/pycap can call setuid(0); if it runs attacker-supplied code it execs a root shell
```

Summary line:

```text
true   T-06   Dangerous Linux file capabilities
```

Confirmed findings:

```text
Confirmed findings:
  T-06 /usr/bin/reader carries cap_dac_read_search (cap_dac_read_search=ep) -> read any file, /etc/shadow included
  T-06 severity: MEDIUM
  T-06 who:     any user who can execute the file -> root-level read of any file (e.g. /etc/shadow, then crack offline)
  T-06 abuse:   /usr/bin/reader can read any file, /etc/shadow included, to crack offline
  T-06 /usr/local/bin/pycap carries cap_setuid (cap_setuid=ep) -> call setuid(0) and become root
  T-06 severity: CRITICAL
  T-06 who:     any user who can execute the file -> root
  T-06 abuse:   /usr/local/bin/pycap can call setuid(0); if it runs attacker-supplied code it execs a root shell
       see docs/T-06-dangerous-file-capabilities.md
```

### Other evidence forms

- **All capabilities.** Assume `getcap` prints `/usr/local/bin/x =ep`.

  ```text
  [!] /usr/local/bin/x carries =ep (all capabilities)
        severity: CRITICAL
        effect: hold every capability at once, which is unconstrained root
        who:    any user who can execute the file -> root
        abuse:  /usr/local/bin/x holds every capability: call setuid(0) and exec a root shell
  ```

- **Old libcap.** `/usr/local/bin/x = cap_setuid+ep` gives evidence
  `carries cap_setuid (cap_setuid+ep)`.
- **Grouped capabilities.** `/usr/bin/x cap_dac_override,cap_sys_ptrace+ep` gives
  two blocks, sorted by evidence:
  - `carries cap_dac_override (cap_dac_override,cap_sys_ptrace+ep)`;
  - `carries cap_sys_ptrace (cap_dac_override,cap_sys_ptrace+ep)`.

### Clean

`getcap` runs but reports nothing dangerous. This includes empty output with
exit status 0, and output that holds only error lines:

```text

[+] T-06 - Dangerous Linux file capabilities
```

```text
false  T-06   Dangerous Linux file capabilities
```

### Error (getcap unavailable)

`getcap` is not at any of the four absolute paths and not on `$PATH`: the
command fails with empty output.

```text

[+] T-06 - Dangerous Linux file capabilities
[error] could not complete: getcap is unavailable: install libcap before trusting this check
```

```text
error  T-06   Dangerous Linux file capabilities
```

No "Confirmed findings" lines are printed for T-06 in this case.

## Confirm by hand

```sh
/usr/sbin/getcap -r /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/lib /usr/lib64 /usr/libexec /usr/local/lib /opt /srv /home /root /snap /tmp /var/tmp /dev/shm 2>/dev/null
findmnt -T <file> -o TARGET,OPTIONS     # nosuid?  -> T-06 ignores it
ls -l <file>                            # who can execute it
```

## Exploit

```sh
# cap_setuid on an interpreter: the shortest root shell on Linux
python3 -c 'import os;os.setuid(0);os.system("/bin/sh")'    # python with cap_setuid

# cap_dac_read_search: read the hashes, then crack offline
getcap /usr/bin/foo                        # cap_dac_read_search=ep
/usr/bin/foo -f /etc/shadow                # whatever file-reading primitive it has
```

Whether `cap_setuid` actually yields root depends on the binary. During
earlier Kali validation, a copy of `python3` with `cap_setuid=ep` gave uid 0. A
copy of `bash` with the same capability did not, because bash drops privileges
at start-up. That is why the abuse line says "if it runs attacker-supplied
code".

`cap_setpcap` matters because it turns *any* capability entry into a
`cap_setuid` entry, so a "harmless" table line still means root.

## Fix

```sh
getcap -r / 2>/dev/null | grep -E 'cap_(setuid|setgid|setpcap|sys_admin|sys_module|sys_rawio|dac_override|dac_read_search|sys_ptrace|chown|fowner)| =ep|all=ep'
sudo setcap -r /usr/local/bin/<binary>                # per binary
```

Then remove the need for the capability. Options:

- give the service a dedicated account;
- add a sudo rule for the one command it must run;
- use a systemd unit with `AmbientCapabilities=` plus `CapabilityBoundingSet=`,
  scoped to that service.

Service-managed ambient capabilities beat an xattr on a world-executable binary.
They disappear with the unit, an interactive shell cannot inherit them, and they
are visible in `systemctl show` rather than hidden in an extended attribute.

## Known limits

- **Search scope is a fixed list.** Binaries outside `searchPaths` (e.g. `/var/lib`,
  `/usr/share`, other mount points) are not searched.
- **Unreadable directories are silent.** A directory the scanner cannot traverse
  (e.g. `/root` or another user's home, for a non-root run) contributes nothing, and
  the result does not say it was skipped.
- **Run time.** `/usr/lib` and `/home` can be large; the check walks them on every run.
- **Paths containing spaces.** Lines are split on whitespace, so the path is
  truncated at the first space. The finding is then reported against the wrong
  path, and the `nosuid` lookup uses the wrong path too.
- **Execute permission is not checked.** The actor
  `any user who can execute the file` is stated, not verified.
- **Fixed list.** Only the eleven capabilities in `dangerous`, plus "all", are
  considered.

## References

- MITRE ATT&CK T1548.001
- `man 7 capabilities`, `man 8 setcap`, `man 8 getcap`
- compare with the process set: `capsh --decode=$(awk '/CapEff/{print $2}' /proc/self/status)`

## Tests

`capabilities_test.go`:

- `TestBenignCapabilitiesPass`: `cap_net_raw`/`cap_sys_nice` lines are quiet, with reason `Not exploitable`.
- `TestNoneffectiveCapabilityIgnored`: `cap_setuid=-` is quiet.
- `TestSetuidCapability`: `cap_setuid=ep` is reported, mentioning `setuid(0)`.
- `TestMultipleDangerousCapabilitiesOnOneBinary`: two clauses on one binary give two findings.
- `TestPermittedOnlyCapabilityCounts`: `cap_sys_module=p` is reported.
- `TestGetcapUnavailableIsNotAFinding`: missing `getcap` is not exploitable, and the reason mentions libcap.
- `TestGarbageLinesIgnored`: non-path and relative lines are ignored.
- `TestEveryDocumentedCapabilityIsKnown`: every `dangerous` entry is `cap_`-prefixed and has an effect and a command.
- `TestGroupedCapabilitiesAreParsed`: `cap_setuid,cap_net_raw=ep` reports `cap_setuid`.
- `TestAllCapabilitiesForm`: `=ep` is reported as "every capability".
- `TestOldLibcapSeparator`: `= cap_setuid+ep` is parsed.
- `TestInheritableOnlyIsNotAFinding`: `cap_setuid=i` is quiet.
- `TestFownerCapabilityReported`: `cap_fowner` is reported with its "bypass file-ownership" effect.
- `TestCapOnNosuidMountSkipped`: a capability on a `nosuid` `/tmp` is quiet.
- `TestCapOnSuidMountReported`: control; the same capability on a normal mount is reported.
- `TestCommaJoinedClauseNotCollapsed`: `cap_dac_override,cap_sys_ptrace+ep` gives one finding each.
- `TestRootCapabilityIsCritical`: `cap_setuid` is CRITICAL, with actor and `root`.
- `TestReadOnlyCapabilityIsMedium`: `cap_dac_read_search` is MEDIUM.
- `TestPackagedUidmapHelpersAllowlisted`: `/usr/bin/newuidmap cap_setuid` and `/usr/bin/newgidmap cap_setgid` are quiet.
- `TestUidmapAllowlistIsPathAndCapPinned`: a wrong path, a wrong capability, a look-alike name or a swapped capability still fire.
- `TestNamespacedCapabilityIgnored`: `cap_setuid=ep [rootid=1000]` is quiet.
- `TestGetcapResolvedFromSbin`: with `/usr/sbin/getcap` present, the check runs it by absolute path and reports its output.

Live-host harness: `tools/selftest/fulltest.sh` (T-06 block sets
`cap_setuid+ep` on `/usr/local/bin/st_cap`).
