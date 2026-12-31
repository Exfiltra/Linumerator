# T-06 — Dangerous Linux file capabilities

ATT&CK: T1548.001. Package: `checks/pkg/capabilities`.

## What it looks for

A file capability is a slice of root granted to one binary and stored in its
`security.capability` xattr. One generous capability is equivalent to root, and
it carries no SUID bit, so T-04 and SUID-only alerting never see it.

**Input.** The shared whole-filesystem walk (`probe.CapabilityFiles`, the same
walk, prunes and per-run cache as T-04's `probe.SetIDFiles`). No external tool is
run: the check reads each file's `security.capability` attribute with
`getxattr(2)` and decodes it in-process, so it needs no libcap on the target and
has no `error` state.

- The walk starts at `/`, never follows symlinks, and does not descend `/proc`,
  `/sys`, `/dev`, or any mount whose type is in `probe.WalkSkipFSTypes`
  (pseudo, network/automount and hypervisor host-share filesystems). `/dev/shm`
  is walked separately for capabilities.
- A file is read when it has an execute bit, **or** when a non-root account owns
  it. The kernel applies file capabilities only at `execve(2)`, which needs an
  execute bit even for root - but a non-root owner can `chmod +x` its own file,
  and `chmod` keeps the capability, so such a file is a real path even at `0644`.
  A root-owned file with no execute bit is skipped (root gains nothing).
- Because symlinks are not followed, a merged-`/usr` host (`/bin -> usr/bin`)
  reports each binary once, under its real path.
- A directory the scanner cannot read (e.g. `/root` as non-root) contributes
  nothing.

**Decoding** (`decodeVFSCap` in `vfscap.go`). The attribute is a
`struct vfs_cap_data` of little-endian u32 words:

| Revision | Size | Contents |
|---|---|---|
| 1 (`0x01000000`) | 12 bytes | magic, permitted, inheritable (capabilities 0-31) |
| 2 (`0x02000000`) | 20 bytes | magic, then permitted/inheritable for 0-31 and 32-63 |
| 3 (`0x03000000`) | 24 bytes | revision 2 plus `rootid` |

- Bit 0 of the magic word is the effective flag: every permitted capability is
  raised at exec.
- An attribute of any other size or revision is ignored: the kernel refuses to
  execute such a file, so it grants nothing.
- **Namespaced capabilities.** A revision-3 attribute whose `rootid` is not 0
  applies only inside the user namespace whose root is that uid, not on the host,
  and is skipped. `rootid` 0 is the host's root and is evaluated normally.
- **Permitted, not inheritable.** A capability counts if it is in the permitted
  set, with or without the effective flag (without it the program can raise the
  capability itself). Inheritable-only capabilities are ignored: an unprivileged
  caller's inheritable set is empty, so they grant nothing.
- **All capabilities.** When every capability `0..cap_last_cap` is permitted
  (what `setcap =ep` writes), one finding is produced instead of one per
  capability. `cap_last_cap` is read from `/proc/sys/kernel/cap_last_cap`, falling
  back to 40 (`cap_checkpoint_restore`).

**Findings.**

- All capabilities give one finding with evidence `carries =ep (all capabilities)`
  (`=p` when the effective flag is clear).
- Each permitted capability in `dangerous` gives one finding, with evidence in
  getcap's notation: `carries cap_setuid=ep`. When the file holds more than that
  one capability its whole set follows, e.g.
  `carries cap_sys_ptrace=ep (cap_dac_override,cap_net_raw,cap_sys_ptrace=ep)`.
  Capabilities with no libcap name are shown by number.
- Findings are de-duplicated on path + evidence and sorted by path, then evidence.

**Confirm and exploit commands** (`exploit.go`). Every finding carries a runnable
`confirm:` command that re-reads the file's capability
(`getcap <file>`, falling back to `getfattr -n security.capability -e hex <file>`
for a host without libcap), so the reader can verify the precondition by hand. A
`exploit:` command is added only when it is guaranteed to run: the carrying binary
is a content-identified interpreter and the capability is **effective** at exec, so
the interpreter holds it the instant it starts.

- The interpreter is recognised by basename (python/perl/ruby, version suffix
  tolerated) first, then by SHA-256 content match against the host's own
  `/usr/bin/python3`, `perl`, `ruby` (size-gated), so a renamed copy
  (`cp /usr/bin/python3 /tmp/x; setcap cap_setuid+ep /tmp/x`) still gets a command.
- A command is given only for the identity and read capabilities (`cap_setuid`,
  `cap_setgid`, `cap_dac_read_search`, `cap_dac_override`), where confirming the
  impact is non-destructive: each runs `id` (showing `uid=0`/`gid=0`) or prints
  `/etc/shadow`. The writing and kernel capabilities (`cap_chown`, `cap_fowner`,
  `cap_setpcap`, the `cap_sys_*`) get no auto exploit line, because confirming them
  would mean writing a sensitive file or loading code; their technique is stated in
  `effect:`/`who:`, with a `setcap -r` fix in the `abuse:` line. An `=ep` (all-capabilities)
  finding on an interpreter is driven through `cap_setuid`.
- For a permitted-only capability, or any non-interpreter binary, there is no
  `exploit:` line - only `confirm:` and the `setcap -r` fix in `abuse:`. A stock interpreter
  does not raise a permitted-only capability, so no fabricated command is printed.

**Actor** is whoever can execute the file (`execActor`), through `probe.Reach`
with root as the victim. `execActor` reads the file's POSIX ACL as well as its
mode bits, and names every audience that can reach it, joined with `; also`:

- **World-executable**, every directory on the way searchable: `any user who can
  execute the file`. Behind a restricted directory, the accounts that get through,
  by name.
- **Owning group**, when it is group-executable. Under a POSIX ACL the mode's
  group bits are the *mask*, so the owning group's true permission (`GROUP_OBJ`
  AND the mask) decides: a `0700 root:grp` file carrying a `u:bob:rx` ACL does
  **not** name `grp` (its members are denied by `GROUP_OBJ ---`), it names `bob`.
  An ordinary group must confer access (`probe.GroupConfersAccess`: not an admin
  group, with a non-root member); a group missing from the local files is kept
  (a directory service may define it), rendered `gid N`.
- **Named ACL users and groups** (`u:bob:rx`, `g:devs:rx`) that `ls` does not
  show; the evidence says the grant came from an ACL.
- **The owner**, when the file is not reachable by group or world, whenever the
  owner is not root - *including* an owner absent from `/etc/passwd` (an LDAP or
  orphaned uid, rendered `uid N`), and *including* a file with no execute bit
  (the owner can `chmod +x` it and keep the capability).
- **Admin and root-group members are kept, not assumed to be root already.** A
  member of `wheel`/`sudo`/`admin`, or of the root group (gid 0), reaches root
  through `sudo` **with a password**; the capability hands it over without one, so
  a member whose password is locked still gains. The evidence says so. Uid-0
  accounts are still dropped.
- **Nobody but root** (`0700` root-owned, or inside a `0700` root directory): not
  reported.

**Weak group actors are rated low.** When the *only* actor is a group whose
non-root members all have a non-interactive shell - the stock gid-0 system
accounts `sync`, `shutdown`, `halt`, `operator`, or any `nologin`/`false` account
- a plain `0750 root:root` capability binary is not a path an ordinary attacker
can take. It is still reported (a process already running as one of those accounts
would gain root), but at **LOW**, with the evidence naming the accounts and saying
why. The moment a real actor is present - a login-capable group member, a named
ACL user, the world bit, or a non-root owner - the finding returns to its full
severity and names that actor. The shell judgement is local to T-06 (it does not
change `probe.CanLogIn`, which other checks rely on).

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
| `cap_setfcap` | set any file capability on any file, e.g. stamp cap_setuid=ep on a copy of an interpreter, then run it | root | CRITICAL |
| `cap_mknod` | create device nodes it owns, e.g. a block device for the root disk, then read (and write) raw disk blocks: every file's contents, /etc/shadow included | raw access to every disk (all file contents, /etc/shadow included), then root | HIGH |
| `=ep` / `all` | hold every capability at once, which is unconstrained root | root | CRITICAL |

The `abuse:` line is the fix (`setcap -r <bin>`). What the capability enables **through
that binary** (e.g. attach to a root-owned process and inject code that runs as root) is
stated in `effect:`/`who:` — not a fabricated invocation, because a capability-carrying
binary may not be an interpreter.

## Severity

Severity is **explicit** (`Sev`) on every T-06 finding and comes from the table
above. The computed model is never used. The one override is the weak-group case
(see Actor): when the only actor is a group of no-login system accounts, the
finding is forced to **LOW** regardless of the capability.

## Not reported

- **Capabilities not in `dangerous`.** For example `cap_net_raw` (ping, fping,
  mtr-packet), `cap_net_admin` and `cap_net_bind_service` (dumpcap, nmap),
  `cap_sys_nice` (gstreamer), `cap_ipc_lock`, `cap_sys_time`. These ship with
  ordinary packages.
- **Inheritable-only sets.**
- **Namespaced capabilities** (revision 3, `rootid` not 0) - they do not apply on
  the host.
- **Malformed attributes** (wrong size or unknown revision) - the kernel will not
  exec the file.
- **Root-owned files with no execute bit** (the kernel never applies the
  capability and root gains nothing), and files only root can execute or reach. A
  **non-root-owned** file with no execute bit is reported, because its owner can
  `chmod +x` it.
- **Any capability on a `nosuid` mount** (`scan`). `nosuid`
  disables file capabilities on exec exactly as it disables the setuid bit.
- **Container image layers** (`/var/lib/docker/overlay2/*/diff/...`,
  `/var/lib/containers/storage/overlay/*/diff/...`), as in T-04. Those belong to
  T-12.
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

- **Stock SSSD helpers** (`stockSSSDHelper` in `sssd.go`). RHEL-family sssd
  ships its privileged children with permitted-only capabilities instead of
  setuid, executable only by the `sssd` service account:

  | Helper in `/usr/libexec/sssd` | Shipped capabilities |
  |---|---|
  | `krb5_child` | `cap_dac_read_search,cap_setgid,cap_setuid=p` |
  | `ldap_child` | `cap_dac_read_search=p` |
  | `selinux_child` | `cap_setgid,cap_setuid=p` |
  | `sssd_pam` | `cap_dac_read_search=p` |

  The skip applies only while every stock property holds, verified on the host:
  - the file is in `/usr/libexec/sssd` under one of the four names;
  - its capabilities are within that helper's shipped set, permitted only (no
    effective flag, no inheritable set);
  - it is root-owned, group `sssd`, with no access for others and no group write;
  - group `sssd` is in `/etc/group` and its only member, explicit or by primary
    GID, is the `sssd` account;
  - the `sssd` account has a system UID (below `UID_MIN` in `/etc/login.defs`,
    default 1000, and not 0) and no login shell.

  Any deviation is reported as usual. Verified live on CentOS Stream 10: stock
  is quiet, while a human user added to group `sssd`, `o+x` on a helper, or an
  effective flag each bring the findings back.

## Expected output

### Positive

Assumed host state:

- `/` is `ext4 rw,relatime` with no `nosuid`, and `/tmp` is a `nosuid` tmpfs.
- All files below are root-owned `0755` in `0755` directories, and carry
  (in getcap's notation):

```text
/usr/bin/ping cap_net_raw=ep
/usr/bin/newuidmap cap_setuid=ep
/usr/bin/reader cap_dac_read_search=ep
/usr/local/bin/python3 cap_setuid=ep
/tmp/evilcap cap_setuid=ep
```

Result: `ping` is not dangerous, `newuidmap` is allowlisted, and `/tmp/evilcap`
is on a `nosuid` mount. Two findings remain. `reader` is not an interpreter, so it
gets only a `confirm:` line; the `python3` copy gets a ready `exploit:` line too.

Run block:

```text

[+] T-06 - Dangerous Linux file capabilities
[!] /usr/bin/reader carries cap_dac_read_search=ep
      severity: MEDIUM
      effect: read any file, /etc/shadow included
      who:    any user who can execute the file -> root-level read of any file (e.g. /etc/shadow, then crack offline)
      abuse:  setcap -r '/usr/bin/reader'   # remove the capability (or remove the binary / move it to a nosuid mount)
      confirm:  getcap '/usr/bin/reader' 2>/dev/null || getfattr -n security.capability -e hex '/usr/bin/reader'
[!] /usr/local/bin/python3 carries cap_setuid=ep
      severity: CRITICAL
      effect: call setuid(0) and become root
      who:    any user who can execute the file -> root
      abuse:  setcap -r '/usr/local/bin/python3'   # remove the capability (or remove the binary / move it to a nosuid mount)
      confirm:  getcap '/usr/local/bin/python3' 2>/dev/null || getfattr -n security.capability -e hex '/usr/local/bin/python3'
      exploit:  '/usr/local/bin/python3' -c 'import os;os.setuid(0);os.system("id")'
```

Summary line:

```text
true   T-06   Dangerous Linux file capabilities
```

Confirmed findings:

```text
Confirmed findings:
  T-06 /usr/bin/reader carries cap_dac_read_search=ep -> read any file, /etc/shadow included
  T-06 severity: MEDIUM
  T-06 who:     any user who can execute the file -> root-level read of any file (e.g. /etc/shadow, then crack offline)
  T-06 abuse:   setcap -r '/usr/bin/reader'   # remove the capability (or remove the binary / move it to a nosuid mount)
  T-06 confirm:  getcap '/usr/bin/reader' 2>/dev/null || getfattr -n security.capability -e hex '/usr/bin/reader'
  T-06 /usr/local/bin/python3 carries cap_setuid=ep -> call setuid(0) and become root
  T-06 severity: CRITICAL
  T-06 who:     any user who can execute the file -> root
  T-06 abuse:   setcap -r '/usr/local/bin/python3'   # remove the capability (or remove the binary / move it to a nosuid mount)
  T-06 confirm:  getcap '/usr/local/bin/python3' 2>/dev/null || getfattr -n security.capability -e hex '/usr/local/bin/python3'
  T-06 exploit:  '/usr/local/bin/python3' -c 'import os;os.setuid(0);os.system("id")'
       see docs/T-06-dangerous-file-capabilities.md
```

### Other evidence forms

- **All capabilities** (`setcap =ep /usr/local/bin/x`):

  ```text
  [!] /usr/local/bin/x carries =ep (all capabilities)
        severity: CRITICAL
        effect: hold every capability at once, which is unconstrained root
        who:    any user who can execute the file -> root
        abuse:  setcap -r '/usr/local/bin/x'   # remove the capability (or remove the binary / move it to a nosuid mount)
  ```

- **Permitted without effective** (`setcap cap_sys_module+p`): `carries cap_sys_module=p`.
- **Several capabilities** (`setcap cap_dac_override,cap_sys_ptrace,cap_net_raw+ep
  /usr/bin/x`) give one block per dangerous capability, sorted by evidence:
  - `carries cap_dac_override=ep (cap_dac_override,cap_net_raw,cap_sys_ptrace=ep)`;
  - `carries cap_sys_ptrace=ep (cap_dac_override,cap_net_raw,cap_sys_ptrace=ep)`.
- **Restricted executor.** A `0750 root:ops` file names `members of group ops`
  (or the members who can reach it) instead of "any user".

### Clean

No executable file carries a dangerous capability that a non-root account can run:

```text

[+] T-06 - Dangerous Linux file capabilities
```

```text
false  T-06   Dangerous Linux file capabilities
```

T-06 has no `error` outcome: it runs no external tool.

## Confirm by hand

Each finding prints a `confirm:` command (and, for an interpreter, an `exploit:`
command) ready to paste. The same checks by hand:

```sh
getcap <file> 2>/dev/null || getfattr -n security.capability -e hex <file>   # the finding's confirm: line
getcap -r / 2>/dev/null                 # sweep, if libcap is installed
findmnt -T <file> -o TARGET,OPTIONS     # nosuid?  -> T-06 ignores it
ls -l <file>; namei -l <file>           # who can execute it, and reach it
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
at start-up. That is why the finding states what the capability enables (via the
`effect` and `gains:` lines) rather than printing a runnable exploit for a
non-interpreter binary.

`cap_setpcap` matters because it turns *any* capability entry into a
`cap_setuid` entry, so a "harmless" table line still means root.

## Fix

```sh
getcap -r / 2>/dev/null | grep -E 'cap_(setuid|setgid|setpcap|setfcap|sys_admin|sys_module|sys_rawio|mknod|dac_override|dac_read_search|sys_ptrace|chown|fowner)|[ ,]=e?p|all=ep'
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

- **Pruned filesystems.** Capabilities on network, automount and hypervisor
  host-share mounts (`probe.WalkSkipFSTypes`) are not searched, the same scope
  decision as T-04.
- **Unreadable directories are silent.** A directory the scanner cannot traverse
  (e.g. `/root` or another user's home, for a non-root run) contributes nothing, and
  the result does not say it was skipped. Such a binary is also unreachable by
  that user, except through a group or ACL the scanner cannot see past.
- **Fixed list.** Only the thirteen capabilities in `dangerous`, plus "all", are
  considered. Narrower ones (e.g. `cap_net_raw`, `cap_sys_time`) are ordinary
  package plumbing and are not reported.
- **Binary behaviour is not modelled.** Whether a capability reaches root depends
  on what the binary lets its caller do (see Exploit); the finding states the
  capability, not a proven exploit.

## References

- MITRE ATT&CK T1548.001
- `man 7 capabilities`, `man 8 setcap`, `man 8 getcap`, `include/uapi/linux/capability.h` (`struct vfs_cap_data`)
- compare with the process set: `capsh --decode=$(awk '/CapEff/{print $2}' /proc/self/status)`

## Tests

`capabilities_test.go` (attribute bytes are supplied through
`probetest.Env.WithXattr`, since a sandbox cannot write `security.*` attributes):

- Decoder: `TestDecodeRealSetcapBytes` (bytes captured from `setcap` on the lab
  VMs: libcap 2.24 writes all 64 bits for `=ep`, libcap 2.6x writes `0..cap_last_cap`), `TestDecodeRevisions` (revisions 1/2/3, high word), `TestDecodeRejectsMalformed`
  (short, long, unknown revision), `TestCapText` (getcap-style grouping, unnamed caps).
- `TestNoCapabilitiesNeedsNoTool`: an empty host is `Not exploitable`, not `error`.
- `TestBenignCapabilitiesPass`, `TestSetuidCapability`, `TestFownerCapabilityReported`.
- `TestMultipleDangerousCapabilitiesOnOneBinary`: one finding per capability, each with its own effect.
- `TestPermittedOnlyCapabilityCounts`, `TestInheritableOnlyIsNotAFinding`.
- `TestAllCapabilitiesForm`, `TestAllCapabilitiesFollowsKernelLastCap`.
- `TestNamespacedCapabilityIgnored` (rootid 1000 quiet; rootid 0 reported), `TestMalformedAttributeIgnored`.
- `TestEveryDocumentedCapabilityIsKnown`: every `dangerous` entry has an effect, a command and a capability number.
- `TestRootCapabilityIsCritical`, `TestReadOnlyCapabilityIsMedium`.
- `TestCapOnNosuidMountSkipped`, `TestCapOnSuidMountReported`.
- `TestNonExecutableFileIgnored` (root-owned), `TestNonExecutableUserOwnedFileReported` (a non-root owner's no-exec cap file), `TestRootOnlyExecutableIgnored`, `TestUnreachableDirectoryIgnored`, `TestGroupExecutableNamesGroup`,
  `TestGroupWithoutMembersIgnored`.
- `TestAdminGroupExecutableReported`, `TestRootGroupExecutableReported`, `TestRootGroupWithoutMembersStillIgnored`: a `wheel`/gid-0 member gains without a password; an empty root group stays quiet.
- `TestRootGroupNologinMemberIsLow`, `TestNologinGroupPlusRealACLUserStaysCritical`: a group whose only members have no login shell is reported at LOW; a real ACL user keeps it CRITICAL.
- `TestACLNamedUserCanExecute`, `TestACLMaskIsNotOwningGroup`: a named-user ACL grant is named; an owning group denied by `GROUP_OBJ` under the mask is not.
- `TestUnresolvedOwnerReported`: a cap binary owned by a uid absent from `/etc/passwd` is named `its owner uid N`.
- `TestSetfcapAndMknodReported`: `cap_setfcap` (CRITICAL) and `cap_mknod` (HIGH) are reported.
- `TestContainerLayerSkipped`, `TestMergedUsrSymlinkNotDoubleCounted`.
- `TestWholeFilesystemIsSearched`: `/etc`, `/var`, `/mnt` and `/dev/shm` are covered.
- `TestPackagedUidmapHelpersAllowlisted`, `TestUidmapAllowlistIsPathAndCapPinned`.
- `TestEvidenceShowsWholeSetOnlyWhenNeeded`.

`exploit_test.go` (the confirm and exploit commands):

- `TestConfirmCommandAlwaysPresent`, `TestConfirmQuotesAwkwardPaths`: every finding has a runnable confirm command, with the path single-quoted.
- `TestExploitForNamedPythonInterpreter`, `TestExploitForRenamedInterpreterByContent`: an interpreter (by name, or by SHA-256 content match) gets the ready exploit one-liner.
- `TestReadCapabilityExploitReadsShadow`: `cap_dac_read_search` on an interpreter reads `/etc/shadow`.
- `TestNoExploitForNonInterpreter`, `TestNoExploitWhenPermittedOnly`, `TestNoInterpreterExploitForWritingCaps`: no fabricated command for an unknown binary, a permitted-only capability, or `cap_chown`/`cap_fowner`.
- `TestAllCapsInterpreterExploitUsesSetuid`, `TestInterpreterKindByName`.

`sssd_test.go`:

- `TestStockSSSDHelpersSkipped`: the CentOS Stream 10 layout is quiet, with or without `sssd` listed as an explicit member.
- `TestSSSDDeviationsStillReported`: an extra group member, a login shell or regular UID on `sssd`, mode `0755`, an extra capability, the effective flag, another helper's capability, or an unknown helper name are all reported.
- `TestSSSDHelperOutsideStockDirReported`, `TestSSSDGroupFromDirectoryServiceReported` (a group not in `/etc/group` cannot be verified, so it is reported as `gid N`).

Live-host harness: `tools/selftest/fulltest.sh` (T-06 block sets
`cap_setuid+ep` on `/usr/local/bin/st_cap`; the harness itself still uses `setcap`
to seed it).
