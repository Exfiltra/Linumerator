# T-05 — Setuid binaries in attacker-controlled locations

ATT&CK: T1548.001 (loader-path finding: T1574.006). Package: `checks/pkg/suidscope`.

## What it looks for

T-05 has two sub-checks. Their findings are merged, sorted by path and
de-duplicated on path + evidence (`probe.Dedupe`).

### 1. Planted setuid/setgid binary in a scratch directory (`scratchFindings`)

- **Directories.** `/tmp`, `/var/tmp` and `/dev/shm`. A directory is inspected
  only if it exists, is a directory, and has the "other" write bit. A sticky
  `1777` directory qualifies: the sticky bit stops deletion, not creation.
- **`nosuid` gate.** The directory is skipped if its mount has `nosuid`.
- **Files.** Regular setuid or setgid files are collected recursively, down to
  three directory levels from the scratch root (`maxScratchDepth`). For example,
  `/tmp/a/b/file` is seen; `/tmp/a/b/c/file` is not. Symlinks are skipped.
- **Reporting rules.** Distributions install no setuid binaries in these
  directories, so a hit is reported as probable tampering (a backdoor or a
  staged escalation) for an operator to inspect (`scratchPrivilege`):
  - setuid **and** owner `root`: gains `root`.
  - otherwise, setgid **and** group `root` or an admin group (`sudo`, `wheel`,
    `admin`, `root`): gains `group <name>`.
  - anything else is not reported.
- **Actor** is `any user on the system`.
- **Command** is an inspection command, not an exploit.

### 2. Hostile loader path of a system setuid binary (`loaderPathFindings`)

- **Binaries.** Setuid (not setgid-only) regular files under `/usr/bin`, `/bin`,
  `/usr/sbin`, `/sbin`, `/usr/local/bin` and `/usr/local/sbin`, recursing up to
  the same depth.
- **Loader paths.** For each one, `readelf -d <binary>` is run and every
  `RPATH` / `RUNPATH` entry is parsed from the `[...]` list. `$ORIGIN` is
  expanded to the binary's directory. Relative and empty entries are dropped.
- **Writability.** Each directory that exists is checked with
  `t.Writable(perm, …)`, with victim `root`. It is reported when someone other
  than root can write it (see the writer rules under "Not reported").

The "this directory holds setuid binaries that can be replaced" finding is
**gone**. A writable system bin directory is T-15's finding. The "swap the
binary" idea does not work: a file the attacker drops is owned by the attacker,
so its setuid bit runs as the attacker.

## Severity

| Finding | How | Value |
|---|---|---|
| Scratch, setuid-root | explicit `Sev` | CRITICAL |
| Scratch, setgid to `root`/admin group | explicit `Sev` | HIGH |
| Writable loader path | computed: no capabilities, actor set, victim `root` | CRITICAL |

## Not reported

- **Scratch directory on a `nosuid` mount** (`suidscope.go:71`). On most systemd
  hosts this covers `/dev/shm`, and often `/tmp`.
- **Scratch directory without the world-write bit** (`suidscope.go:68`).
- **Setuid file in a scratch directory owned by someone other than `root`.** It
  runs only as that user (`scratchPrivilege`, `suidscope.go:99-107`).
- **Setgid file in a scratch directory whose group is not `root`, `sudo`,
  `wheel` or `admin`.** This includes groups such as `shadow`, `disk` and
  `docker`.
- **Symlinks** (`suidscope.go:161`).
- **Setgid-only system binaries.** They are not checked for loader paths
  (`suidscope.go:117`).
- **`readelf` missing or failing with no output.** The binary is skipped
  silently (`suidscope.go:121-125`). This is **not** turned into an `error`
  result.
- **Loader-path directory that does not exist** (stat error,
  `suidscope.go:128-131`).
- **Loader-path directory that nobody but root can write**, under the
  mount- and membership-aware `Target.Writers` rules:
  - its mount is read-only (`ro`);
  - group write by group `root`, or by an admin group;
  - group write by a group with no non-root member (explicit member or
    primary GID). A group missing from `/etc/group` is kept.
  World write, and a non-root owner, always count.

## Expected output

### Positive

Assumed host state:

- `/` is `ext4 rw,relatime` with no `nosuid`. `/var/tmp` lives on `/`.
- `/var/tmp` is `1777 root:root`.
- `/var/tmp/.cache/rootsh` is `4755 root:root`.
- `/usr/local/bin/vendortool` is `4755 root:root`. `readelf -d` on it prints the
  line
  `0x000000000000001d (RUNPATH)            Library runpath: [/opt/vendor/lib]`.
- `/opt/vendor/lib` is `0777 root:root`.

Run block:

```text

[+] T-05 - Setuid binaries in attacker-controlled locations
[!] /opt/vendor/lib is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: resolves the libraries of the setuid binary /usr/local/bin/vendortool through a path an attacker controls
      who:    any user on the system -> root
[!] /var/tmp/.cache/rootsh carries setuid in world-writable /var/tmp, which holds no packaged binaries (4755 suid root:root)
      severity: CRITICAL
      effect: a setuid binary in a shared temp directory is almost always planted (a backdoor or staged escalation), not a distribution file
      who:    any user on the system -> root
      abuse:  ls -l /var/tmp/.cache/rootsh; file /var/tmp/.cache/rootsh   # investigate: unexpected setuid binary in a temp dir
```

Summary line:

```text
true   T-05   Setuid binaries in attacker-controlled locations
```

Confirmed findings:

```text
Confirmed findings:
  T-05 /opt/vendor/lib is writable by any user on the system (0777 root:root) -> resolves the libraries of the setuid binary /usr/local/bin/vendortool through a path an attacker controls
  T-05 severity: CRITICAL
  T-05 who:     any user on the system -> root
  T-05 /var/tmp/.cache/rootsh carries setuid in world-writable /var/tmp, which holds no packaged binaries (4755 suid root:root) -> a setuid binary in a shared temp directory is almost always planted (a backdoor or staged escalation), not a distribution file
  T-05 severity: CRITICAL
  T-05 who:     any user on the system -> root
  T-05 abuse:   ls -l /var/tmp/.cache/rootsh; file /var/tmp/.cache/rootsh   # investigate: unexpected setuid binary in a temp dir
       see docs/T-05-setuid-binary-locations.md
```

If `/var/tmp/.cache/rootsh` is also a GTFOBins program, or a copy of one (for
example, a copy of bash), T-04 reports the same file too.

### Other evidence forms

- **Setgid to an admin group.** Assume `/var/tmp/backup` is `2755 root:sudo`.

  ```text
  [!] /var/tmp/backup carries setgid in world-writable /var/tmp, which holds no packaged binaries (2755 sgid root:sudo)
        severity: HIGH
        effect: a setgid binary in a shared temp directory is almost always planted (a backdoor or staged escalation), not a distribution file
        who:    any user on the system -> group sudo
        abuse:  ls -l /var/tmp/backup; file /var/tmp/backup   # investigate: unexpected setgid binary in a temp dir
  ```

- **Both bits, owned by root.** The label is `setuid+setgid` and the mode reads
  `6755 suid+sgid`. It gains `root`, severity CRITICAL.
- **Loader directory writable through a group or its owner.** The evidence
  follows the `Target.Writable` forms:
  - `is writable by members of group <g> (<mode> <owner:group>)`, with
    `who: members of group <g> -> root`;
  - `is writable by group <g> and any other user (…)`;
  - `is owned by <user>, who can rewrite it (…)`, with
    `who: its owner <user> -> root`.
- **`$ORIGIN` entries.** The reported path is the textual expansion. For
  example, `[$ORIGIN/../lib]` on `/usr/bin/x` is reported as `/usr/bin/../lib`.

### Clean

```text

[+] T-05 - Setuid binaries in attacker-controlled locations
```

```text
false  T-05   Setuid binaries in attacker-controlled locations
```

### Error

T-05 never returns `probe.Unavailable`. A missing `readelf` only disables
sub-check 2, silently, and the result can still be `false`. `error` appears only
on a panic: `[error] could not complete: the check panicked: <panic value>`.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.


```sh
findmnt -T /tmp -o TARGET,OPTIONS; findmnt -T /var/tmp -o TARGET,OPTIONS; findmnt -T /dev/shm -o TARGET,OPTIONS
find /tmp /var/tmp /dev/shm -maxdepth 3 -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null
for b in $(find /usr/bin /bin /usr/sbin /sbin /usr/local/bin /usr/local/sbin -type f -perm -4000 2>/dev/null); do
  readelf -d "$b" 2>/dev/null | grep -E 'RPATH|RUNPATH' | sed "s|^|$b: |"; done
ls -ld <each RPATH/RUNPATH directory>
```

## Exploit

```sh
# 1. a root-owned setuid copy of a shell left in a world-writable directory
/var/tmp/helper -p                                           # e.g. a 4755 root copy of bash

# 2. RUNPATH pointing at a writable directory
readelf -d /usr/local/bin/tool | grep -i runpath      # [$ORIGIN/../lib]
gcc -shared -fPIC -o /usr/local/lib/libhelper.so hook.c    # writable dir
/usr/local/bin/tool --version                              # root code execution
```

For case 1, the scanner itself prints only an inspection command (`ls -l …;
file …`). For case 2 the payload is the same as T-10's: a constructor that
`setuid(0)`s and spawns a shell. Here it happens inside a privileged process, so
nothing has to be planted in `ld.so.preload`.

## Fix

```sh
chmod u-s,g-s /var/tmp/helper                 # remove the bit from the stray file (and find out who planted it)
mount -o remount,nosuid,nodev /tmp            # make scratch space inert
chmod 755 /opt/vendor/lib                     # close the writable loader directory
apt-file search libhelper.so                  # or rebuild the tool without RPATH
```

Longer term:

- Give `/tmp`, `/var/tmp` and `/dev/shm` the `nosuid,nodev,noexec` options in
  `/etc/fstab`.
- Put binaries with unusual loader paths in a root-only directory, not a shared
  one.
- A writable system bin directory is reported, and fixed, under T-15.

## Known limits

- **Narrow setgid rule.** In scratch directories, setgid is reported only for
  `root` and the admin groups. A setgid `shadow`, `disk` or `docker` binary
  planted in `/tmp` is missed, even though the comment says "a privileged
  group".
- **Loader check ignores the binary's mount.** `nosuid` is not checked for the
  binary itself, so a writable RUNPATH of a setuid binary on a `nosuid` mount is
  still reported.
- **Loader victim is always `root`.** A setuid binary owned by `alice` with a
  writable RUNPATH is reported `-> root`, CRITICAL.
- **`$ORIGIN` is expanded literally.** glibc restricts `$ORIGIN` expansion for
  set-user-ID programs (see `ld.so(8)`, secure-execution mode). The code does
  not model this, so an `$ORIGIN`-derived finding may not be exploitable.
- **A missing RPATH/RUNPATH directory with a writable parent is missed.** The
  directory must already exist.
- **One binary named per shared directory.** When two setuid binaries share the
  same writable RUNPATH directory, `Dedupe` (path + evidence) keeps only one.
  `sort.Slice` is not stable, so which binary is named can vary.
- **Duplicates on merged-`/usr`.** On a merged-`/usr` host (`/bin ->
  usr/bin`), each setuid binary is visited under both paths. An `$ORIGIN`
  entry can then yield the same directory twice under two spellings
  (`/bin/../lib`, `/usr/bin/../lib`).
- **Scratch walk depth.** The scratch walk stops at three directory levels. The
  `nosuid` test uses the scratch root's mount, not that of any sub-mount.
- **No error when `readelf` is absent.** The result is indistinguishable from a
  clean host (binutils is often not installed).

## Tests

`suidscope_test.go`:

- `TestCleanHostPasses`: stock layout (root-owned setuid `su`, clean scratch dirs) is quiet.
- `TestSetuidInWorldWritableDir`: root `4755` in `/var/tmp` is reported, with actor `any user on the system` and gain `root`.
- `TestSetgidIsReportedToo`: root-owned (group `root`) `2755` in `/tmp` is reported as setgid.
- `TestSymlinkIsIgnored`: a symlink to setuid `su` in `/tmp` is quiet.
- `TestNosuidMountIsIgnored`: the same file on a `nosuid` `/var/tmp` mount is quiet.
- `TestStickyScratchDirWithRootOwnedSetuid`: the sticky `/tmp` does not hide a root setuid file.
- `TestWritableSystemBinDirNotReportedByT05`: a group-writable `/usr/bin` produces no "can be replaced" finding.
- `TestUnprivilegedSetuidInScratchNotReported`: a user-owned setuid file in `/tmp` is quiet.
- `TestPlantedRootSetuidInScratchIsCriticalBackdoor`: root setuid in `/tmp` is CRITICAL and says "planted", with no `-p`/swap framing.
- `TestWritableLoaderPath`: a `0777` `$ORIGIN/../lib` RUNPATH is reported as `/usr/bin/../lib`, "any user".
- `TestReadOnlyLoaderPathIsClean`: a `0755` RUNPATH directory is not reported.
- `TestMissingReadelfKeepsQuiet`: no `readelf` means no finding.

Live-host harness: `tools/selftest/fulltest.sh` (T-05 block plants
`/tmp/st_suidbash`, a root `4755` bash in sticky `/tmp`).
