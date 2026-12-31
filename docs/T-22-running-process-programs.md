# T-22 — Writable binaries and interpreter scripts of running processes

ATT&CK: T1574 (Hijack Execution Flow). Package: `checks/pkg/procprograms`.

## What it looks for
Cron (T-07), systemd (T-08) and SysV/inetd (T-21) cover services named in a unit
or crontab. Vendor agents, supervisor workers and custom root loops, however,
often run a binary or script from `/opt`, `/srv` or `/usr/local` that no unit or
crontab names directly. T-22 walks `/proc/<pid>` for live processes and, for each,
inspects the program it is actually running:

1. **Executable** — the real binary behind `/proc/<pid>/exe`. Reported when the
   binary itself is writable by a non-root audience (`t.WritableFor`), or when it
   is not writable but sits in a writable directory so it can be renamed away and
   replaced (`t.ReplaceableFor`).
2. **Interpreter script** — when the process is a script interpreter, the script
   file it executes. The interpreter family is derived from `argv[0]`
   (`/proc/<pid>/cmdline`), normalising versioned and aliased names
   (`python3.12`, `php8.2`, `perl5.38`, `-bash`, `nodejs`). `/usr/bin/env`
   wrappers are unwrapped past their flags and `KEY=VALUE` assignments. The script
   path is resolved against `/proc/<pid>/cwd` when relative. Only the **first
   positional** script argument is ever taken; inline code and data arguments are
   never treated as files.

3. **Python interpreter library-path hijack** (`pythonInvocation` →
   `probe.Target.PythonHijackFindings`, shared with T-07/T-08). When the running process
   is a CPython interpreter executing a script, the interpreter's loadable modules are
   inspected: a writable stdlib module it loads (the script's top-level `import`s plus
   the startup set), a writable `.pth` file in a site directory, and a writable
   `sys.path` directory. The script path is subject to the same `viaProcFS` and
   PrivateTmp guards as any other target before it is read for its imports. The version
   gate (stdlib modules frozen on CPython 3.11+ are not reported; an undetermined version
   reports nothing) is applied in the shared helper, from the real `/proc/<pid>/exe`
   interpreter path (or `argv[0]` in a non-root scan). See
   `checks/probe/interpimports.go`.

Each finding escalates to the process's **effective UID** (`/proc/<pid>/status`
`Uid:` second field, falling back to the owner of `/proc/<pid>`): root processes
yield root (CRITICAL), a service account yields that account (HIGH). Duplicate
findings from a worker pool (many PIDs running the same program as the same user)
collapse to one (`seenTarget` + `probe.Dedupe`).

## False-positive guards
- **The scanner's own process is skipped.** On a live `/` scan its PID is not a
  target.
- **Containers and chroots are skipped.** `sharesHostRoot` compares the
  `(dev, ino)` of `/proc/<pid>/root` against the inspected `/`. A process with its
  own rootfs (container, chroot) is skipped so its in-container paths are never
  resolved against the host filesystem. A host service using systemd
  `PrivateTmp=true` keeps the same `/` and is still checked. When a non-root scan
  cannot stat `/proc/<pid>/root`, it falls back to comparing the container scope in
  `/proc/<pid>/cgroup` against the scanner's own; the markers include Docker,
  Podman/libpod, Kubernetes, LXC/LXD (`/lxc/`, `lxc.payload.`), containerd, CRI-O
  (`crio-`) and systemd-nspawn/machined (`/machine.slice/`).
- **`/tmp` of another mount namespace is skipped.** A `/tmp` or `/var/tmp` path of
  a process that is not provably in the scanner's mount namespace (a `PrivateTmp=`
  service, `unshare -m`, or any process whose namespace cannot be compared) is not
  checked, because the host file at that path is a different file than the process
  sees (`underPrivateTmp` + `sameMountNS`). Proof is the `/proc/<pid>/ns/mnt` link
  when it can be read (root scan). A non-root scan cannot read another user's
  namespace link (`EACCES`), so it compares `/proc/<pid>/mountinfo`, which stays
  world-readable, against `/proc/self/mountinfo`: mount IDs are unique system-wide
  and a cloned namespace gets fresh IDs for every mount, so only the same namespace
  yields a byte-identical table. Any difference or read failure keeps the path
  skipped, so root and non-root scans agree on host-namespace `/tmp` scripts.
- **Unlinked binaries are never themselves a target.** When `/proc/<pid>/exe` ends
  ` (deleted)` the running inode is gone; what the next start executes is the file
  now at the original path, so that file is inspected instead. An upgraded package
  (new `0755 root` binary) and a deleted temp/`memfd` image (nothing at the path)
  stay quiet; a writable file now at the path is reported with the note *the
  running image was unlinked and this file now at its path is what the next start
  executes*. This matches the non-root view, which cannot read another user's
  `exe` link and falls back to `argv[0]`, so both scans report the same path.
- **Paths relative to the opening process are never resolved.** `/dev/fd/N`,
  `/dev/stdin|stdout|stderr`, `/proc/self/...`, `/proc/<pid>/...`, and any path
  whose symlink resolution passes through `/proc` (checked component by component,
  `viaProcFS`) name the descriptors or binary of whoever opens them. Stat'ed by the
  scanner they would describe the scanner's own files (e.g. its report log on fd 3),
  so such a script (`bash /dev/fd/3`) or `argv[0]` (`/proc/self/exe`) is skipped.
- **Inline code and stdin are never a script.** `sh -c`, `sh -s` (and clusters like
  `-xs`; the script comes from stdin), `python -c/-m`, `perl -e/-E`, `ruby -e`,
  `node -e/-p` (also `-pe`, `--eval=`, `--print=`), `php -r/-R/-B/-E/-a`, `lua -e`,
  `perl -S`/`ruby -S` (script looked up in `PATH`, not resolvable from argv), and a
  bare `awk` program (no `-f`) return no script path, so the token after them —
  even if a writable file of the same name exists in `cwd` — is never stat'ed.
  Short options are parsed the way each interpreter parses them
  (`parseShortCluster`): clusters (`perl -ne`, `perl -lne`, `perl -0777ne`,
  `python -uc`, `php -nr`) and values attached to the flag (`python3 -c"..."`,
  `python3 -mhttp.server`, `ruby -eputs`, `php -r'...'`, `lua -eprint(1)`) are
  recognised, so a trailing data file is never reported as the script.
  Option *values* are also skipped, not mistaken for the script: shell
  `-o/-O`/`--rcfile`, `python -W/-X`, `ruby -C/-r/-E/-I` (`-E` is `--encoding`),
  `perl -I`, `php -c/-d/-z/-S/-t`, `lua -l`, `node -r/-C/--require/--import`;
  attached values (`-Wignore`, `-I/opt/lib`, `-rjson`, `-Mstrict`, `perl -i.bak`)
  consume only their own token. `perl -C` and `python -O` take no separate value,
  so a script after them is still found; `php -f file` / `-ffile` / `-f=file` names
  the script (php strips one `=` before an attached value, also for `-d=`/`-c=`).
  Python 2 `-Q new` and ruby `-X dir` (alias of `-C`) consume the next token.
- **Long options are parsed with both `--name=value` and `--name value` forms**
  (`parseLongOption`). Inline-code names (`php --run/--process-code/--process-begin/
  --process-end`, `node --eval/--print`) yield no script; `php --file=X` /
  `--process-file=X` (or `--file X`) name the script; value options
  (`ruby --encoding/--enable/--disable/--dump/--parser/--backtrace-limit/
  --crash-report/...`, `php --define/--php-ini/...`, `python
  --check-hash-based-pycs`, `node --require/--import/...`) consume the next token
  only when no `=` is present. A long option whose arity is not known (e.g. node
  `--title`, `--redirect-warnings`, `--env-file`, which take the next token as
  their value) yields **no script**: the following token may be its value, and
  reporting the wrong file is worse than missing the script.
- **hidepid.** If other users' `/proc/<pid>` entries are hidden
  (`hidepid=1/2`) and no finding was already confirmed, the check returns
  `probe.Unavailable` (`error`, never a silent `false`) advising a root re-run.

Only a program writable or replaceable by a non-root audience (with reachability
and group suppression) is reported; stock `0755 root:root`
binaries and scripts stay quiet.

## Known limits
- A non-root scan sees a root process's executable only through `argv[0]` (the
  `exe` link is `EACCES`), so a renamed `argv[0]` (e.g. `nginx: master process`)
  yields no executable target in a low-privilege scan; a root scan reads the link.
- A *relative* script path (`python3 real.py`) is resolved through
  `/proc/<pid>/cwd`, which a non-root scan cannot read for another user's process
  (`EACCES`); such a script is then reported only by a root scan.
- `/tmp` scripts are compared through `mountinfo` in a non-root scan; if a mount is
  added or removed between the two reads the tables differ and the path is skipped
  (a false negative for that run, never a false positive).

## Severity
| Condition | Severity |
|---|---|
| Writable/replaceable program of a **root** process | computed: CRITICAL |
| Writable/replaceable program of a non-root service process | computed: HIGH (gains that account) |
| Other users' processes hidden by hidepid, nothing else found | error (Unavailable) |

## Expected output

### Positive — writable root daemon binary (CRITICAL)
Assumed: `/opt/vendor/agentd` is `0777`, run by PID 200 as root.
```
[!] /opt/vendor/agentd is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: is the executable of running process agentd (PID 200, running as root); modifications run as root when the process restarts or re-runs
      who:    any user on the system -> root
```

### Positive — writable interpreter script run by root (CRITICAL)
Assumed: root runs `env PYTHONUNBUFFERED=1 python3.12 -W ignore /opt/jobs/sync.py`
and `/opt/jobs/sync.py` is `0666`.
```
[!] /opt/jobs/sync.py is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: is the interpreter script of running process python3.12 (PID 210, running as root); modifications run as root when the process restarts or re-runs
      who:    any user on the system -> root
```

### Positive — replaceable binary in a writable directory (CRITICAL)
Assumed: `/opt/custom/daemon` is `0755` but `/opt/custom` is `0777`.
```
[!] /opt/custom/daemon sits in directory /opt/custom writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: is the executable of running process daemon (PID 230, running as root); rename and replace it via its writable directory so the replacement runs as root on next start
      who:    any user on the system -> root
      abuse:  restrict write access to /opt/custom: chown root:root /opt/custom && chmod go-w /opt/custom
      exploit:  mv /opt/custom/daemon /opt/custom/daemon.bak && cp /path/to/payload /opt/custom/daemon && chmod +x /opt/custom/daemon   # writable directory /opt/custom allows replacing the running binary even while mapped
```

### Clean
Read-only root daemons and scripts (even with writable data arguments) produce no
finding:
```
false  T-22   Writable binaries and interpreter scripts of running processes
```

### Error
```
[error] could not complete: other users' processes in /proc are hidden (hidepid); run as root to inspect all running process programs
```

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.

`ls -l /proc/<pid>/exe`; `tr '\0' ' ' < /proc/<pid>/cmdline`;
`ps -o pid,euser,cmd -p <pid>`; `ls -ld <program> $(dirname <program>)`.

## Exploit
For a writable script, append a payload; it runs as the process's user on the next
restart or invocation. For a writable binary, overwrite it when the process is
stopped (an in-place write while the binary is mapped fails with `ETXTBSY` unless
it is unlinked first). For a `0755` binary in a writable directory, rename it and
drop a replacement.

## Fix
Make the binary/script and its directory owned by root and not writable by others
(`chown root`, `chmod go-w`). Run vendor agents from a protected path.

## Tests
`procprograms_test.go`:
- `TestCleanSystemProcessesQuiet` — read-only daemon and script, writable data arg → quiet.
- `TestWritableRootDaemonBinaryIsCritical` — `0777` root daemon binary → CRITICAL.
- `TestWritablePythonScriptRunByRootViaEnvIsCritical` — `env`-wrapped python script → CRITICAL.
- `TestRelativeScriptResolvedThroughProcCwd` — relative script resolved via `/proc/<pid>/cwd`.
- `TestReplaceableDaemonInWritableDirReported` — `0755` binary in `0777` dir → replaceable CRITICAL.
- `TestDeletedExeLinkChecksFileNowAtPath` — `(deleted)` exe: the unlinked image is
  never reported; a `0755` upgrade / nothing at the path / `memfd` stays quiet; a
  `0777` file now at the path is CRITICAL in both the root view (`(deleted)` link)
  and the non-root view (no `exe` link, `argv[0]`) (L-02).
- `TestProcRelativePathsNeverResolvedByScanner` — `/dev/fd/3`, `/dev/stdin`,
  `/proc/self/fd/3`, `/proc/1/fd/3`, a symlink into `/proc/self/fd`, and `argv[0]`
  `/proc/self/exe` are never stat'ed; a `/dev/shm` script is still reported.
- `TestAttachedAndClusteredInlineCodeNotMistakenForScript` — attached/clustered
  inline code for python, perl, ruby, node, php, lua and `perl/ruby -S` never report
  the trailing data file or a cwd decoy; clustered flags and attached/separate
  option values still find the real script.
- `TestLongOptionsAndValueFlagsNeverShiftTheScript` — php `--run=`/`--process-*=`,
  node value/unknown long options, python2 `-Q`, ruby `-X`/`--encoding`/
  `--crash-report`, unknown long options never report the data file; `php
  --file[=]`, `--process-file=`, `--define[=]`, `-f=`, `-d=`, `-c=`, python2 `-Q`,
  python `--check-hash-based-pycs[=]`, ruby `-X`, `--encoding[=]`, `--disable`,
  `--backtrace-limit=`, node boolean/`=`/`--require` still find exactly the real
  script.
- `TestInlineCodeAndAwkProgramNotMistakenForScript` — `-c`/`-m`/inline-awk tokens never stat'ed as files.
- `TestContainerProcessInSeparateRootOrCgroupSkipped` — container process (separate root / cgroup) skipped.
- `TestCrioAndLxdCgroupProcessesSkippedInFallback` — CRI-O, LXD and nspawn cgroup scopes skipped in the non-root fallback.
- `TestTmpScriptOfProcessInOtherMountNSSkipped` — `/tmp` script of a process in another mount namespace skipped; same-namespace `/tmp` still reported.
- `TestTmpScriptSameMountNSProvenByMountinfoWhenNsLinkUnreadable` — namespace links
  unreadable (non-root): identical `mountinfo` reports the `/tmp` script; a
  `PrivateTmp` table, or an unreadable `mountinfo` on either side, skips it (L-03).
- `TestShellOptionFormsResolveRealScript` — `+o`/clustered `-eo`/`+x` option tokens not taken as the script; the real script still found.
- `TestShellOptionValueNotMistakenForScript` — `-o pipefail` value not taken as the script.
- `TestShellStdinScriptArgsNotReported` — `bash -s`/`-xs` argument (stdin script) not reported.
- `TestPerlAndRubyOptionValues` — `perl -C` and `ruby -E UTF-8` option handling; the script still found.
- `TestNonRootProcessEscalatesToThatUserHigh` — non-root process writable script → HIGH gaining that account.
- `TestWorkerPoolDeduplicatedToSingleFinding` — duplicate worker PIDs → one finding.
- `TestHidePIDNonRootReturnsUnavailable` — hidepid for non-root with nothing visible → Unavailable (error).
- `TestProcPythonStdlibModuleHijack` — a running python3.12 process + writable non-frozen stdlib module → reported; the writable frozen `os.py` is not.
- `TestProcPythonCleanStdlibQuiet` — a read-only stdlib module imported by the process → clean.
