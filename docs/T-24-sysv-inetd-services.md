# T-24 — Writable SysV init scripts and inetd/xinetd configuration and server binaries

ATT&CK: T1037 (Boot or Logon Initialization Scripts), T1543 (Create or Modify System
Process). Package: `checks/pkg/sysvinit`.

## What it looks for
Service-start surfaces that run as root and are still honoured on a systemd host, which
T-08 (native units) and T-11 (rc.local) do not cover:

1. **Writable `/etc/init.d` scripts.** On a systemd host, `systemd-sysv-generator` turns an
   LSB init script into a generated unit whose `ExecStart` is `/etc/init.d/<name> start`,
   so a writable script runs as root when the service starts. The execute bit is required.
   `rc.local` is left to T-11. Two refinements:
   - **Boot vs start.** The effect says "at boot" only when an `/etc/rc{2,3,4,5,S}.d/S??<name>`
     link exists; otherwise "when the service is started (not at boot)".
   - **Native unit takes precedence.** The generator skips a script when a native unit (or a
     mask) named `<name>.service` exists in `/etc/systemd/system`, `/run/systemd/system`,
     `/lib/systemd/system` or `/usr/lib/systemd/system`, and `service`/`invoke-rc.d` then call
     the native unit. Such a script runs only if root invokes `/etc/init.d/<name>` directly,
     so it is reported **LOW**. This applies only on a systemd host (`/run/systemd/system`
     present); on a SysV-init host the script is the service.
2. **Writable inetd configuration** (`/etc/inetd.conf`, `/etc/inetd.d/*`). Each active line
   names a server program inetd runs, often as root, on connection.
3. **Writable xinetd configuration** (`/etc/xinetd.conf`, the files and directories it
   includes, and an included drop-in directory itself, where one new file is enough). The
   effect says "as root" when the file's `user` attribute is exactly `root` or `0`.
   **Only what xinetd actually loads is considered** (`xinetdConfig` / `parseXinetdFile`,
   mirroring openSUSE/xinetd `parse.c`, `parsesup.c`, `includedir.c`, `confparse.c`,
   `options.c`, `init.c`):
   - **Root file.** A running xinetd's `-f <file>` (from `/proc/<pid>/cmdline`; the last `-f`
     wins) or `/etc/xinetd.conf` (no `-f`, or no xinetd running: the file the next start
     reads).
     - **Absent** root file: nothing is loaded and nothing is reported. xinetd exits at
       start-up without its configuration (`init.c` "couldn't get configuration. Exiting..."),
       and a failed SIGHUP reconfiguration keeps the old services.
     - **Present but unreadable by the scanning user** (for example a `0600` file in a
       low-privilege scan): its includes cannot be seen, so the stock layout
       (`includedir /etc/xinetd.d`) is assumed rather than going quiet. A relative `-f` path
       is treated the same way.
   - **Entries.** Lines that are blank or whose first non-blank character is `#` are
     skipped. A `#` later in a line is **not** a comment. Between entries, a line whose
     first token is:
     - `include <file>` or `includedir <dir>` pulls that file, or the files of that
       directory, in recursively (directives in included files are followed; loops end).
     - `service <name>` or `defaults` starts an entry, but only if the **next line is a lone
       `{`**. A one-line `service x {` or `defaults {` is rejected.
     - Anything else (or a rejected entry) is a bad entry, and every line up to the next
       lone `}` is skipped, including any `include`/`includedir` in that span.
     An entry ends at a lone `}`; braces inside attribute values are ignored.
   - **Services xinetd drops.** A service is dropped when:
     - it has an attribute line that does not parse (`name OP values`, with a blank before
       the operator, so `user=root` fails);
     - `disable` is set to anything other than `no` (`yes` disables it; any other value is a
       parse error);
     - it lacks any of `socket_type`, `wait`, `user`, `server` (`service_attr_check`;
       `user`/`server` are not required for `INTERNAL`).
     A single-valued attribute keeps its first setting and needs exactly one value, so
     `server = /x # note` sets no server.
   - **`defaults` blocks in every loaded file**, included drop-ins as well, feed the global
     `enabled`/`disabled` lists:
     - only the first `defaults` block of each file is parsed;
     - names accumulate with any operator (`=`, `+=` and even `-=` add);
     - the lists are applied after the whole configuration is parsed and matched against
       the service `id` (default: its name). With an `enabled` list, only listed services
       survive.
   - A drop-in directory that nothing includes is never read. With a readable `xinetd.conf`
     that has no `includedir /etc/xinetd.d`, nothing under `/etc/xinetd.d` is reported: not a
     writable drop-in, not a writable directory, not a writable drop-in server (S-08,
     `docs/reviews/REVIEW-impacttest-ext.md`). A non-stock `includedir` (e.g.
     `/srv/xinetd.local`) is followed.
   - `includedir` reads only regular files and skips names containing a dot or ending in a
     tilde (xinetd.conf(5): "excluding files with names containing a dot ('.') or ending with
     a tilde ('~')").

4. **Writable or replaceable server binaries referenced by active inetd/xinetd services.**
   Even when the config file itself is `0644 root:root`, each enabled service line names the
   program the daemon executes on connection (inetd field 6, xinetd `server =`). That binary
   (and, when it is `/usr/sbin/tcpd`, the real server passed in `server_args` / argv; and an
   interpreter's script argument) is checked with `t.WritableFor` / `t.ReplaceableFor` against
   the service's configured `user`. Refinements:
   - **Numeric `user`.** inetd and xinetd accept a numeric UID (`user = 1001`); it is resolved
     to the account name (`resolveUser`) so ownership and the victim are compared like-for-like
     — a service user's own binary is not reported against them.
   - **xinetd `defaults {}`.** A service switched off by any loaded `defaults` block (named in
     `disabled = …`, or missing from an `enabled = …` list) is skipped, as is a service with
     `disable = yes`. See item 3.
   - **argv[0] and interpreter flags.** In `inetd.conf` the first argument after the server
     path is argv[0] (even when written as an absolute path) and is dropped. For an interpreter
     server, inline code / module / stdin (`-c`, `-e`, `-m`, shell `-s`) ends the search, and
     shell option values (`-o`/`-O`, `--rcfile`) are skipped — but these shell-only rules do
     not apply to `python -O` and the like, so a real script after them is still found.
   - Disabled (`disable = yes`), `internal` services, and non-absolute server paths are skipped.
   - **Kernel pseudo-paths are never a target** (`viaProcFS`, S-01): `/proc/*`, `/dev/fd/*`,
     `/dev/stdin`, `/dev/stdout` and `/dev/stderr`. A path that reaches `/proc` through a
     symlink (e.g. `/run/x -> /proc/self/fd`) is caught too, because symlinks are walked
     component by component. A line such as
     `9998 stream tcp nowait root /bin/sh sh /dev/stdin` makes the child read its script from
     the socket; stat-ing `/dev/stdin` from the scanner describes the *scanner's* own stdin
     (or report log for `/dev/fd/3`). Verified live before the fix: a low-privilege scan run
     with stdin redirected from its own file reported `/dev/stdin is owned by vagD1 ... -> root`.

inetd and xinetd read their configuration at start-up and on SIGHUP (inetd(8): "rereads its
configuration file when it receives a hangup signal"; xinetd(8): SIGHUP "causes a hard
reconfiguration"), not per connection. The effect therefore says the change applies after
the next reload, restart or boot. When no `inetd`/`xinetd` process is running the
configuration is inert and the finding is **LOW**.

Only a script or config writable by a non-root audience (`t.Writable` / `t.CanCreateIn`,
with CHANGE-10 reachability and CHANGE-18 group suppression) is reported; the stock
`0755`/`0644 root:root` layouts stay quiet.

## Severity
| Condition | Severity |
|---|---|
| Writable init script, no native unit (or non-systemd host) | computed: CRITICAL (runs as root) |
| Writable init script shadowed by a native `<name>.service` | LOW |
| Writable inetd/xinetd config, daemon running | computed: CRITICAL for a root service |
| Writable inetd/xinetd config, daemon not running | LOW (inert) |

## Expected output

### Positive — world-writable init script without an rc S-link (CRITICAL)
```
[!] /etc/init.d/vtest is writable by any user on the system (0777 root:root)
      severity: CRITICAL
      effect: add a command to an init script that runs as root when the service is started (no /etc/rcN.d S-link, so not at boot)
      who:    any user on the system -> root
```

### Shadowed by a native unit (LOW)
```
[!] /etc/init.d/ssh is writable by any user on the system (0777 root:root)
      severity: LOW
      effect: add a command to an init script that systemd does not run: native unit /lib/systemd/system/ssh.service takes precedence, so it runs only if root invokes /etc/init.d/ssh directly
```

### Clean
Stock `/etc/init.d` scripts (`0755 root:root`), no writable inetd/xinetd config → `false`.
A host with no init.d/inetd/xinetd at all (CentOS Stream 10) → `false`.

## Confirm by hand
```sh
ls -l /etc/init.d/ /etc/xinetd.d/ /etc/inetd.conf 2>/dev/null
systemctl cat <name>          # SourcePath=/etc/init.d/<name> means the SysV wrap is in use
ls /etc/rc?.d/ | grep <name>  # an S?? link means it starts at boot
pgrep -x inetd; pgrep -x xinetd
```

## Fix
Restore `root:root` ownership and `0755` (scripts) / `0644` (config) permissions; remove
world/group write. Prefer native systemd units over SysV scripts where possible.

## VM verification
- 2026-12-26, Ubuntu 16.04: the generated `/run/systemd/generator.late/apparmor.service`
  carries `SourcePath=/etc/init.d/apparmor` and `ExecStart=/etc/init.d/apparmor start`; a
  `0777 /etc/init.d/vtest` was reported CRITICAL. CentOS Stream 10 has no `/etc/init.d`.
- 2026-12-27 (`docs/reviews/VERIFICATION-pending-items-2026-12-27.md`, C1): an unprivileged
  user rewrote a `0777` LSB script with no native unit; `systemctl start` ran the payload as
  uid 0. Writable xinetd drop-in with `user = root` reported CRITICAL (xinetd not installed:
  config-only).
- 2026-12-27, Ubuntu 16.04 (live verification of the refinements above):
  - **Native-unit precedence:** `0777 /etc/init.d/pv_shadow` shadowed by a native
    `/etc/systemd/system/pv_shadow.service` — `systemd-sysv-generator` skipped it
    (`/run/systemd/generator.late/pv_shadow.service` absent), `systemctl start pv_shadow`
    ran the native unit, and T-24 reported **LOW** (`native unit ... takes precedence`).
  - **Boot S-link vs no S-link:** `0777 /etc/init.d/pv_boot` with `/etc/rc2.d/S99pv_boot`
    generated `/run/systemd/generator.late/multi-user.target.wants/pv_boot.service` and
    reported **CRITICAL** (`at boot (S-link in /etc/rcN.d)`). `0777 /etc/init.d/pv_noboot`
    without an S-link had no `multi-user.target.wants` link and reported **CRITICAL**
    (`no /etc/rcN.d S-link, so not at boot`).
  - **xinetd/inetd inert vs running, ignored names, `user` matching:** with no daemon
    running, `0666 /etc/inetd.conf`, `0666 /etc/xinetd.d/pv_xin` (`user = root`), and
    `0666 /etc/xinetd.d/pv_sub` (`user = rootless`, described as `configured user`, not
    `root`) all reported **LOW** (`inert`); `pv_xin.rpmsave` and `pv_xin~` were skipped.
    With a running process (`comm=xinetd`), `pv_xin` and `pv_sub` elevated to **CRITICAL**
    with the reload/restart/boot wording.
  - All compiled `sysvinit` unit tests (`pkg_sysvinit.test`) passed as root on both Ubuntu
    16.04 and CentOS Stream 10; `fulltest.sh` → scan → `fulltest-revert.sh` on Ubuntu 16.04
    reported `/etc/init.d/st_t24` **CRITICAL** (`not at boot`) and restored **ZERO DRIFT**.

## Tests
`sysvinit_test.go`:

| Test | What it proves |
|------|----------------|
| `TestCleanInitdQuiet` | stock `0755 root:root` init scripts → `false` |
| `TestWorldWritableInitScript` | `0777` script, no S-link → CRITICAL, "not at boot" |
| `TestInitScriptEnabledAtBoot` | S-linked `0777` script → CRITICAL, "at boot" |
| `TestInitScriptShadowedByNativeUnitIsLow` | `0777` script + `ssh.service` on a systemd host → LOW |
| `TestInitScriptNativeUnitIgnoredWithoutSystemd` | same without `/run/systemd/system` → CRITICAL |
| `TestNonExecutableInitScriptIgnored` | writable non-executable file → not reported |
| `TestRcLocalLeftToT11` | `/etc/init.d/rc.local` → not reported here |
| `TestWritableXinetdDropIn` | `0666` root xinetd service, no xinetd running → LOW, inert |
| `TestWritableXinetdDropInWithRunningXinetdIsCritical` | same with xinetd running → CRITICAL |
| `TestXinetdIgnoredFileNamesSkipped` | `telnet.rpmsave`, `telnet~` → not reported |
| `TestXinetdUserSubstringNotRoot` | `user = rootless` → not described as root |
| `TestWritableXinetdDirectory` | world-writable `/etc/xinetd.d` → "new xinetd service" |
| `TestWritableInetdConf` / `TestWritableInetdConfWithRunningInetdIsCritical` | `0666 /etc/inetd.conf` → reported; CRITICAL with inetd running |
| `TestReadOnlyXinetdConfigWithWritableServerBinaryReported` | `0644` xinetd config but writable `server =` binary → reported |
| `TestDisabledXinetdServiceWithWritableServerQuiet` | `disable = yes` service with a writable server binary → quiet |
| `TestReadOnlyInetdConfWithTcpdWrappedWritableServerReported` | `0644` inetd.conf, `tcpd`-wrapped writable real server → reported |
| `TestNumericXinetdUserOwningItsServerIsQuiet` | `user = 1001` (bob) owning its own server binary → quiet |
| `TestXinetdDefaultsDisabledAndEnabledLists` | service off via `defaults` `disabled`/`enabled` → quiet; in `enabled` → reported |
| `TestInetdAbsoluteArgv0NotTakenAsScript` | absolute argv[0] decoy not treated as the script → quiet |
| `TestShellOnlyOptionsDoNotAffectPython` | `python3 -O script.py` → script still found |
| `TestShellStdinScriptNotReported` | `sh -s /path` positional argument → quiet |
| `TestXinetdDropInsNotIncludedAreQuiet` | S-08: readable `xinetd.conf` without `includedir` → `0666` drop-in, `0777` `/etc/xinetd.d`, writable drop-in server all quiet |
| `TestXinetdIncludedirInsideBlockIgnored` | `includedir` inside a `defaults {}` block is not a directive → quiet |
| `TestXinetdIncludedirDropInsReported` | `includedir /etc/xinetd.d/` and non-stock `includedir /srv/xinetd.local` → drop-in CRITICAL (xinetd running); `.rpmnew` skipped; writable included dir reported |
| `TestXinetdInlineServiceInConfReported` | service inline in `0644 xinetd.conf` with a `0777` server → CRITICAL |
| `TestXinetdIncludeFileAndNestedReported` | `include <file>` and a nested `includedir` inside it → both reported; include loop terminates |
| `TestXinetdConfAbsentVsUnreadable` | absent `xinetd.conf` → quiet (even with `0777 /etc/xinetd.d`, xinetd running); present but `EACCES` → stock `/etc/xinetd.d` scanned |
| `TestXinetdDefaultsInIncludedFileApply` | `enabled = other` / `disabled = custom` / `disabled -= custom` in an included drop-in → service quiet; a second `defaults` block in one file is ignored |
| `TestXinetdHarnessLayout` | `defaults { disabled = stext_t24off }` + top-level `includedir`: `stext_t24off` quiet, other services and the writable drop-in reported |
| `TestXinetdOneLineBraceRejected` | `service x {` rejected; a rejected `defaults {` applies no lists; `includedir` inside a skipped bad entry is inactive |
| `TestXinetdAttributeParsingRules` | mid-line `#` not a comment, `user=root` fails, `socket_type`/`wait`/`user` required, `disable = Yes` drops; braces in values do not hide the next service |
| `TestXinetdRunningWithDashF` | running `xinetd -f /opt/xi/xinetd.conf` → that file's service reported, `/etc/xinetd.conf`'s includedir not loaded |
| `TestServerTargetViaSymlinkIntoProcIgnored` | `/run/fdlink -> /proc/self/fd`; target `/run/fdlink/0` → quiet |
| `TestPseudoPathServerTargetsIgnored` | S-01: `/dev/stdin`, `/dev/fd/3`, `/proc/self/fd/0` inetd/xinetd targets → quiet |

## Known limits
- Running processes whose program is not named by any SysV/inetd/xinetd config are covered by
  T-25, not here.
- A script whose service is neither boot-enabled nor ever started is still reported at the
  computed severity: root starting the service is a normal event.
- xinetd `-inetd_compat` (also reading `/etc/inetd.conf`) is covered only through the inetd
  path, whose daemon check looks for an `inetd` process.
- Not every xinetd attribute parser is modelled. A service that xinetd disables because of a
  bad value in another attribute (e.g. an unknown `socket_type`) is still treated as loaded.
- `-f` is only seen for a running xinetd. When none is running, the next start is assumed to
  read `/etc/xinetd.conf`.
