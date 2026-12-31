# T-21 — Writable SysV init scripts, inetd/xinetd configuration and server binaries, and Postfix pipe transports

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
     writable drop-in, not a writable directory, not a writable drop-in server. A non-stock `includedir` (e.g.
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
   - **Kernel pseudo-paths are never a target** (`viaProcFS`): `/proc/*`, `/dev/fd/*`,
     `/dev/stdin`, `/dev/stdout` and `/dev/stderr`. A path that reaches `/proc` through a
     symlink (e.g. `/run/x -> /proc/self/fd`) is caught too, because symlinks are walked
     component by component. A line such as
     `9998 stream tcp nowait root /bin/sh sh /dev/stdin` makes the child read its script from
     the socket; stat-ing `/dev/stdin` from the scanner describes the *scanner's* own stdin
     (or report log for `/dev/fd/3`), not the service's — confirmed live: under a low-privilege
     scan with stdin redirected from its own file, `/dev/stdin` resolves to `vagD1 ... -> root`,
     the scanner's identity, which is why these pseudo-paths are skipped.

5. **Writable scripts run by Postfix `master.cf` `pipe` transports** (`postfix.go`). A
   `pipe` service runs its `argv=` command on mail delivery with the rights of its `user=`
   attribute:

   ```
   dfilt     unix  -       n       n       -       -       pipe
     flags=Rq user=filter argv=/etc/postfix/disclaimer -f ${sender} -- ${recipient}
   ```

   If the `argv` program (or the directory holding it) is writable by someone other than
   that user, that someone runs code as the user. On HTB Postfish `/etc/postfix/disclaimer`
   was group-writable and ran as `user=filter`. The check (`scanPostfix`):
   - Parses `master.cf` with Postfix's own rules (`logicalLines`): a physical line that
     begins with whitespace **continues** the previous logical line (so `argv=` may span
     several lines), and a blank line or one whose first non-blank character is `#` is
     dropped. Each logical line is `name type private unpriv chroot wakeup maxproc command
     [args...]`; only `command == pipe` is considered.
   - `pipeUserAndArgv` extracts `user=<u>` (handling `user=u:group`) and the `argv=` vector
     (which, per pipe(8), must be the last attribute, so its value and every following token
     form the command). The program is `argv[0]`; an interpreter program (`/bin/sh
     /path/script`) is followed to its script via `resolveServerTargets`. Postfix macros
     (`${recipient}`) and non-absolute tokens are skipped.
   - **`user=root` is skipped.** Postfix refuses it for pipe (verified live on CentOS: the
     delivery failed `fatal: user= command-line attribute specifies root privileges`), so a
     root pipe is never a path. A numeric `user=` is resolved (`resolveUser`) so a service
     user's own script is not reported against them.
   - The script (and, via `ReplaceableFor`, its directory) is checked with `WritableFor`
     against the resolved user, exactly as the inetd/xinetd server targets are.
   - **Reference gating (`postfixReferences`).** A pipe service only runs when something
     routes mail to it, so it is reported at the computed severity only when its name is
     referenced by `content_filter`, a `*_transport` parameter, a `transport_maps` flat-file
     entry (in `main.cf`), or a `-o content_filter=`/`-o *_transport=` override (in
     `master.cf`); otherwise it is reported **LOW** (defined but not referenced). Missing an
     obscure routing path only lowers a finding, never hides it.
   - **Inert gating.** Even when referenced, the finding is **LOW** unless Postfix is running
     (`postfixRunning`, matched by the `postfix/.../master` command line) or enabled
     (`postfixEnabled`, the `*.wants/postfix.service` symlink).

   On CentOS Stream 10 with SELinux Enforcing the pipe child runs in the confined
   `postfix_pipe_t` domain, which limits its filesystem writes; the UID escalation itself
   still happens (verified: the script logged `uid=980 user=vsp_filter`). As elsewhere in
   T-21 (inetd/xinetd), the MAC layer is not modelled by the check.

inetd and xinetd read their configuration at start-up and on SIGHUP (inetd(8): "rereads its
configuration file when it receives a hangup signal"; xinetd(8): SIGHUP "causes a hard
reconfiguration"), not per connection. The effect therefore says the change applies after
the next reload, restart or boot. When no `inetd`/`xinetd` process is running the
configuration is inert and the finding is **LOW**. Likewise a Postfix pipe transport is
reported **LOW** when unreferenced or when Postfix is neither running nor enabled.

Only a script or config writable by a non-root audience (`t.Writable` / `t.CanCreateIn`,
with reachability and group suppression) is reported; the stock
`0755`/`0644 root:root` layouts stay quiet.

## Not reported

Each of these is described under "What it looks for"; this section collects them.

- **Surfaces owned by other checks.** `rc.local` (T-11) and native systemd units (T-08).
- **Init scripts the system will not run.** A script without the execute bit.
- **xinetd configuration xinetd does not load:**
  - anything, when the root configuration file is absent (xinetd exits at start-up);
  - a drop-in directory that no loaded file includes, and every file in it;
  - files in an included directory whose names contain a dot or end in `~`, and non-regular
    files;
  - services xinetd drops: an attribute line that does not parse, `disable` set to anything
    but `no`, a missing `socket_type`/`wait`/`user`/`server`, a one-line `service x {`, or a
    line inside a bad entry;
  - services switched off by a `defaults` block's `disabled` list, or missing from its
    `enabled` list.
- **Server targets that are not a real program run for the service:** disabled and
  `internal` services, non-absolute server paths, inetd's argv[0], interpreter inline code,
  module or stdin (`-c`, `-e`, `-m`, shell `-s`), and kernel pseudo-paths (`/proc/*`,
  `/dev/fd/*`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`).
- **A service user's own binary or script** (a numeric `user` is resolved to the account
  first).
- **Postfix `pipe` transports with `user=root`.** Postfix refuses them, so they never run.
  Postfix macros (`${recipient}`) and non-absolute tokens are not treated as programs.
- **Files that only root, an admin group or an empty group can write, or that a
  non-root user cannot reach**, including the stock `0755`/`0644 root:root` layouts.

Reported, but only as **LOW**:
- an init script shadowed by a native `<name>.service` (or a mask) on a systemd host;
- writable inetd/xinetd configuration while no `inetd`/`xinetd` process is running;
- a Postfix pipe transport that nothing routes mail to, or while Postfix is neither running
  nor enabled.

## Severity
| Condition | Severity |
|---|---|
| Writable init script, no native unit (or non-systemd host) | computed: CRITICAL (runs as root) |
| Writable init script shadowed by a native `<name>.service` | LOW |
| Writable inetd/xinetd config, daemon running | computed: CRITICAL for a root service |
| Writable inetd/xinetd config, daemon not running | LOW (inert) |
| Writable Postfix pipe script, referenced + Postfix running/enabled | computed: HIGH for `user=filter` (CRITICAL would need root, which Postfix forbids) |
| Writable Postfix pipe script, not referenced, or Postfix inert | LOW |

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

### Positive — Postfix pipe transport script writable by another user (HIGH)
```
[!] /etc/postfix/disclaimer is owned by vsp_attacker, who can rewrite it (0755 vsp_attacker:vsp_attacker)
      severity: HIGH
      effect: is run by the Postfix pipe transport "vsp_filt" (master.cf) as vsp_filter on mail delivery
      who:    its owner vsp_attacker -> vsp_filter
      abuse:  restrict write access: chown root:root /etc/postfix/disclaimer && chmod go-w /etc/postfix/disclaimer (or remove it)
      exploit:  echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> /etc/postfix/disclaimer   # then send mail routed to the "vsp_filt" transport to run it as vsp_filter
```

### Postfix pipe transport, inert (LOW)
```
[!] /etc/postfix/disclaimer is owned by vsp_attacker, who can rewrite it (0755 vsp_attacker:vsp_attacker)
      severity: LOW
      effect: is run by the Postfix pipe transport "vsp_filt" (master.cf) as vsp_filter on mail delivery - inert while Postfix is neither running nor enabled (it is neither)
```

### Clean
Stock `/etc/init.d` scripts (`0755 root:root`), no writable inetd/xinetd config → `false`.
A host with no init.d/inetd/xinetd at all (CentOS Stream 10) → `false`. A stock `master.cf`
(its `pipe` examples all commented out) → `false`.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.

```sh
ls -l /etc/init.d/ /etc/xinetd.d/ /etc/inetd.conf 2>/dev/null
systemctl cat <name>          # SourcePath=/etc/init.d/<name> means the SysV wrap is in use
ls /etc/rc?.d/ | grep <name>  # an S?? link means it starts at boot
pgrep -x inetd; pgrep -x xinetd
postconf -M | grep pipe       # Postfix pipe services; -o content_filter / *_transport reference them
postconf content_filter transport_maps
```

## Fix
Restore `root:root` ownership and `0755` (scripts) / `0644` (config) permissions; remove
world/group write. Prefer native systemd units over SysV scripts where possible.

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
| `TestXinetdDropInsNotIncludedAreQuiet` | readable `xinetd.conf` without `includedir` → `0666` drop-in, `0777` `/etc/xinetd.d`, writable drop-in server all quiet |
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
| `TestPseudoPathServerTargetsIgnored` | `/dev/stdin`, `/dev/fd/3`, `/proc/self/fd/0` inetd/xinetd targets → quiet |

`postfix_test.go` (Postfix pipe transports):

| Test | What it proves |
|------|----------------|
| `TestPostfixPipeWritableScriptReferenced` | referenced pipe, writable argv script, Postfix running → reported for `filter`, not inert |
| `TestPostfixPipeUserRootSkipped` | `user=root` pipe → quiet (Postfix forbids it) |
| `TestPostfixNumericUserOwningScriptQuiet` | `user=980` resolves to `filter`; `filter`'s own script → quiet |
| `TestPostfixPipeUnreferencedIsLow` | writable script, no routing reference → LOW "not referenced" |
| `TestPostfixPipeInertWhenStopped` | referenced but Postfix neither running nor enabled → LOW inert |
| `TestPostfixPipeEnabledNotRunningReported` | referenced, not running but enabled (wants symlink) → reported, not inert |
| `TestPostfixStockQuiet` | stock `master.cf` (commented pipe examples, non-pipe services) → quiet |
| `TestPostfixPipeReplaceableViaDir` | script not writable but its `0777` directory lets another user replace it → reported |
| `TestPostfixReferenceViaTransportMaps` | reference through a `transport_maps` flat file → reported |
| `TestPostfixReferenceViaMasterOverride` | reference through a `master.cf` `-o content_filter=` override → reported |
| `TestPostfixArgvContinuationLines` | `argv=` spanning continuation lines → script still found |
| `TestPostfixInterpreterArgvScript` | `argv=/bin/sh /opt/pf/s.sh` → the script argument is checked |
| `TestPipeUserAndArgv` | `user=`, `user=u:g`, missing user, missing argv parsing |

## Known limits
- Running processes whose program is not named by any SysV/inetd/xinetd config are covered by
  T-22, not here.
- A script whose service is neither boot-enabled nor ever started is still reported at the
  computed severity: root starting the service is a normal event.
- xinetd `-inetd_compat` (also reading `/etc/inetd.conf`) is covered only through the inetd
  path, whose daemon check looks for an `inetd` process.
- Not every xinetd attribute parser is modelled. A service that xinetd disables because of a
  bad value in another attribute (e.g. an unknown `socket_type`) is still treated as loaded.
- `-f` is only seen for a running xinetd. When none is running, the next start is assumed to
  read `/etc/xinetd.conf`.
- **Postfix:** the check reads the stock config directory `/etc/postfix`; a non-default
  `config_directory` (set with `postfix -c` or `alternate_config_directories`) is not
  followed. Reference detection covers `content_filter`, `*_transport` parameters,
  `transport_maps` flat-file sources, and `master.cf` `-o` overrides; a reference held only
  in a database-backed map (`hash:`/`lmdb:` with no readable source), or in an exotic
  routing path, is not seen, so the finding is reported LOW (unreferenced) rather than at
  full severity — never hidden. SELinux/AppArmor confinement of the pipe child is not
  modelled: on RHEL/CentOS the `postfix_pipe_t` domain limits the child's writes even
  though it runs with the target user's UID.
