# T-17 — Permissive or writable doas configuration

ATT&CK: T1548.003. Package: `checks/pkg/doasconf` (entry point `doasconf.Check` -> `scan`).

doas (OpenBSD's sudo, packaged as `opendoas` on Linux) grants a user or group the right
to run commands as another account. This is the doas counterpart of the sudo checks
(T-01..T-03): it reports the rules an unprivileged account can abuse, and a writable
`doas.conf`.

## What it looks for

**Inputs** (`scan`): `/etc/doas.conf` and `/usr/local/etc/doas.conf` (`confPaths`), plus
`/etc/passwd` and `/etc/group` through `t.AdminUsers()`.

For each config path:

1. **Writable config.** `StatFile` the path; if it is a regular file that someone other
   than root can write (`t.Writable`, mount- and membership-aware), emit a finding with a
   `shell` capability that appends a nopass rule and runs a shell.
2. **Permit rules.** Read the file and `parseRules`. For each rule that is not a `deny`
   and is not cancelled by a later matching deny (`deniedLaterDoas`, last-match-wins),
   build a finding with `ruleFinding`.

**Rule parsing** (`parseRules`): each `permit`/`deny` line. Options before the identity
(`nopass`, `persist`, `nolog`, `keepenv`, and a `setenv { ... }` block) are consumed; the
identity is a user, or a `:group`; `as <target>` sets the run-as account (default root);
`cmd <prog>` restricts to a command, and `args ...` pins its argument list (an `args`
with nothing after it pins the empty argument list).

**Run-as / actor / victim** (`ruleFinding`):

- **Actor**: `user <ident>`, or `members of group <ident>`.
- **Victim** (`Gains`): the rule's `target`, default `root`. The run-as flag in commands
  is `-u <target> ` for a non-root target, empty for root.
- **Outcome**:
  - No `cmd` (unrestricted permit): a `shell` capability, `doas <runas>/bin/sh`.
  - With a `cmd`: the command spec is analysed by **T-01's** `sudorules.CommandCaps(t,
    spec, target, false)`. If that yields no capabilities, the rule is not reported. The
    spec is built by `doasSpec`: bare program when no `args`, `prog ''` when `args` pinned
    the empty list, `prog args...` otherwise.
- **`keepenv`** adds `; keepenv preserves the environment, so LD_PRELOAD can also give
  code execution` to the effect.

## Severity

Set per finding:

- **Writable `doas.conf`**: a `shell` capability, victim root -> computed **CRITICAL**.
- **`permit nopass ...`**: the capabilities are attached, and severity is computed from
  them and the victim — a shell as root is **CRITICAL**, a shell as another user is
  **HIGH**, a command-restricted break-out follows the same capability-class rule.
- **`permit ...` without `nopass`**: `Finding.Sev` is set explicitly to `SevMedium`, and
  the capability is downgraded to a plain `Command` (`abuse:` line), because a password is
  still required.

## Not reported

- **`deny` rules** — they grant nothing (`scan` skips `rule.deny`).
- **A permit cancelled by a later matching deny** — deny-all for the identity, or a deny
  of the exact same command (`deniedLaterDoas`).
- **Already-privileged grantees** — user `root`, a user in `t.AdminUsers()` (members of
  `sudo`/`wheel`/`admin`/`root`), or a `:group` that is an admin group (`ruleFinding`).
- **Command-restricted permits to a non-escalating command** — e.g. `cmd /usr/bin/id`, or
  a GTFOBins program pinned to fixed arguments (`CommandCaps` returns nil).
- **Malformed lines** — fewer than two fields, or a first field that is neither `permit`
  nor `deny`, or no identity (`parseRules`).

## Expected output

### Positive

Assumed input, `/etc/doas.conf` (bob is an unprivileged user):

```
permit nopass bob as root
```

Run block:

```

[+] T-17 - Permissive or writable doas configuration
[!] /etc/doas.conf permit nopass grants user bob any command as root with no password
      severity: CRITICAL
      effect: spawn a shell as root
      who:    user bob -> root
      gains:  spawn a shell (as root)
        spawn a shell:  doas /bin/sh
```

Summary line:

```
true   T-17   Permissive or writable doas configuration
```

Confirmed findings:

```
Confirmed findings:
  T-17 /etc/doas.conf permit nopass grants user bob any command as root with no password -> spawn a shell as root
  T-17 severity: CRITICAL
  T-17 who:     user bob -> root
  T-17 gains:  spawn a shell (as root)
  T-17 spawn a shell:  doas /bin/sh
       see docs/T-17-doas-configuration.md
```

Variants:

- `permit nopass bob as alice`: `-> alice`, severity `HIGH`, command `doas -u alice /bin/sh`.
- `permit bob as root` (no `nopass`): evidence `permit grants user bob any command as root
  (a password is required)`, effect `spawn a shell as root (doas; the account's own
  password is required)`, severity `MEDIUM`, and an `abuse:  doas /bin/sh` line instead of
  a `gains:`/capability block.
- `permit nopass bob as root cmd /usr/bin/find`: evidence `permit nopass grants user bob
  '/usr/bin/find' as root with no password`, effect `run '/usr/bin/find' to escalate as
  root`, with the GTFOBins find capabilities (`doas find . -exec /bin/sh \; -quit`, etc.).
- `permit nopass :staff as root`: actor `members of group staff`.
- `keepenv`: the effect gains `; keepenv preserves the environment, so LD_PRELOAD can also
  give code execution`.

Writable config. Assumed state: `/etc/doas.conf` is mode `0666`, owned `root:root`,
content `# empty`:

```

[+] T-17 - Permissive or writable doas configuration
[!] /etc/doas.conf is writable by any user on the system (0666 root:root)
      severity: CRITICAL
      effect: append a 'permit nopass' rule, then run any command as root
      who:    any user on the system -> root
      gains:  spawn a shell (as root)
        spawn a shell:  echo "permit nopass $(id -un) as root" >> /etc/doas.conf; doas /bin/sh
```

### Clean

Assumed state: neither `doas.conf` path exists (doas not installed, or no config):

```

[+] T-17 - Permissive or writable doas configuration
```

```
false  T-17   Permissive or writable doas configuration
```

The recorded reason is `Not exploitable`. A config with only `deny` rules, only
admin-group permits, or only harmless command-restricted permits is also clean.

### Unavailable

This check never returns `probe.Unavailable`: an unreadable or absent config is simply
skipped (`continue`), so there is no `[error]` line or `error` summary status for T-17.

## Confirm by hand

- `cat /etc/doas.conf` (or `/usr/local/etc/doas.conf`).
- `ls -l /etc/doas.conf` — it should be `0644 root:root` or stricter.
- For each `permit`, check the identity against `/etc/passwd`/`/etc/group`, the `as`
  target, and whether a `cmd` with no `args` can reach a break-out.

## Exploit

```
doas /bin/sh                      # permit nopass <me> as root
doas -u alice /bin/sh             # permit nopass <me> as alice
doas find . -exec /bin/sh \; -quit   # permit nopass <me> as root cmd /usr/bin/find
echo "permit nopass $(id -un) as root" >> /etc/doas.conf; doas /bin/sh   # writable doas.conf
```

## Fix

Remove `nopass`/`keepenv` unless strictly required; scope each `permit` to a specific
command and target; set `doas.conf` to `0644 root:root` or stricter. Prefer
command-restricted rules over a blanket `permit <user>`.

## Known limits

- **`persist` and `setenv` are parsed but their risk is not modelled.** A `persist` rule
  caches a token like sudo (relevant to T-03) but is treated as a plain permit here, and a
  `setenv { LD_PRELOAD }` block is skipped without flagging the loader-variable exposure
  the way `keepenv` is.
- **Deny matching is literal.** `deniedLaterDoas` compares `ident` and `prog`/`args` as
  raw strings; it does not resolve a user through a `:group` deny, and the `args` match
  requires identical text.
- **No `include`/`@include` support** in `doas.conf`.
- **The group/admin check uses the local files only.** A `:group` defined by a directory
  service, or a user whose admin membership is only via a directory service, is not
  resolved (unlike T-01's `GroupConfersAccess`, which keeps unknown groups).
- **The writable-config finding fires once per path**, before the rules are read, so a
  config that is both writable and has permissive rules produces both findings.
- **`CommandCaps` resolves the binary on the scanning host**, so a `cmd` finding depends
  on the program existing and being writable/known there.

## Tests

`checks/pkg/doasconf/doasconf_test.go`:

- `TestNoDoasIsClear`: no config is clear.
- `TestNopassAsRootIsCritical`: `permit nopass bob as root` -> CRITICAL root shell, `doas /bin/sh`.
- `TestNopassAsOtherUserIsHigh`: `as alice` -> HIGH, `doas -u alice /bin/sh`.
- `TestPasswordRequiredPermitIsMedium`: no `nopass` -> MEDIUM, no `gains:` capability line.
- `TestKeepenvNoted`: `keepenv` flags the LD_PRELOAD angle.
- `TestHarmlessCommandRestrictedPermitNotReported`: `cmd /usr/bin/id` is not reported.
- `TestDangerousCommandRestrictedPermitReported`: `cmd /usr/bin/find` is reported.
- `TestPinnedArgsCommandRestrictedPermitNotReported`: `cmd /usr/bin/find args -name foo` is not reported.
- `TestLaterDenyCancelsDoasPermit`: a later `deny bob cmd /usr/bin/find` cancels the permit.
- `TestAdminUserExcluded`: a permit for a `sudo` member is not reported.
- `TestAdminGroupIdentityExcluded`: `:wheel` is not reported.
- `TestNonAdminGroupIdentityReported`: `:staff` is reported as `members of group staff`.
- `TestWritableDoasConfIsCritical`: a mode-0666 `doas.conf` is CRITICAL.
- `TestDenyRuleIgnored`: a lone `deny` grants nothing.
- `TestCommentsAndSetenvParsed`: a comment and a `setenv { ... }` block do not break identity parsing.
