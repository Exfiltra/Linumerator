# T-14 — ASLR status

No ATT&CK reference in `checks/registry.go`. Package: `checks/pkg/aslr`.

## What it looks for
Reads `/proc/sys/kernel/randomize_va_space` directly (no `sysctl` command).

| Value | Result |
|-------|--------|
| `0` | `true` — ASLR disabled |
| `1` | `false` — libraries only (message not printed) |
| `2` | `false` — fully enabled |
| unreadable | `error` (`probe.Unavailable`) |
| anything else | `error` (`probe.Unavailable`) |

This is a hardening check, not an escalation path: disabled ASLR only makes
memory-corruption exploits more reliable.

## Severity
The check returns a plain string, not a `probe.Finding`, so there is **no severity
line** and the summary line is not coloured by severity.

## Not reported
Values `1` and `2`. Their reason text is stored in the result but the runner does not
print reasons for `false` results.

## Expected output

### Positive — ASLR disabled
Assumed: `randomize_va_space` is `0`. No `[!]` block is printed for this check.
```
[+] T-14 - ASLR status
```
Summary line:
```
true   T-14   ASLR status
```
Confirmed findings:
```
  T-14 /proc/sys/kernel/randomize_va_space is 0: ASLR is disabled -> exploitation is far easier (set it to 2)
       see docs/T-14-aslr-status.md
```

### Clean (`1` or `2`)
```
[+] T-14 - ASLR status
```
```
false  T-14   ASLR status
```

### Error
Unreadable file:
```
[+] T-14 - ASLR status
[error] could not complete: /proc/sys/kernel/randomize_va_space is unreadable, cannot determine ASLR state
```
Unexpected value (e.g. `3`):
```
[error] could not complete: unexpected ASLR value "3" at /proc/sys/kernel/randomize_va_space
```
Summary line in both cases:
```
error  T-14   ASLR status
```

## Confirm by hand
`cat /proc/sys/kernel/randomize_va_space`.

## Exploit
Not a standalone escalation; it lowers the bar for memory-corruption exploits.

## Fix
`sysctl -w kernel.randomize_va_space=2`, and persist it in `/etc/sysctl.d/`.

## Known limits
- Reports `true` for a hardening setting with no escalation path, which differs from
  the other checks' "exploitable" bar.
- No severity line, so it is not ranked against the other findings.

## Tests
`aslr_test.go`:
- `TestDisabled` — `0` → `true`.
- `TestPartial` — `1` → `false`.
- `TestFull` — `2` → `false`.
- `TestUnreadableIsUnavailableNotPass` — missing file → `error`, not `false`.
