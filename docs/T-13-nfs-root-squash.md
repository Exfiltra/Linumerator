# T-13 — NFS exports without root squash

No ATT&CK reference in `checks/registry.go`. Package: `checks/pkg/nfsexports`.

## What it looks for
Exports in `/etc/exports` that a client's root user can write to as root. For each
line, text from the first `#` onward is stripped as a comment. The first field is the
share; every further field is a client spec `client(opt,opt,…)`, parsed separately
(`splitClientSpec`). A client is reported only when its options contain **`rw`** and
**`no_root_squash`** and do **not** contain `all_squash`.

A field that starts with `(` — the space-before-parens form `/srv (rw,no_root_squash)`
— applies to every host and is reported with client `* (world)`. Findings are sorted
by share, then evidence.

## Severity
No explicit `Sev`; actor set and `Gains: root` → **CRITICAL**.

## Not reported
- No `/etc/exports`, or it cannot be read (both return `false`).
- A bare client with no option list (server defaults: `ro`, `root_squash`).
- `ro,no_root_squash`, or `no_root_squash` without `rw` (default is read-only).
- `all_squash` together with `no_root_squash`.
- Comment lines and inline comments that merely mention `no_root_squash`.

## Expected output

### Positive
Assumed `/etc/exports` line: `/srv/data 10.0.0.0/24(rw,sync,no_root_squash)`
```
[+] T-13 - NFS exports without root squash
[!] /srv/data is exported rw,no_root_squash to 10.0.0.0/24 (/etc/exports)
      severity: CRITICAL
      effect: write a root-owned setuid shell onto the share and run it on the server
      who:    root on any client that can mount it -> root
      abuse:  export with root_squash (remove no_root_squash) in /etc/exports
      exploit:  mount -t nfs server:/srv/data /mnt && cp /bin/bash /mnt/rb && chmod +s /mnt/rb   # then on server: /srv/data/rb -p
```
Summary line:
```
true   T-13   NFS exports without root squash
```
Confirmed findings:
```
  T-13 /srv/data is exported rw,no_root_squash to 10.0.0.0/24 (/etc/exports) -> write a root-owned setuid shell onto the share and run it on the server
  T-13 severity: CRITICAL
  T-13 who:     root on any client that can mount it -> root
  T-13 abuse:   export with root_squash (remove no_root_squash) in /etc/exports
  T-13 exploit:   mount -t nfs server:/srv/data /mnt && cp /bin/bash /mnt/rb && chmod +s /mnt/rb   # then on server: /srv/data/rb -p
       see docs/T-13-nfs-root-squash.md
```
For `/srv/data (rw,no_root_squash)` the evidence reads `… to * (world) (/etc/exports)`.

### Clean
```
[+] T-13 - NFS exports without root squash
```
```
false  T-13   NFS exports without root squash
```

### Error
This check never returns `probe.Unavailable`: an unreadable `/etc/exports` is reported
as clean (see Known limits). `error` only appears on a panic.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `showmount -e localhost; grep <share> /etc/exports`
— the export entry and its options, rather than the default `namei -l` on the share directory.

`cat /etc/exports /etc/exports.d/*.exports`; `exportfs -v`; `showmount -e <server>`.

## Exploit
From a client where you are root:
`mount -t nfs server:/srv/data /mnt && cp /bin/bash /mnt/rb && chmod +s /mnt/rb`,
then on the server run `/srv/data/rb -p`.

## Fix
Remove `no_root_squash` (the default `root_squash` maps client root to `nobody`), or
make the export `ro`.

## Known limits
- `/etc/exports.d/*.exports` and the live table (`exportfs -v`) are not read.
- A read error (e.g. permission denied) returns `false`, not `error`.
- It does not check whether an NFS server is actually running.
- Default-option lines (`/path -rw,no_root_squash host`) and `\` continuations are not
  parsed.

## Tests
`nfs_test.go`:
- `TestNoExportsIsClean` — no file → clean.
- `TestNoRootSquashReported` — `rw,no_root_squash` reported.
- `TestCommentedExportIgnored` — full-line comment ignored.
- `TestInlineCommentNotMatched` — `no_root_squash` inside an inline comment ignored.
- `TestReadOnlyNoRootSquashNotReported` — `ro,no_root_squash` ignored.
- `TestNoRwDefaultsReadOnlyNotReported` — `no_root_squash` without `rw` ignored.
- `TestAllSquashNotReported` — `all_squash` defeats it.
- `TestPerClientOptionsOnOneLine` — only the `rw,no_root_squash` client is reported.
- `TestSpaceBeforeParensWorldExport` — `/srv (rw,no_root_squash)` reported as `* (world)`.
