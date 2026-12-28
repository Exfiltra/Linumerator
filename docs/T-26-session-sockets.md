# T-26 — Connectable tmux session sockets

ATT&CK: T1563 (Remote Service Session Hijacking). Package: `checks/pkg/sessionsockets`.

## What it looks for
A `tmux` server runs as the user who started it and executes whatever a connected client
asks. On tmux **before 3.3**, being able to connect to the server's Unix-domain socket is a
shell as the socket's owner (`tmux -S <sock> attach`); a root-owned socket a non-root user
can connect to is a root shell.

tmux **3.3** added a server ACL (upstream `CHANGES FROM 3.2a TO 3.3`: "Add an ACL list for
users connecting to the tmux socket ... A new command, server-access, configures the list.
File system permissions must still be configured manually."). `server_acl_init` admits only
the server's own uid and root; any other client is accepted and then dropped with
`access not allowed`, whatever the socket mode. Another user gets in only through an
explicit grant: `server-access -a <user>` (read-write, listed as `(W)`) or `-r`
(read-only, `(R)`). On tmux >= 3.3 the socket mode is the first gate and the ACL decides.

The check:
1. Reads the live listening sockets from `/proc/net/unix` (`probe.ListeningUnixSockets`,
   `SO_ACCEPTCON` set), skipping abstract sockets, and keeps paths with a `tmux-<uid>`
   directory component (default `/tmp/tmux-<uid>/default`, `$TMUX_TMPDIR`, `tmux -L name`).
2. Keeps the socket only when an account **other than the owner** can connect: write bit on
   the socket inode plus search on every directory on the way (`t.WritableFor` →
   `probe.WritersReach`, CHANGE-10).
3. Reads the installed version with `tmux -V`, then:
   - **< 3.3:** reports the connectable socket (takeover).
   - **>= 3.3:** reads the server ACL with `tmux -S <sock> server-access -l`, **run as the
     socket's owner** (`timeout 5 runuser -u <owner> -- ...`). Users with `(W)` who can also
     connect → reported at the computed severity; `(R)` only → MEDIUM (watch the session);
     empty list → quiet; list unreadable → LOW, marked unconfirmed.
   - **version unknown** (no `tmux` on `PATH`): reported, with a note that before 3.3 a
     connectable socket alone allows takeover.

### Why the ACL query never runs as root
Whatever listens on the socket acts as the "server", and the tmux client executes a shell
path the server sends: `client_dispatch_wait` handles `MSG_SHELL` with server-supplied data
(`client_exec(data, shell_command)`), even for a one-shot command. A root tmux client
connecting to another user's socket would let that user choose a program for root to
execute. The query therefore runs as the socket's owner, who tmux always admits and who
gains nothing a hostile server could not already do as itself, under a 5-second timeout.
When the scanner is not root, `runuser` refuses and the ACL is reported as unreadable
(LOW, `unconfirmed`). See Known limits for why the non-root scan does not probe further.

## Severity
| Condition | Severity |
|---|---|
| tmux < 3.3 (or version unknown), connectable by another user | computed: CRITICAL if the owner is root, HIGH otherwise |
| tmux >= 3.3, a `(W)` grant to a user who can connect | computed: CRITICAL if the owner is root, HIGH otherwise |
| tmux >= 3.3, only `(R)` grants to users who can connect | MEDIUM (read-only: watch the session) |
| tmux >= 3.3, ACL could not be read | LOW, unconfirmed |
| tmux >= 3.3, empty ACL (or grants only to users who cannot connect) | not reported |

## Not reported
- **GNU screen.** Its session endpoint was a FIFO (`prw-------`), not a socket, on Ubuntu
  16.04 (screen 4.3.1), so it never appears in `/proc/net/unix`. With `S-root` and the FIFO
  both at `0777`, screen still refused another user (`You are not the owner of
  /run/screen/S-root`, `Directory ... must have mode 700`); no command ran. Cross-user screen
  needs `multiuser on` + `acladd` + a setuid-root screen, which is a different finding.
- **ssh-agent.** Enforces an `SO_PEERCRED` check and refuses a client of another uid. A
  `0777` agent socket refused a second user on Ubuntu 16.04 (OpenSSH 7.2p2) and CentOS 10.
- **gpg-agent.** Key use as another account could not be demonstrated and is gated by the
  key passphrase/pinentry, so no takeover claim is made.

## Expected output

> **Version note:** Every finding includes the detected `tmux` version (`< 3.3`, `>= 3.3`,
> or `version unknown`) directly in the output line so the reader can see that socket-only
> takeover applies only to `tmux <= 3.2a` (`< 3.3`), whereas `tmux >= 3.3` also depends on
> `server-access` ACL grants.

### Positive — world-connectable root socket on tmux < 3.3 (CRITICAL)
```
[!] /tmp/tmux-0/default is a live tmux session socket connectable by any user on the system (0777 root:root); tmux 2.1 (< 3.3, has no server-access ACL)
      severity: CRITICAL
      effect: connect to the tmux server and run commands as root
      who:    any user on the system -> root
      abuse:  tmux -S /tmp/tmux-0/default attach   # runs as the socket owner; restrict the socket and its tmux-<uid> directory to owner-only
```

### Positive — tmux >= 3.3 with a read-write grant (CRITICAL)
```
[!] /tmp/tmux-0/default is a live tmux session socket (tmux 3.3a, >= 3.3); server-access grants read-write to user ann, who can connect (0777 root:root)
      severity: CRITICAL
      effect: connect to the tmux server and run commands as root
      who:    user ann -> root
      abuse:  tmux -S /tmp/tmux-0/default attach   # remove the grant (tmux server-access -d <user>) and restrict the socket to owner-only
```

### Positive — tmux >= 3.3 with a read-only grant (MEDIUM)
```
[!] /tmp/tmux-0/default is a live tmux session socket (tmux 3.3a, >= 3.3); server-access grants read-only access to user ann, who can connect (0777 root:root)
      severity: MEDIUM
      effect: attach read-only and watch root's tmux session (no command input)
      who:    user ann -> root
      abuse:  tmux -S /tmp/tmux-0/default attach -r   # remove the grant (tmux server-access -d <user>) and restrict the socket to owner-only
```

### Unconfirmed — tmux >= 3.3 when the ACL cannot be read (LOW)
```
[!] /tmp/tmux-0/default is a live tmux session socket connectable by any user on the system (0777 root:root); tmux 3.3a denies other users by default (server-access ACL) and the ACL could not be read - unconfirmed
      severity: LOW
```

### Clean
Default layout (owner-only `0700` directory, `0660`/`0600` socket); tmux >= 3.3 with an
empty server ACL; or no tmux server running.

## Confirm by hand
```sh
grep 'tmux-' /proc/net/unix                       # listening tmux sockets
ls -ld /tmp/tmux-*; ls -l /tmp/tmux-*/*           # owner and mode
tmux -V                                           # 3.3 or later has the server ACL
runuser -u <owner> -- tmux -S <sock> server-access -l   # as root; never connect as root itself
```

## Fix
Keep the socket directory owner-only (`chmod 700 /tmp/tmux-<uid>`). If a session must be
shared on tmux >= 3.3, grant read-only (`server-access -a -r <user>`) rather than
read-write, and remove grants when done (`server-access -d <user>`). On tmux < 3.3 there is
no safe way to share a socket with a user who should not get the owner's shell.

## VM verification
- 2026-12-26, Ubuntu 16.04: root tmux server on a `0777` socket taken over by an
  unprivileged user (`id` → `uid=0(root)`); sibling `0777` ssh-agent socket not reported.
- 2026-12-27 (`docs/reviews/VERIFICATION-pending-items-2026-12-27.md`, Section B, and
  `docs/reviews/CHANGE-21-T26-session-sockets.md`):
  - **Ubuntu 16.04 (`tmux 2.1`, `< 3.3`):** default layout quiet; `0755` dir / `0777`
    socket → **CRITICAL** (`tmux 2.1 has no server-access ACL`), live unprivileged
    `send-keys` → `uid=0(root)`.
  - **CentOS Stream 10 (`tmux next-3.4` / `3.3a`, `>= 3.3`):** default layout quiet;
    `0777` + empty ACL → quiet (live `access not allowed`); `(R)` → **MEDIUM** (live
    `client is read-only`); `(W)` → **CRITICAL** (live `uid=0(root)`); non-root scan →
    **LOW** (`unconfirmed`); user-owned socket (`lvlow2`) with `(W)` to `lvlow` → **HIGH**
    for `user lvlow` (owner's own entry dropped), live `uid=1002(lvlow2)`.
  - **Selftest & unit tests:** `fulltest.sh` → scan → `fulltest-revert.sh` on Ubuntu 16.04
    (no `tmux` installed) reported `/tmp/tmux-0/default` **CRITICAL** (`tmux version
    unknown`) and reverted with **ZERO DRIFT**; compiled `pkg_sessionsockets.test` passed
    as root on both VMs. Temporary `tmux` packages removed on both VMs with exact
    package-list **ZERO DRIFT**.

## Tests
`sessionsockets_test.go` (sandboxed `/proc/net/unix` + real Unix sockets, root-gated):

| Test | What it proves |
|------|----------------|
| `TestCleanTmuxSocketQuiet` | `0600` socket in a `0700` dir → `false` |
| `TestWorldWritableRootTmuxSocketIsCritical` | tmux 2.1, `0777` root socket → CRITICAL |
| `TestUnknownTmuxVersionKeepsFinding` | no `tmux -V` → kept CRITICAL with a "version unknown" note |
| `TestTmux33EmptyACLQuiet` | tmux 3.3a, empty ACL → quiet |
| `TestTmux33WriteGrantIsCritical` | `next-3.4`, `ann (W)` → CRITICAL for ann |
| `TestTmux33ReadGrantIsMedium` | `ann (R)` → MEDIUM read-only |
| `TestTmux33UnreadableACLIsLowUnconfirmed` | ACL query fails → LOW, unconfirmed |
| `TestTmux33WriteGrantWithoutSocketAccessQuiet` | `(W)` to a user the socket mode excludes → quiet |
| `TestGroupWritableTmuxSocketOwnedByUser` | tmux 3.2a, group-connectable socket owned by bob → HIGH |
| `TestScreenSocketNotReported` | a screen path → not reported |
| `TestParseTmuxVersion` | `2.1`, `3.2a`, `3.3`, `next-3.4`, `master`, garbage |
| `TestNonSessionSocketIgnored` | world-writable non-tmux socket → not reported |
| `TestStaleSocketPathSkipped` | `/proc/net/unix` path that is a regular file → skipped |

## Known limits
- **Non-root scans on tmux >= 3.3 cannot read the ACL (review item L-01).** `runuser -u
  <owner>` needs root, so a non-root scan reports every connectable tmux >= 3.3 socket as
  LOW `unconfirmed`, whatever the ACL holds. Verified 2026-12-28 on CentOS Stream 10
  (`tmux next-3.4`), root socket `0777` under a `0755` `tmux-0` directory, scanning as
  `vagG1`: no grant, `vagG1 (R)` and `vagG1 (W)` all gave the identical LOW line. The
  same three cases scanned as root gave quiet, MEDIUM and CRITICAL. **Run the scan as root
  to settle these.** The non-root scan does not try to work out whether its own uid is
  admitted. Doing that would mean connecting to another user's tmux server and speaking its
  client protocol. The server ends the process on a malformed message (`fatalx` in
  `server_client_dispatch_identify` / `_command`), so a wrong guess about message layout
  could kill the victim's sessions. Telling `(R)` from `(W)` would also mean having the
  server run a command. An assessment tool should not do either, so this is a documented
  limit, not a gap to close.
- The version is the installed `tmux` binary's. A server still running an older binary
  after an upgrade is judged by the newer version; its ACL query then fails and the finding
  is LOW/unconfirmed.
- Custom `tmux -S /some/path` sockets outside a `tmux-*` directory are not classified.
- ACL grants by group, and POSIX ACLs on the socket inode, are not evaluated.
