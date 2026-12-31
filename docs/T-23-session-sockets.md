# T-23 — Connectable tmux session sockets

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
   It also recovers **custom `tmux -S <path>` sockets that live outside a `tmux-<uid>`
   directory** (HTB Valentine's `/.devs/dev_sess`): `customTmuxSockets` reads the command
   line of every running tmux process (`/proc/<pid>/cmdline`, where `argv[0]` basename is
   `tmux`), parses the `-S` option (`tmuxSocketArgs`: `-S /path` or attached `-S/path`),
   and keeps each such path **only when it is also a live listening socket in
   `/proc/net/unix`**. That cross-check is what makes it safe: a stale `-S` argument, or any
   non-tmux listener that happens to sit on an `/opt` path, is never classified as tmux.
   `/proc/<pid>/cmdline` is world-readable by default (verified on CentOS Stream 10: a root
   tmux server's cmdline was `-r--r--r--` and still held `-S /opt/val_sp/dev_sess`; the
   server's `setproctitle` did not rewrite it). A low-privilege scan under `hidepid`, or
   against a process it may not read, simply does not discover the path and reports nothing
   for it - never a false positive.
2. Keeps the socket only when an account **other than the owner** can connect: write bit on
   the socket inode plus search on every directory on the way (`t.WritableFor` →
   `probe.WritersReach`).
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
      abuse:  restrict the socket and its tmux-<uid> directory to owner-only (chmod 700)
      confirm:  namei -l '/tmp/tmux-0/default'
      exploit:  tmux -S '/tmp/tmux-0/default' attach   # run commands as the socket owner root
```

### Positive — tmux >= 3.3 with a read-write grant (CRITICAL)
```
[!] /tmp/tmux-0/default is a live tmux session socket (tmux 3.3a, >= 3.3); server-access grants read-write to user ann, who can connect (0777 root:root)
      severity: CRITICAL
      effect: connect to the tmux server and run commands as root
      who:    user ann -> root
      abuse:  tmux -S '/tmp/tmux-0/default' server-access -d <user>   # remove the grant, then restrict the socket to owner-only
      confirm:  namei -l '/tmp/tmux-0/default'
      exploit:  tmux -S '/tmp/tmux-0/default' attach   # run commands as root
```

### Positive — tmux >= 3.3 with a read-only grant (MEDIUM)
```
[!] /tmp/tmux-0/default is a live tmux session socket (tmux 3.3a, >= 3.3); server-access grants read-only access to user ann, who can connect (0777 root:root)
      severity: MEDIUM
      effect: attach read-only and watch root's tmux session (no command input)
      who:    user ann -> root
      abuse:  tmux -S '/tmp/tmux-0/default' server-access -d <user>   # remove the grant, then restrict the socket to owner-only
      confirm:  namei -l '/tmp/tmux-0/default'
      exploit:  tmux -S '/tmp/tmux-0/default' attach -r   # watch root's session read-only
```

### Unconfirmed — tmux >= 3.3 when the ACL cannot be read (LOW)
```
[!] /tmp/tmux-0/default is a live tmux session socket connectable by any user on the system (0777 root:root); tmux 3.3a denies other users by default (server-access ACL) and the ACL could not be read - unconfirmed
      severity: LOW
      effect: connect to the tmux server as root only if its owner granted access with tmux server-access
      who:    any user on the system -> root
      abuse:  restrict the socket to owner-only (chmod 700 the tmux-<uid> directory)
      confirm:  runuser -u 'root' -- tmux -S '/tmp/tmux-0/default' server-access -l   # list the ACL as the socket owner root
```

### Clean
Default layout (owner-only `0700` directory, `0660`/`0600` socket); tmux >= 3.3 with an
empty server ACL; or no tmux server running.

## Confirm by hand

The scanner prints a per-finding `confirm:` line: `namei -l <path>`, which lists the mode and
owner of every component on the way to the target — confirming its writability and the
searchability of each parent directory (reachability) in one command.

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
| `TestCustomTmuxSocketViaCmdlineReported` | `-S /opt/val/dev_sess` from a tmux cmdline + listening → CRITICAL (tmux 2.1) |
| `TestCustomTmuxSocketNotListeningIgnored` | `-S` path not in `/proc/net/unix` → quiet |
| `TestCustomTmuxSocketCmdlineUnreadableQuiet` | no readable cmdline (hidepid) → custom path not discovered → quiet |
| `TestCustomTmuxSocketCleanQuiet` | custom `0600` socket under a `0700` dir → quiet |
| `TestCustomTmuxSocketTmux33WriteGrant` | custom socket, tmux `next-3.4`, `ann (W)` → CRITICAL for ann |
| `TestTmuxSocketArgs` | `-S /p`, `-S/p`, path cleaning, `-L`, dangling `-S` |

## Known limits
- **Non-root scans on tmux >= 3.3 cannot read the ACL.** `runuser -u '<owner>'` needs root,
  so a non-root scan reports every connectable tmux >= 3.3 socket as LOW `unconfirmed`,
  whatever the ACL holds. **Run the scan as root to settle these.** The non-root scan does
  not try to work out whether its own uid is
  admitted. Doing that would mean connecting to another user's tmux server and speaking its
  client protocol. The server ends the process on a malformed message (`fatalx` in
  `server_client_dispatch_identify` / `_command`), so a wrong guess about message layout
  could kill the victim's sessions. Telling `(R)` from `(W)` would also mean having the
  server run a command. An assessment tool should not do either, so this is a documented
  limit, not a gap to close.
- The version is the installed `tmux` binary's. A server still running an older binary
  after an upgrade is judged by the newer version; its ACL query then fails and the finding
  is LOW/unconfirmed.
- Custom `tmux -S <path>` sockets are now classified (see "What it looks for" step 1), but
  only when discovered from a readable tmux process command line. A socket whose owning
  tmux process the scanner cannot read (`hidepid`, or a non-owner scan under `hidepid=2`)
  and that is not under a `tmux-<uid>` directory is not classified. Only the `-S /path` and
  `-S/path` forms are parsed; a `-S` bundled with other single-dash flags (e.g. `-2uS`) is
  not. The `/proc/net/unix` cross-check means any missed form is simply not reported, never
  misreported.
- ACL grants by group, and POSIX ACLs on the socket inode, are not evaluated.
