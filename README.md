# Linumerator

A Linux privilege-escalation scanner that reports **confirmed, exploitable paths** rather than
everything that might be interesting. Each of its 24 checks gives a clear verdict. Each finding
says who can abuse it, what identity they end up with, how severe that is, and the exact command
that shows it.

Linumerator **does not exploit anything**. It reads files and runs a small set of local, read-only
commands. Confirm and exploit commands are printed for a human to verify by hand.

<p align="center">
  <img src="img/linumerator.png" width="600"
       alt="linumerator running as a low-privilege user on Ubuntu: gradient banner, run context, the 24 checks and the summary table">
</p>


> **Authorised use only.** Run linumerator on systems you own or are explicitly authorised to
> assess, for example in a penetration test, an internal audit or a security configuration review.

---

## What makes it different

- **A verdict for every check.** Each check returns one of three results:
  - `true`: exploitable findings are present.
  - `false`: the check ran and found nothing.
  - `error`: the check could not complete, for example because a tool is missing, a file is unreadable or the check panicked. An `error` is never reported as `false`.
- **Who → what, not just "interesting".** Each finding names an actor and the identity they gain,
  for example `user alice -> root` or `members of group ops -> svc`. That includes
  user-to-user escalation, not only paths to root.
- **Severity computed from impact.** Severity is CRITICAL, HIGH, MEDIUM or LOW. It depends on the
  identity gained (root or another user) and on what the attacker can do (run code, write files or
  read files). See [Severity model](#severity-model).
- **Built to avoid false positives.** Most of the code decides whether something that *looks*
  weak is actually exploitable on this host. See [How it avoids false positives](#how-it-avoids-false-positives).
- **Quiet and predictable.** It sends no network traffic, runs no password guessing and never
  makes an interactive `sudo` call. The only file it writes is its own report log.
- **One static binary.** It is a single Go binary with no runtime dependencies (see
  [Requirements](#requirements)).
- **Tested against sandboxed filesystems.** Every check is a pure `scan(Target)` function. The
  unit tests (more than 1,000 at the time of writing) run each check against a throwaway root directory. A VM
  self-test harness plants real misconfigurations, checks the scanner's output and then verifies
  that the VM is back to its original state.

---

## Checks

| ID | Check | ATT&CK | Docs |
|----|-------|--------|------|
| T-01 | Sudo rules that allow privilege escalation | T1548.003 | [T-01](docs/T-01-sudo-rules.md) |
| T-02 | LD_PRELOAD allowed through sudoers | T1574.006 | [T-02](docs/T-02-ld-preload-sudoers.md) |
| T-03 | Sudo token hijack via ptrace (sudo caching) | T1548.003 | [T-03](docs/T-03-sudo-token-hijack.md) |
| T-04 | Exploitable SUID/SGID binaries | T1548.001 | [T-04](docs/T-04-exploitable-suid-binaries.md) |
| T-05 | Setuid binaries in attacker-controlled locations | T1548.001 | [T-05](docs/T-05-setuid-binary-locations.md) |
| T-06 | Dangerous Linux file capabilities | T1548.001 | [T-06](docs/T-06-dangerous-file-capabilities.md) |
| T-07 | Writable crontab entries and scripts | T1053.003 | [T-07](docs/T-07-writable-cron.md) |
| T-08 | Writable systemd service files, targets, and ELF RPATH/RUNPATH | T1543.002 | [T-08](docs/T-08-writable-systemd-services.md) |
| T-09 | Writable account databases | T1098.001 | [T-09](docs/T-09-writable-account-databases.md) |
| T-10 | Writable dynamic-loader config (ld.so.preload, ld.so.conf.d) | T1574.006 | [T-10](docs/T-10-writable-ld-so-preload.md) |
| T-11 | Writable login and boot profiles | T1546.004 | [T-11](docs/T-11-writable-login-profiles.md) |
| T-12 | Container runtime privilege escalation (Docker, Podman, containerd, CRI-O, privileged container) | TA0004 | [T-12](docs/T-12-docker-privilege-escalation.md) |
| T-13 | NFS exports without root squash | — | [T-13](docs/T-13-nfs-root-squash.md) |
| T-14 | Privileged group membership (lxd/lxc, disk, libvirt, incus-admin, microk8s, adm, shadow, …) | TA0004 | [T-14](docs/T-14-privileged-groups.md) |
| T-15 | Writable directories on the command search path | T1574.007 | [T-15](docs/T-15-writable-path-dirs.md) |
| T-16 | Permissive or writable doas configuration | T1548.003 | [T-16](docs/T-16-doas-configuration.md) |
| T-17 | Exposed credentials in shell history, SSH keys, config stores and process command lines | T1552 | [T-17](docs/T-17-exposed-credentials.md) |
| T-18 | Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB) | T1556.003 | [T-18](docs/T-18-writable-critical-configs.md) |
| T-19 | System security configuration (kernel sysctls, ASLR, SELinux/AppArmor, login.defs) | — | [T-19](docs/T-19-system-security-configuration.md) |
| T-20 | SSH daemon configuration and writable sshd config files | T1021.004 | [T-20](docs/T-20-sshd-configuration.md) |
| T-21 | Writable SysV init scripts, inetd/xinetd configuration and server binaries, and Postfix pipe transports | T1037 | [T-21](docs/T-21-sysv-inetd-services.md) |
| T-22 | Writable binaries and interpreter scripts of running processes | T1574 | [T-22](docs/T-22-running-process-programs.md) |
| T-23 | Connectable tmux session sockets | T1563 | [T-23](docs/T-23-session-sockets.md) |
| T-24 | Local databases accepting passwordless connections (PostgreSQL trust, Redis, MongoDB, MySQL) | T1552.001 | [T-24](docs/T-24-database-trust.md) |

T-19 and T-20 are **configuration posture** checks. Their findings are mostly LOW or MEDIUM
deviations from an expected value (HIGH for an extreme value such as `fs.suid_dumpable=1`
or `UMASK 000`; CRITICAL only for a writable sshd configuration), so
`true` in every other check keeps meaning "an escalation path exists". Linumerator assesses and
reports. Remediation is left to the auditor, who works from the evidence, the `abuse:`
remediation line on each finding and the "Fix" section of each check document.

Each document in [`docs/`](docs/) covers four things:
- what the check looks for
- what it deliberately does not report, and why
- its expected output
- its known limits

---

## Capability matrix

A quick reference for what each check can and cannot do. Each check's first row gives, in plain
terms, **what it finds**, the **edge cases** it handles (things that look weak but are safe and
suppressed, or tricky-but-real variants it still catches), and **how to confirm the impact** from
the tool's own output — the abuse or verification command each finding prints. The **↳ rows**
beneath it list its **sub-checks**: the distinct vectors that one check covers. The per-check
documents in [`docs/`](docs/) hold the full reasoning.

Most checks (T-01 to T-18, T-21 to T-24) report a *confirmed escalation path* and print an abuse
command whose success is a shell or file access as the gained identity (`# id` showing `uid=0` or
the victim uid). T-19 and T-20's non-writable findings are *posture weaknesses*: there the "confirm"
step verifies the setting, not a root shell.

| Check | What it finds | Edge cases handled | Confirm the impact from the output |
|-------|---------------|--------------------|-------------------------------------|
| **T-01** Sudo rules | A non-admin sudo rule that escalates to root or another user; prints the shell/file break-out it grants. | `sudo -n -l` fallback when sudoers unreadable; `#include`/`@include`/`#includedir`/`@includedir` followed; `#uid` user specs; alias/Cmnd_Alias expansion; per-command `NOPASSWD:`/`PASSWD:` tags; last-match deny suppression; host-field filtering; noexec/intercept exec-cap stripping; secure_path and env_keep PATH survival; admin members skipped only when the grant adds nothing (a `NOPASSWD` grant still counts unless they already hold `NOPASSWD: ALL`); writable targets judged from the file's own owner, mode and ACL; self- and group-only run-as suppression; world-writable sudoers ignored; git safe.directory version gating. | Run the printed `spawn a shell` line (e.g. `sudo find . -exec /bin/sh \; -quit`); success is a root/victim shell — `# id` shows uid=0 or the victim uid. |
| ↳ | GTFOBins command break-outs | | |
| ↳ | ALL-grant shells | | |
| ↳ | sudoedit of sensitive files | | |
| ↳ | Writable target-binary overwrite | | |
| ↳ | Missing-target writable-ancestor creation | | |
| ↳ | Relative-command PATH hijack in scripts | | |
| ↳ | git-hook escalation | | |
| ↳ | Package-manager wildcard installs | | |
| ↳ | systemctl/journalctl pager break-outs | | |
| ↳ | Readable-sudoers exposure | | |
| **T-02** LD_PRELOAD via sudo | A sudoers setting that lets you inject a code-loading variable into a command run as another account — arbitrary code as them. | Order-sensitive env_keep (`+=`/`-=`/`=` replace); per-user and per-group Defaults scoping; interpreter-consumer gating (no FP on non-consumers); readable wrapper script running an interpreter; unreadable command → LOW unconfirmed; `!env_reset` alone is not a route; admin/self suppression; `sudo -l` fallback. | Run the printed one-liner that builds `/tmp/hook.so` then `sudo LD_PRELOAD=/tmp/hook.so <cmd>` (or `-u <victim>`); success is a shell where `# id` shows the gained identity. |
| ↳ | env_keep preserving LD_PRELOAD/LD_LIBRARY_PATH | | |
| ↳ | Defaults setenv passing loader vars | | |
| ↳ | Per-command SETENV: tag | | |
| ↳ | Interpreter vars (PYTHONPATH/PERL5LIB/RUBYLIB/RUBYOPT/NODE_OPTIONS/BASH_ENV) with a confirmed interpreter consumer | | |
| **T-03** Sudo token hijack | Unrestricted ptrace, so an attacker can hijack a sudoer's cached credential token and run sudo as root with no password. | ptrace_scope 1/2/3 closes it (clean); missing Yama file treated as unrestricted; non-sudoer foothold not reported; commented timestamp settings ignored; root account skipped; token-file uid resolved to a name without leaking it; never returns Unavailable. | If a token is cached, `sudo -i` gives a root shell (`# id` uid=0); else run the printed `sudo_inject` recipe (needs gdb + a live token), then `sudo -i`. |
| ↳ | ptrace_scope gate (0 or absent) | | |
| ↳ | Live cached token via `sudo -n -v` | | |
| ↳ | Admin-group foothold membership | | |
| ↳ | Root-audit of non-root sudoers and token-store holders | | |
| ↳ | Timestamp-policy amplifier (global type / negative timeout) | | |
| ↳ | Distro gdb hint | | |
| **T-04** Exploitable SUID/SGID | A setuid/setgid binary (known GTFOBins tool, renamed copy, or custom helper) an unprivileged user runs to get a shell or read/write as the owner/root. | Root-owned allowlisted binaries suppressed; nosuid mounts skipped; unreachable 0700/4700 parents suppressed; `root:wheel`/gid-0 binaries reported for admin-group members (root without the password sudo asks for); only the Docker overlay2 file T-12 reports is skipped, Podman layers are checked; user-to-user (non-root owner); alias-vs-real (sh/rbash→bash); setgid-only group victim; shell-exec-without-uid-raise treated as inert. | Run the printed `spawn a shell` command (e.g. `/usr/bin/find . -exec /bin/sh -p \; -quit`); success when `# id` shows the victim uid (uid=0 for root). |
| ↳ | GTFOBins setuid lookup by basename | | |
| ↳ | Renamed-copy detection by SHA-256 content match | | |
| ↳ | Custom-root-helper ELF audit (relative-command PATH hijack; hardcoded attacker-writable exec path) | | |
| **T-05** Planted SUID / loader path | A setuid binary planted in a world-writable temp dir, or a system setuid binary whose library loader path points at an attacker-writable dir — both to root. | Sticky 1777 scratch dirs still flagged (sticky stops deletion not creation); nosuid scratch skipped; non-root-owned scratch setuid skipped; setgid flagged only for root/admin groups; read-only or root-only-writable loader dirs skipped; merged-/usr dedupe. | Scratch finding prints `ls -l <file>; file <file>` to inspect; loader finding has no exploit command — drop a `.so` into the writable dir and run the binary; success is your code running as root. |
| ↳ | Planted setuid file in scratch dirs (/tmp, /var/tmp, /dev/shm) | | |
| ↳ | Writable RPATH/RUNPATH loader-path dir of a system setuid binary (readelf -d, `$ORIGIN` expanded) | | |
| **T-06** Dangerous capabilities | A binary holding a dangerous file capability (a slice of root in an xattr, no setuid bit) that an executor can abuse to become root, read protected files, or read raw disks. | Actor resolved from the file's ACL as well as its mode (named ACL users/groups; owning group judged by its true masked `GROUP_OBJ`; non-root owner counts even with no execute bit or an unmapped uid; `wheel`/`sudo`/gid-0 members kept, since a capability skips sudo's password); benign caps (net_raw/bind/admin) ignored; inheritable-only sets ignored; namespaced (v3, rootid≠0) caps ignored; malformed attributes ignored; root-owned non-executable and root-only-reachable files ignored; nosuid skipped; container overlay layers skipped (T-12); packaged newuidmap/newgidmap allowlisted (path+cap+dir pinned); stock RHEL sssd helpers skipped only while group `sssd` holds just the no-login system `sssd` account and mode/caps are as shipped; a `0750 root:root` binary reachable only by no-login system accounts (operator/sync/shutdown/halt) demoted to LOW; one finding per dangerous cap. | Run the printed `confirm:` command to verify the capability, then the printed `exploit:` one-liner when present (content-identified python/perl/ruby with an effective cap); success when it shows uid=0/gid=0 or reads /etc/shadow. For a non-interpreter binary, the `gains:` block states what the capability enables. |
| ↳ | In-process `security.capability` decode (vfs_cap_data v1/v2/v3) over the shared whole-filesystem walk; no libcap needed | | |
| ↳ | Per-finding `confirm:` (getcap/getfattr check) always; `exploit:` one-liner for a content-identified interpreter (python/perl/ruby) with an effective cap | | |
| ↳ | Eleven dangerous caps (setuid, setpcap, sys_admin/module/rawio/ptrace, dac_override, dac_read_search, chown, fowner, setgid) | | |
| ↳ | All-caps (=ep/all) | | |
| ↳ | Permitted-set test (effective flag optional), executor via directory reachability | | |
| **T-07** Writable cron | A cron job where you can edit the file, script, directory, PATH or inputs an admin's scheduled task runs — code as that user or root. | Cron-refused owner/group/world-writable crontab suppressed; group-writable spool crontab (mode ≠ 0600) ignored; sticky /tmp safe; frozen Python stdlib on 3.11+ inert; non-executable git hook skipped; safe.directory-refused repo → LOW; data-only consumers (cat/grep) and `sh -c`/`-s` ignored; distro cron.d name skipping; /dev,/proc redirect targets ignored. | Run the printed `exploit` command (e.g. `echo 'cp /bin/bash /tmp/rb; chmod +s /tmp/rb' >> <script>`), wait for the tick, then `/tmp/rb -p` gives a root shell. |
| ↳ | Writable crontab file (/etc/crontab, cron.d, spool) | | |
| ↳ | Writable executed script | | |
| ↳ | Root-owned script in a writable dir (replace) | | |
| ↳ | Relative command via writable custom PATH | | |
| ↳ | Wildcard/arg injection (tar/rsync/zip/chown/chmod) | | |
| ↳ | One hop into a called shell script | | |
| ↳ | Python stdlib/.pth/sys.path hijack | | |
| ↳ | git pull/fetch supply chain (merge/checkout/rewrite hooks; `reference-transaction` for `git fetch` on git ≥ 2.28) | | |
| ↳ | Glob/dir execute-consumers (gnuplot/run-parts/ansible) | | |
| **T-08** Writable systemd units | A systemd service, drop-in or timer (or a program it runs) you can edit or replace — code as root or the service user. | Last User=/DynamicUser= wins, commented `#User=` stays root; DynamicUser HIGH only on systemd≥232 else root; Exec prefixes `+`/`!`/`!!`/`:` resolve run-as and drop on older systemd; scanner-relative /dev/fd,/proc/self targets skipped; masked (/dev/null) units ignored; /etc drop-in overrides vendor unit; zero-DT_NEEDED ELF only with a preload; frozen stdlib on 3.11+ inert. | Run the printed `exploit` command (append to the target or sed-redirect ExecStart), then `systemctl restart <unit>` and `/tmp/rb -p` gives a root (or service-user) shell. |
| ↳ | Writable unit file | | |
| ↳ | Writable drop-in file | | |
| ↳ | Writable drop-in dir (plant new .conf) | | |
| ↳ | Writable executed program per Exec\* line | | |
| ↳ | Root-owned exec target in a writable dir (replace) | | |
| ↳ | ELF DT_RUNPATH/DT_RPATH loader-path hijack | | |
| ↳ | Python stdlib/.pth/sys.path hijack | | |
| ↳ | Writable .timer | | |
| **T-09** Writable account DBs | An account database you can write, or a hash file you can read — add a root user, set a known password, or crack hashes offline. | Writable backups ignored (login never reads them); stock 0640 root:shadow owned by T-14, not duplicated; empty/admin groups confer no access, but an unresolved LDAP/SSSD reader group is kept as `gid N` with a `getent` hint; root-owned group-write ignored; read-only mounts moot; safe placeholders (x/\*/!/\*NP\*) ignored; out-of-/etc match needs a real crypt hash, 8 aging fields and an existing account; UID 0 severity drops for nologin/locked. | Run the printed `exploit` command — append a UID 0 line then `su r00t`, `sed` root's shadow hash then `su root`, or `john /tmp/h` to crack a leaked hash. |
| ↳ | Writable passwd/shadow/group/gshadow | | |
| ↳ | Readable hash backups in /etc (shadow-, shadow~, .bak, master.passwd) | | |
| ↳ | Content-matched shadow-format backups outside /etc (/var/backups, /root, /tmp…) | | |
| ↳ | Non-root UID 0 account | | |
| ↳ | Empty passwd field | | |
| ↳ | Inline hash in passwd | | |
| ↳ | Inline hash in group | | |
| **T-10** Writable loader config | A writable dynamic-loader config file or dir that injects a malicious library into every program, including root's — to root. | Colon-/whitespace-separated preload entries split glibc-style; relative preload paths skipped (loader ignores them); duplicate entries and dirs deduped; non-regular/missing preload file suppressed; admin-group and root-group writes suppressed; read-only mounts suppressed; applies to setuid binaries too. | Run the printed exploit command (compiles `/tmp/hook.so`, appends it to the config), then trigger sudo/su/cron; `/tmp/rb -p` gives a root shell (uid=0). |
| ↳ | Writable /etc/ld.so.preload | | |
| ↳ | Writable library named in it | | |
| ↳ | Writable parent dir of a missing preload entry | | |
| ↳ | Writable /etc/ld.so.conf and ld.so.conf.d/\*.conf fragments | | |
| ↳ | Writable library search dir listed in those configs | | |
| **T-11** Writable login/boot profiles | A login, shell or boot startup file a normal user can write — code as the next user to log in or boot, usually root. | Boot/motd scripts needing an exec bit skipped when non-executable; update-motd.d dotted names skipped (run-parts rule); snippet names not matching the dir suffix skipped; sub-dirs skipped; admin-/root-group and read-only-mount writes suppressed; owner-write-by-non-root rendered distinctly. | Run the printed exploit command (appends or writes a setuid-bash dropper), then log in or reboot; `/tmp/rb -p` gives a root shell (uid=0). |
| ↳ | Writable shell profiles (/etc/profile, bash.bashrc, zsh rc/zprofile, /etc/environment) | | |
| ↳ | Writable boot scripts (/etc/rc.local, init.d/rc.local) | | |
| ↳ | Writable snippet dirs and their snippets (profile.d/\*.sh, environment.d/\*.conf, update-motd.d/\*) | | |
| **T-12** Container runtime escape | Container-runtime weaknesses (writable daemon sockets, docker-group access, privileged containers, exposed layers) that escape to host root. | Stale sockets (ECONNREFUSED) skipped; /var/run vs /run deduped; rootless/userns caps only in child namespace suppressed; CAP_SYS_ADMIN under seccomp or AppArmor/SELinux confinement suppressed; inner Docker-in-Docker socket not host's; stock 0700 overlay2 traversal-blocked; nosuid/non-world-exec layer binaries not confirmed; TCP endpoint behind `--tlsverify` quiet (`--tls` alone is not authentication); configured TCP port not listening → LOW inert. | Run the finding's printed command (docker/podman run mounting host `/`, or mount the named host disk and chroot); `# id` in the chroot shows uid=0 host root, or a layer SUID binary gives a root shell. |
| ↳ | Writable rootful daemon sockets (Docker/Podman/containerd/CRI-O/cri-dockerd) | | |
| ↳ | Non-root-owned (rootless) sockets gaining the owner | | |
| ↳ | Rootless Podman user sockets | | |
| ↳ | docker-group members reaching a live daemon | | |
| ↳ | Host socket mounted into a container | | |
| ↳ | Privileged-container escape | | |
| ↳ | World-traversable overlay2 data-root (CVE-2021-41091) | | |
| ↳ | Daemon TCP listeners without `--tlsverify` (`-H tcp://`, daemon.json `hosts`, systemd ExecStart) | | |
| ↳ | Custom `-H unix://` daemon sockets | | |
| **T-13** NFS no_root_squash | An NFS export shared read-write without root squash — a root user on any client plants a setuid shell and becomes root on the server. | Inline and full-line comments stripped; bare clients with no options skipped (server default root_squash); `ro,no_root_squash` and `no_root_squash` without `rw` skipped; `all_squash` defeats it; each client on a multi-client line judged separately. | Run the printed exploit command from a client where you are root (mount, copy bash, chmod +s), then on the server run `/srv/data/rb -p` for a root shell (uid=0). |
| ↳ | Per-client option parsing of each export line requiring `rw` and `no_root_squash` and no `all_squash` | | |
| ↳ | Space-before-parens world-export form (reported as `\*` (world)) | | |
| **T-14** Privileged groups | An ordinary user in a Unix group (lxd, disk, staff, shadow…) whose membership hands them a root shell or lets them read protected secrets. | Skips admin users (sudo/wheel/admin/root); skips a second uid-0 account; suppresses vendor-default syslog/adm-in-adm (non-login, UID<1000); staff suppressed unless /usr/local is staff-writable; daemon groups suppressed when software absent; empty shell counts as login so reported. | Run the printed exploit command for the group (e.g. lxc privileged-container chroot, `dd` of the raw root device, `cat /etc/shadow`); a root shell or readable secrets confirms it. |
| ↳ | lxd/lxc container group | | |
| ↳ | disk raw-device group | | |
| ↳ | staff writable-/usr/local | | |
| ↳ | libvirt/incus-admin/microk8s daemon groups (only if software installed) | | |
| ↳ | kmem | | |
| ↳ | adm log group | | |
| ↳ | shadow | | |
| ↳ | ssl-cert | | |
| ↳ | systemd-journal | | |
| ↳ | video | | |
| ↳ | Explicit and primary-GID membership | | |
| **T-15** Writable PATH dirs | A command-search dir (or a PATH entry set in /etc) a non-root user can write — plant a binary root later runs as root. | Sticky bit does not clear it; read-only mount suppressed; group-write by root/admin/empty group suppressed; owner root or unresolvable owner suppressed; shell expansions (`$PATH`, `~/bin`) skipped; consumer-ignored filenames skipped; merged-/usr yields dual /bin and /usr/bin findings. | Printed command `cp /tmp/payload <dir>/<name-root-runs>`; drop a payload there, and when a root cron/service/shell invokes that name it runs as root. |
| ↳ | Fixed search dirs /usr/local/{sbin,bin}, /usr/sbin, /usr/bin, /sbin, /bin | | |
| ↳ | World-/group-write or non-root-owner writers | | |
| ↳ | PATH from /etc/environment, profile.d, login.defs, sudoers secure_path, crontab/cron.d, systemd DefaultEnvironment | | |
| ↳ | `.`/empty/relative PATH entries | | |
| **T-16** doas config | A doas rule that lets an unprivileged user run commands as root (or another user), often without a password — a root shell or command escalation. | Untrusted config (group-/world-writable or non-root-owned) refused by doas, so skipped entirely; deny rules and later-deny-cancelled permits ignored; admin users and admin :groups excluded; harmless cmd (/usr/bin/id) and pinned-args permits not reported; malformed lines ignored. | Run the printed gains/exploit command (`doas /bin/sh`, `doas -u alice /bin/sh`, or a GTFOBins break-out); it yields a shell or command as the target account. |
| ↳ | /etc/doas.conf and /usr/local/etc/doas.conf | | |
| ↳ | Unrestricted permit (shell cap) | | |
| ↳ | nopass vs password-required | | |
| ↳ | Cmd-restricted permits via T-01 GTFOBins analysis | | |
| ↳ | User vs :group identity | | |
| ↳ | As-target run-as account | | |
| ↳ | keepenv LD_PRELOAD note | | |
| **T-17** Exposed credentials | Cleartext credentials, private keys and secrets another account can read — across histories, SSH, config stores, app/service configs and process command lines. | Owner-only files quiet (except histories); unreachable dir in 0700 home suppressed; empty/admin reader-group suppressed; placeholders and `$VAR` refs ignored; hidepid hides cmdline; 0400 environ inert by design; `.env.example` templates and Maven `{…}` values skipped; a password inside a URL value (`DATABASE_URL=postgres://u:pw@db`) is caught under any key name, placeholder or `${VAR}` passwords are not; UI/route/policy password keys rejected. | The matched secret is printed in clear text in the evidence line — copy and use/validate it directly (the leaked password, key file or token) against the target service or account. |
| ↳ | Shell/REPL history secrets | | |
| ↳ | Writable ~/.ssh or authorized_keys | | |
| ↳ | Readable private/host keys | | |
| ↳ | PermitEmptyPasswords | | |
| ↳ | Credential stores (fstab, netrc, pgpass, aws, kube, docker, dev files) | | |
| ↳ | Web/CMS/app configs and hashes | | |
| ↳ | Service daemon configs | | |
| ↳ | /proc cmdline secrets | | |
| ↳ | Kerberos keytabs/ccaches | | |
| ↳ | rhosts/hosts.equiv | | |
| ↳ | Mount passwords | | |
| ↳ | Other users' mail | | |
| **T-18** Writable critical configs | Root-read config files, drop-in dirs and helper scripts (PAM, sudoers, polkit, udev, GRUB, fail2ban) you can write or replace — run commands as root. | Writable sudoers/logrotate suppressed (consumer refuses attacker-owned, except a named-user ACL on root sudoers); append-only ELF, or a script with no `#!` line that is executed directly, inert so suppressed (a no-`#!` script passed to an interpreter is reported); capability.conf dormant without pam_cap.so; unreferenced fail2ban action.d skipped; package-backup suffixes ignored; polkitd-only rules.d skipped; limits/access/time confs excluded. | Run the printed exploit command (prepend pam_permit.so, replace a udev/pam_exec helper, or set a fail2ban actionban) then trigger the service; a root shell or setuid `/tmp/rb` confirms it. |
| ↳ | Writable /etc itself (ld.so.preload primitive) | | |
| ↳ | Single files sudoers/pam.conf/apt/dnf/yum/logrotate/sysctl/system.conf/grub | | |
| ↳ | Drop-in dirs and their active files | | |
| ↳ | polkit `.pkla` | | |
| ↳ | pam_exec.so helper programs | | |
| ↳ | udev `RUN+=` helper programs | | |
| ↳ | Append-only (chattr +a) script helpers | | |
| ↳ | capability.conf grants | | |
| ↳ | fail2ban action hooks on enabled running jails | | |
| **T-19** System security config | Weak host settings (sysctls, ASLR off, SELinux/AppArmor not enforcing, world-writable UMASK) that make local attacks easier or more reliable. *(posture)* | suid_dumpable=2 silent (distro default); randomize_va_space 1/2 silent; UMASK 022 silent; AppArmor unreadable profiles treated as active (normal non-root); ptrace_scope left to T-03; hidepid left to T-17; reports live values only, not sysctl.conf. | Verify with the printed `sysctl` / `cat /sys` / `grep UMASK` command; the returned value matching the finding (e.g. protected_symlinks 0) confirms the weakness — no root shell. |
| ↳ | fs.protected_symlinks=0 | | |
| ↳ | fs.protected_hardlinks=0 | | |
| ↳ | fs.suid_dumpable=1 | | |
| ↳ | kernel.randomize_va_space=0 (ASLR off) | | |
| ↳ | SELinux/AppArmor neither enforcing | | |
| ↳ | login.defs UMASK leaving the world-write bit open | | |
| **T-20** sshd config | A writable sshd_config or included drop-in (run commands as root via AuthorizedKeysCommand/ForceCommand), and `StrictModes no` (log in as another user). | Unincluded drop-ins ignored (Include required); earlier drop-in overrides a later main directive; Match scoping without leaking to global; absent sshd_config still checks /etc/ssh writability; unreadable config → error not false; admin-group or read-only-mount writers suppressed; remote-login policy left to sshd -T/T-17. | Writable: run the printed exploit (append AuthorizedKeysCommand + AuthorizedKeysCommandUser root) then connect. StrictModes: verify with `sshd -T \| grep -i strictmodes` showing `no`. |
| ↳ | Writable /etc/ssh | | |
| ↳ | Writable or replaceable sshd_config | | |
| ↳ | Writable sshd_config.d or Include-target dirs | | |
| ↳ | Writable/replaceable included drop-ins | | |
| ↳ | Writable drop-ins behind an unreadable sshd_config | | |
| ↳ | `StrictModes no` globally or in a Match block | | |
| **T-21** SysV / inetd / Postfix | Writable init scripts, inetd/xinetd config and server binaries, and Postfix pipe scripts that run as root (or a service user) on start or mail delivery. | Native unit shadows init script (LOW); boot S-link vs start-only wording; xinetd defaults/disable=yes/bad entries/one-line braces/.rpmsave/tilde names skipped; numeric user owning its own binary quiet; tcpd-wrapped real server; argv[0]/interpreter-flag decoys; /proc,/dev/stdin pseudo-paths ignored; dormant Postfix pipe demoted to LOW; user=root pipe skipped. | Run the printed `exploit` append into the script, then trigger the service (`systemctl start`) or send mail routed to the named transport; the payload runs as root/the service user. |
| ↳ | Writable /etc/init.d scripts generated into systemd units | | |
| ↳ | Writable inetd.conf/inetd.d | | |
| ↳ | Writable xinetd.conf and its includes/drop-in dirs | | |
| ↳ | Writable or replaceable inetd/xinetd server binaries | | |
| ↳ | Writable Postfix master.cf pipe-transport argv scripts | | |
| **T-22** Running-process programs | A running process whose executable or interpreter script is writable/replaceable by a non-root user — code as the process's identity on restart. | Scanner's own PID skipped; containers/chroots skipped; other-namespace /tmp scripts skipped; unlinked `(deleted)` exe inspects the file now at the path; /proc,/dev/fd pseudo-paths ignored; inline code and stdin (`-c`/`-m`/`-e`/`-s`) never treated as a script; attached/clustered interpreter flags not mistaken for the script; worker-pool PIDs deduped; hidepid → Unavailable. | Follow the printed `exploit` (mv-and-replace for a replaceable binary, or append for a script); on the next restart or run the payload executes as its effective UID (root = CRITICAL). |
| ↳ | Writable process executable (/proc/pid/exe) | | |
| ↳ | Writable-directory replaceable binary | | |
| ↳ | Writable interpreter script (first positional arg, env-unwrapped, cwd-resolved) | | |
| ↳ | Python library-path hijack (writable stdlib module, .pth, or sys.path dir) | | |
| **T-23** tmux session sockets | A live tmux session socket another user can connect to — attach and run commands as the owner (a root-owned socket yields root). | tmux ≥3.3 empty ACL quiet; `(R)`-only grant demoted to MEDIUM; unreadable ACL / non-root scan → LOW unconfirmed; version unknown still reported; custom `-S` path kept only when it is a live listening socket; ACL query never run as root; GNU screen FIFO, ssh-agent and gpg-agent sockets not reported. | Run the printed `exploit` `tmux -S <sock> attach` (or run-shell/send-keys) as the other user; a shell or command executes as the owner, shown by `id` returning the owner's uid. |
| ↳ | Default `/tmp/tmux-uid/default` and `$TMUX_TMPDIR`/`-L` sockets from /proc/net/unix | | |
| ↳ | Custom `tmux -S` sockets recovered from process cmdlines | | |
| ↳ | Cross-user connectability (write bit plus directory search) | | |
| ↳ | tmux version gate and server-access ACL read as the owner | | |
| **T-24** Passwordless databases | A local database (PostgreSQL, Redis/Valkey, MongoDB, MySQL/MariaDB) accepting a passwordless local connection — any local user connects with full/admin rights, sometimes reaching OS code execution. | pg_hba first-match shadowing, CIDR/netmask containment, samehost/samenet, IPv6, host-reachability, hostssl/hostgssenc/clientcert excluded, quoted `"all"`, pg_hba `include`/`include_if_exists`/`include_dir` expanded, custom data directories found from running postmasters; Redis instance configs (`/etc/redis/*.conf`, `/etc/redis-*.conf`, Valkey) each matched to the server that uses them by unit, command line or port, reachability via TCP/TLS-client-cert/live-socket, root-only if protected-configs/module or known <7 (version from dpkg or the RPM database); MongoDB with authorization off; MySQL include/group/version rules, per-flavour invalid booleans, defaults-file overrides; secure_file_priv gating; server-not-running demoted to LOW inert; running server whose config cannot be read (non-root scan) or that uses command-line options only → LOW unconfirmed. | Follow the `Confirm by hand` commands — connect passwordlessly (`psql -U postgres`, `valkey-cli PING`, `mongosh`, `mariadb -u root`) and run the named primitive (COPY TO PROGRAM, CONFIG SET, INTO DUMPFILE) to confirm access. |
| ↳ | Reachable PostgreSQL pg_hba trust rules (superuser/role/replication) | | |
| ↳ | Redis/Valkey default user left enabled with no password | | |
| ↳ | MongoDB `mongod` running with access control off | | |
| ↳ | Running database servers whose config could not be read (LOW unconfirmed) | | |
| ↳ | MySQL/MariaDB skip-grant-tables in config or on a live command line | | |
| ↳ | Root-run mysqld FILE+CREATE FUNCTION UDF path to OS root | | |

---

## Quick start

```sh
# Build a static binary (static is required for older glibc hosts such as Ubuntu 16.04)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o linumerator .

# Copy it to the target and run it
sudo ./linumerator      # full view
./linumerator           # low-privilege view: what *this* account can see and abuse
```

Running as root gives complete results. A low-privilege run prints a warning. Without root:
- **T-01/T-02** fall back to `sudo -n -l`.
- **T-07** cannot read the cron spool directories.
- **T-04, T-05 and T-06** walk only the directories that account can search, so a binary behind a
  directory it cannot enter is not listed. Another account might still be able to reach it.
- **T-24** often cannot read database configs (on RHEL-family hosts `/etc/redis` and the
  PostgreSQL and MongoDB data directories are closed to other users). A running server whose
  config it cannot read is reported as LOW unconfirmed, with a `confirm:` command to run by hand.

Running as a specific low-privilege account is useful for one reason: it shows exactly what that
foothold can see.

Colour is used only when stdout is a terminal. Set `NO_COLOR=1` to turn it off.

### Output

The scanner prints three things:
1. Each check as it runs.
2. A summary table with one `true`/`false`/`error` line per check, coloured by the worst severity.
3. A **Confirmed findings** list, with a pointer to the relevant document for each finding.

Each finding carries up to five labelled lines after its severity:

- `effect:` — what the finding lets an actor do.
- `who:` — the actor and the identity gained.
- `abuse:` — the remediation (what to change to close it, or an inspect-and-fix hint on
  posture/investigation findings).
- `confirm:` — a deterministic command that proves the finding's precondition. **Every**
  finding has one: `namei -l <path>` by default (it prints the mode and owner of every
  component on the way to the target, confirming reachability and writability at once),
  or a more specific check where that would mislead (`sudo -n -l` for a sudo rule,
  `id <user>` for a group, `cat <path>` for a sysctl value, `grep`/`redis-cli` for a
  database config).
- `exploit:` — the attack: a ready escalation/harvest one-liner. Printed on every finding
  that has an honest, deterministic command (the writable-target plant, the passwordless
  database connect, the credential read, and so on). Printed **only** where such a command
  exists: a posture setting, an identity-only finding, or a non-interpreter capability (T-06)
  shows none rather than a fabricated invocation. For capability findings (SUID, PATH, doas
  nopass) the attack is in the `gains:` block instead.

```
[+] T-03 - Sudo token hijack via ptrace (sudo caching)
[!] /proc/sys/kernel/yama/ptrace_scope ptrace_scope is 0 (...); sudo currently holds cached-credential files for: 1001
      severity: HIGH
      effect: a co-process run by a sudoer who holds a live sudo token can inject into it and run sudo as root without a password
      who:    sudoers (1001) -> root
      abuse:  set kernel.yama.ptrace_scope to 1 or higher (persist via /etc/sysctl.d)
      confirm:  id; cat /proc/sys/kernel/yama/ptrace_scope   # 0 allows ptrace of same-user shells; check for a cached token with: sudo -n -v
      exploit:  git clone https://github.com/nongiach/sudo_inject && cd sudo_inject && bash exploit.sh   # needs gdb and a live token; then: sudo -i

=================== Summary ===================
true   T-03   Sudo token hijack via ptrace (sudo caching)
false  T-04   Exploitable SUID/SGID binaries
...
Total: 24  With findings: 1  Clear: 23  Errors: 0
```

A plain-text copy (with no colour codes) is written to `linumerator-report-<timestamp>.log` in the
current directory. If that directory is not writable, it goes to the system temp directory instead.

---

## Severity model

A check can set severity explicitly. If it does not, severity is computed from two things: the
identity gained and the strongest capability the finding gives.

| Capability given | Gains root | Gains another user |
|------------------|-----------|--------------------|
| Code execution (shell, command, library load, …) | CRITICAL | HIGH |
| Write files | HIGH | MEDIUM |
| Read files | MEDIUM | LOW |
| Control of a path that a privileged process runs (writable script, unit, binary) | CRITICAL | HIGH |
| Host configuration note (no actor, no victim, e.g. ASLR, sysctl values) | LOW | — |

---

## How it avoids false positives

A finding is reported only if it holds **on this host, for this actor**. Examples, all covered by
unit tests:

- **Group membership is resolved.** A file that is group-writable is reported only if the group has
  a real member who is not already root. A file writable only by an empty group gives no one
  anything new; for most checks, neither does one writable only by an admin group
  (`sudo`/`wheel`/`admin`), whose members can already edit it through sudo. A group missing from the local
  files (for example one served by LDAP) cannot be proved empty, so it is kept.
- **Execution is resolved.** T-04 and T-06 report a setuid or capability binary only if a non-root
  account can execute it and search every directory on the way. A `0700` root binary, or one in a
  `0700` root directory, grants nothing. T-06 resolves the executor from the file's POSIX ACL as
  well as its mode bits: a named-user ACL grant is named, an owning group is judged by its true
  masked permission (not the group bits an ACL turns into a mask), and a non-root owner counts even
  with no execute bit (it can `chmod +x`) or an unmapped uid. When the only executor is a group of
  no-login system accounts (`operator`, `sync`, `shutdown`, `halt`), the finding is kept but LOW.
- **Admin users are skipped only when nothing is gained.** Members of `sudo`/`wheel`/`admin` reach
  root through sudo **with their own password**, which an attacker holding the account through an
  SSH key or a service compromise may not have. A password-required sudo rule, a doas rule or a
  group membership adds nothing for them and is not reported. A route to root that skips the
  password is reported: a `NOPASSWD` sudo grant (unless they already hold `NOPASSWD: ALL`), or a
  setuid binary (T-04) or capability binary (T-06) runnable by `wheel` or gid 0. Uid-0 accounts are
  always skipped.
- **Mount options are honoured.**
  - Paths on read-only mounts are not reported as writable.
  - SUID binaries and file capabilities on `nosuid` mounts are not reported.
- **Sudoers is handled the way sudo handles it.**
  - Aliases are expanded.
  - Last-match-wins `!cmd` denials are applied.
  - `NOEXEC`/`EXEC` tags and scoped `Defaults` are applied.
  - Host-specific rules are matched against this host's names and IPs.
  - Arguments are checked for being pinned versus attacker-controlled.
  - `sudoedit` grants are rated by the file they cover.
- **systemd is handled the way systemd handles it.**
  - Drop-ins are collected across the whole unit search path, with higher-priority directories taking precedence.
  - The **last** `User=` wins.
  - Writable drop-in files and drop-in directories are both covered.
- **Directory semantics are applied.**
  - A file in a writable directory is reported as replaceable.
  - A sticky directory protects its files, unless a non-root account owns that directory.
- **Configuration is read the way the daemon reads it.**
  - `sshd_config.d` drop-ins count only when an `Include` actually pulls them in.
  - Namespaced file capabilities (a v3 `security.capability` attribute whose `rootid` is not 0) are not counted as host escalations, because the kernel applies them only inside that user namespace.
  - A container-runtime socket must be a real socket with a live daemon behind it; a stale socket file is not reported.
  - `userns-remap` is not trusted, because a client can disable it per container.
- **Vendor defaults are recognised.** Stock memberships such as `syslog` in `adm` are not reported.
  Packaged capability helpers (RHEL `newuidmap`/`newgidmap`, and the sssd children in
  `/usr/libexec/sssd`) are skipped only while their path, mode and capabilities are as shipped,
  and, for sssd, only while group `sssd` holds just the no-login system `sssd` account. Any
  change from that is reported.

---

## Comparison with linPEAS and LinEnum-ng

Linumerator is **not** a replacement for broad enumeration tools. It trades breadth for
precision: fewer checks, each one engineered to report only exploitable paths, with a verdict and
the evidence behind it.

### Where Linumerator is the better fit

- **Reports that people act on.** Each line is a verdict with evidence, an actor, an impact rating
  and a confirmation command. That makes it suitable for an audit finding, a remediation ticket or a
  CI gate, rather than a dump that someone has to triage.
- **Fewer false positives.** It resolves group membership, parent-directory reachability, mount options, sudoers semantics
  (aliases, `!cmd` denials, `NOEXEC`), systemd drop-in precedence and daemon configuration includes
  before reporting. Broad enumerators tend to report the raw signal instead, such as "group-writable
  file" or "sudo rule present", and leave the analyst to decide whether it is exploitable.
- **User-to-user escalation.** Paths to a service account, not only to root, are first-class
  findings.
- **Sensitive or production environments.** It sends no network traffic, does no brute forcing,
  never prompts for a sudo password and makes no changes to the host. Its output is predictable.
- **"Unknown" stays visible.** A check that cannot run says so (`error`). A missing tool or an
  unreadable file never turns into a silent "clean".

### Where linPEAS or LinEnum-ng are the better fit

- **Kernel and sudo exploit suggestions.** linumerator does not match the kernel or sudo version against known CVEs.
- **Wide first-pass enumeration**: processes, network, installed software, cloud metadata,
  Kubernetes, databases, web servers, documents and file-wide password hunting.
- **Situations where breadth matters more than precision**, such as a CTF, or when you want every
  lead and will triage by hand.

A practical workflow is to run linumerator for the confirmed, prioritised findings, and to run a
broad enumerator alongside it for leads outside linumerator's 24 checks.

---

## Requirements

- Linux on x86-64. The build is `GOOS=linux`; other architectures can be cross-compiled with Go.
- **T-05** uses `readelf` (binutils) for its loader-path sub-check, when `readelf` is available.
- **T-06** needs no tool. It reads each file's `security.capability` attribute and decodes it
  itself, so libcap (`getcap`) does not have to be installed.
- Building needs Go 1.20 or later.

Other tools are used when present, and a missing one only narrows the result:
- **T-04** asks `dpkg -S` or `rpm -qf` whether a custom setuid binary is packaged.
- **T-24** reads the Redis version from the dpkg status file or, on RPM hosts, from
  `rpm -qf --qf '%{VERSION}'`, because the root-reachable Redis primitives depend on it.
- **T-01** and **T-07** read `git --version`, because git's `safe.directory` protection depends on it.
- **T-08** needs the systemd version, because some unit options depend on it. It reads the version
  from systemd's shared-library name, and falls back to `systemctl --version`.
- **T-23** reads `tmux -V`. On tmux 3.3 or later, it lists the server's access list as the socket's
  owner: `timeout 5 runuser -u <owner> -- tmux -S <socket> server-access -l`. It never runs a tmux
  client as root.

The only external commands it runs are local and read-only: `readelf`, `sudo -n -l`,
`sudo -n -v`, `sudo -V`, `hostname`, `id`, `git --version`, `systemctl --version`, `dpkg -S`,
`rpm -qf`, `tmux -V` and the `tmux server-access -l` query above. T-12 also opens a local Unix-socket
connection to a container-runtime socket and closes it at once, without sending anything. This tells
a live daemon from a stale socket file. Whether a Docker `-H tcp://` port is listening is read from
`/proc/net/tcp` and `/proc/net/tcp6`; no TCP connection is made.

---

## Development

```sh
gofmt -l ./checks          # expect no output
go vet ./...
go test ./...
```

- `checks/registry.go` lists every check, in output order.
- Each check lives under `checks/pkg/<name>` as a pure `scan(probe.Target)` function.
- `checks/probe/probetest` builds sandbox roots for tests. It provides fake `/etc/passwd`,
  `/etc/group`, mounts, canned command output, owned files and real Unix sockets.
- [`tools/selftest/`](tools/selftest/README.md) contains self-test harnesses for disposable VMs.
  They plant real misconfigurations and false-positive traps for every check, then revert them,
  with a drift check. **Run them on throwaway VMs only.**

### Layout

```
main.go                 entry point
checks/registry.go      the check list (ID, ATT&CK ref, name, doc)
checks/runner.go        runs checks, prints summary/findings, writes the report log
checks/probe/           filesystem, identity, mount and reporting primitives
checks/pkg/<check>/     one package per check, each with its own tests
docs/                   one document per check (T-01 ... T-24)
tools/selftest/         VM self-test harnesses
```

---

## Known limitations

- It does not cover kernel or sudo version CVE matching, network or service enumeration,
  container-escape techniques beyond the runtime sockets, group access, privileged containers and
  exposed layers that T-12 covers, cloud metadata, or file-wide password hunting.
- Each check's own limits are listed in the "Known limits" section of its document in
  [`docs/`](docs/).
