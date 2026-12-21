# Linumerator

A Linux privilege-escalation scanner that reports **confirmed, exploitable paths** rather than
everything that might be interesting. Each of its 20 checks gives a clear verdict. Each finding
says who can abuse it, what identity they end up with, how severe that is, and the exact command
that shows it.

Linumerator **does not exploit anything**. It reads files and runs a small set of local, read-only
commands. Abuse commands are printed for a human to confirm by hand.

<p align="center">
  <img src="img/linumerator.png" width="600"
       alt="linumerator running as a low-privilege user on Ubuntu: gradient banner, run context, the 18 checks and the summary table">
</p>

<p align="center"><sub>A low-privilege run on Ubuntu. T-01 and T-02 report <code>error</code> rather than
<code>false</code>, because without root the sudoers policy could not be read. linumerator never treats
"could not check" as "clean".</sub></p>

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
  unit tests (344 at the time of writing) run each check against a throwaway root directory. A VM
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
| T-08 | Writable systemd service files | T1543.002 | [T-08](docs/T-08-writable-systemd-services.md) |
| T-09 | Writable account databases | T1098.001 | [T-09](docs/T-09-writable-account-databases.md) |
| T-10 | Writable dynamic-loader config (ld.so.preload, ld.so.conf.d) | T1574.006 | [T-10](docs/T-10-writable-ld-so-preload.md) |
| T-11 | Writable login and boot profiles | T1546.004 | [T-11](docs/T-11-writable-login-profiles.md) |
| T-12 | Docker privilege escalation | TA0004 | [T-12](docs/T-12-docker-privilege-escalation.md) |
| T-13 | NFS exports without root squash | — | [T-13](docs/T-13-nfs-root-squash.md) |
| T-15 | Privileged group membership (lxd/lxc, disk, libvirt, incus-admin, microk8s, adm, shadow, …) | TA0004 | [T-15](docs/T-15-privileged-groups.md) |
| T-16 | Writable directories on the command search path | T1574.007 | [T-16](docs/T-16-writable-path-dirs.md) |
| T-17 | Permissive or writable doas configuration | T1548.003 | [T-17](docs/T-17-doas-configuration.md) |
| T-18 | Exposed credentials in shell history, SSH keys, config stores and process command lines | T1552 | [T-18](docs/T-18-exposed-credentials.md) |
| T-20 | Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB) | T1556.003 | [T-20](docs/T-20-writable-critical-configs.md) |
| T-21 | System security configuration (kernel sysctls, ASLR, SELinux/AppArmor, login.defs) | — | [T-21](docs/T-21-system-security-configuration.md) |
| T-23 | SSH daemon configuration and writable sshd config files | T1021.004 | [T-23](docs/T-23-sshd-configuration.md) |

T-21 and T-23 are **configuration posture** checks (T-14 and T-22 were folded into T-21). Their findings are mostly LOW or MEDIUM
deviations from an expected value (HIGH for an extreme value such as `fs.suid_dumpable=1`
or `UMASK 000`; CRITICAL only for a writable sshd configuration), so
`true` in T-01 to T-20 keeps meaning "an escalation path exists". Linumerator assesses and
reports. Remediation is left to the auditor, who works from the evidence, the `fix:`
hint on each finding and the "Fix" section of each check document.

Each document in [`docs/`](docs/) covers four things:
- what the check looks for
- what it deliberately does not report, and why
- its expected output
- its known limits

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

Running as a specific low-privilege account is useful for one reason: it shows exactly what that
foothold can see.

Colour is used only when stdout is a terminal. Set `NO_COLOR=1` to turn it off.

### Output

The scanner prints three things:
1. Each check as it runs.
2. A summary table with one `true`/`false`/`error` line per check, coloured by the worst severity.
3. A **Confirmed findings** list, with a pointer to the relevant document for each finding.

```
[+] T-03 - Sudo token hijack via ptrace (sudo caching)
[!] /proc/sys/kernel/yama/ptrace_scope ptrace_scope is 0 (...); sudo currently holds cached-credential files for: 1001
      severity: HIGH
      effect: a co-process run by a sudoer who holds a live sudo token can inject into it and run sudo as root without a password
      who:    sudoers (1001) -> root
      abuse:  git clone https://github.com/nongiach/sudo_inject && cd sudo_inject && bash exploit.sh   # ...

=================== Summary ===================
true   T-03   Sudo token hijack via ptrace (sudo caching)
false  T-04   Exploitable SUID/SGID binaries
...
Total: 18  With findings: 1  Clear: 17  Errors: 0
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
  a real member who is not already root. A file writable only by an empty group, or only by an
  admin group (`sudo`/`wheel`/`admin`), gives no one anything new.
- **Admin users are skipped.** Members of `sudo`/`wheel`/`admin` and uid-0 accounts already hold
  root, so a sudo rule, doas rule or group membership is not a *new* escalation for them.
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
  - Namespaced file capabilities (`[rootid=N]`) are not counted as host escalations.
  - A Docker socket must be a real socket.
  - `userns-remap` is not trusted, because a client can disable it per container.
- **Vendor defaults are recognised.** Stock memberships such as `syslog` in `adm` are not reported.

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

- **Kernel and sudo exploit suggestions.** linumerator does not do CVE/version matching.
- **Wide first-pass enumeration**: processes, network, installed software, cloud metadata,
  Kubernetes, databases, web servers, documents and file-wide password hunting.
- **Situations where breadth matters more than precision**, such as a CTF, or when you want every
  lead and will triage by hand.

A practical workflow is to run linumerator for the confirmed, prioritised findings, and to run a
broad enumerator alongside it for leads outside linumerator's 20 checks.

---

## Requirements

- Linux on x86-64. The build is `GOOS=linux`; other architectures can be cross-compiled with Go.
- **T-06** uses `getcap` (libcap). It is found by absolute path first, so a low-privilege `PATH`
  without `/usr/sbin` still works. If `getcap` is missing, T-06 reports `error`, not `false`.
- **T-05** uses `readelf` (binutils) for its loader-path sub-check, when `readelf` is available.
- Building needs Go 1.20 or later.

The only external commands it runs are local and read-only: `getcap`, `readelf`, `sudo -n -l`,
`sudo -n -v`, `hostname` and `id`.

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
docs/                   one document per check (T-01 ... T-23; T-14, T-19, T-22 retired); docs/reviews/ holds change reviews
tools/selftest/         VM self-test harnesses
```

---

## Known limitations

- It does not cover kernel or sudo version CVE matching, network or service enumeration,
  container-escape enumeration beyond Docker, cloud metadata, or file-wide password hunting.
- Each check's own limits are listed in the "Known limits" section of its document in
  [`docs/`](docs/).
