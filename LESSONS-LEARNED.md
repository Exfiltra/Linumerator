# Why Linumerator does not report certain things

Linumerator is deliberately quiet about a number of issues that other tools flag. If you
expected a finding and did not get one, this page explains why. The short version: a result
means **an attacker can actually gain the privilege**, not that a setting merely looks weak.
Everything below was tested on real systems — Ubuntu, CentOS, Kali and AlmaLinux — not taken
from documentation.

## The rule behind every decision

When Linumerator reports something, it is telling you there is a real, usable path to higher
privilege. A weak-looking configuration that cannot actually be exploited is not reported as a
finding, because mixing "this could be tidier" in with "an attacker can become root" makes the
real problems harder to see. Where a weak setting is worth noting but is not a direct path, it
is reported separately and at low severity, so a positive result always keeps its meaning.

---

## 1. A config file you can write is not always a config file that is used

This is the most common surprise. Several privileged programs **refuse to use a configuration
file that an ordinary user could have altered**. Reporting such a file as a way to get root
would be wrong, because the program never reads it. Confirmed on all four test systems:

- **sudo** uses a `sudoers` file only if it is owned by root and is not writable by other
  users. A world-writable or non-root-owned `sudoers` file is ignored, and a world-writable
  main `/etc/sudoers` disables sudo completely.
- **cron** ignores any `/etc/cron.d` file or system crontab that is group- or world-writable,
  or owned by someone other than root, and ignores any personal crontab that is not private.
- **logrotate** ignores any configuration file that is group- or world-writable or not owned
  by root.
- **doas** ignores `/etc/doas.conf` unless it is owned by root and not writable by others.

Because of this, Linumerator does not report these files as a path to root just because they
are writable — the program would never act on the change.

**Planting a new file does not help either.** If a directory such as `/etc/sudoers.d` or
`/etc/cron.d` is writable, any file you create there belongs to you, and these programs reject
a file they do not see as trustworthy. So a writable configuration *directory* is not treated
as a path to root on its own.

**What Linumerator still does report**, because these genuinely run attacker-controlled code:
a script or program that a cron job runs and that you can write; scripts in the hourly, daily,
weekly and monthly cron directories; and configuration for programs that do **not** check who
owns their files — such as PAM, udev, systemd services, the SSH daemon, Polkit, kernel-module
settings, and package-manager hooks. Those remain findings.

## 2. Being able to overwrite a setuid program does not give you root

It seems obvious that replacing a setuid-root program with your own code would give you root.
It does not. The moment an ordinary user writes to such a file, the system **removes its
special privileges** — the replacement runs with your own permissions, not root's. The only
remaining risk is that an administrator later runs a program you have modified, and the cases
where that happens automatically (through cron or system services) are already covered by the
cron and service checks. So Linumerator does not report "you can write this setuid program" as
a direct path to root.

## 3. Being in the `root` group is not the same as being root

A user who is a member of the `root` group still cannot do what root can: on a standard system
such a user cannot modify root's files, is not granted sudo, cannot read the password hashes,
and holds no special powers. Linumerator never treats group membership alone as "you are root".

## 4. A writable `/etc` is reported — for the right reason

When the `/etc` directory itself is writable, that genuinely does lead to root, but not by
editing the sudo or password files (the system rejects the replacements, which now belong to
you). The path that actually works uses the system's library-preload file, which runs your
code as root the next time any privileged program starts. Linumerator reports writable `/etc`
and describes that real path, rather than a method that would not work.

---

## 5. Weak settings that are not, by themselves, a way in

Hardening options make a system more resistant to *other* flaws, but on their own they do not
hand an attacker higher privilege. Reporting them as exploitable would drown out the findings
that matter, so Linumerator leaves them out or keeps them at low severity:

- **Kernel tuning options** that limit the damage of other bugs (hiding kernel addresses,
  restricting debugging, BPF, user namespaces, and so on). None is a path by itself.
- **Mount options** such as `nosuid` or `noexec` on `/tmp`, `/home` or `/boot` — good
  practice, not an escalation.
- **Hidden process listings** (`hidepid`). Instead of flagging the setting, Linumerator looks
  at whether any password is *actually visible* in another user's running command line, and
  reports that.
- **SSH login policy** (root login, password login, X11 and agent forwarding). These are about
  remote exposure, not local privilege escalation. A writable SSH configuration file, which is
  a real path, is still reported.
- **Password-ageing and hashing policy** and the everyday default file-creation mask. These are
  policy choices, not a way in. A mask that makes new files writable by everyone *is* reported.

The few posture items that do have a concrete consequence — setuid programs allowed to dump
memory, certain filesystem protections turned off, address-space randomisation disabled, and a
disabled mandatory-access-control system — are kept, but reported as low or medium severity and
separately from the exploit findings.

## 6. Credential files: only what is directly usable

- **An NFS export with `no_all_squash`** is the normal default; the genuinely dangerous setting
  (`no_root_squash`) is already reported.
- **Encrypted stores** such as password managers, the `pass` store or version-control caches:
  a readable file is useless without the master key or passphrase, so it is not a finding.
- **Files matched only by a backup-like name** (`*.bak`, anything containing "dump"): too many
  harmless matches for the rare real one. Clearly usable credentials — Kerberos tickets,
  shared-network passwords in mount tables, trust files, a readable audit log — are what is
  worth reporting.
- **Backup copies of the password database that you can write**: the login, `su` and `sudo`
  programs never read them, so writing them achieves nothing. A backup you can *read* is still
  reported, because it exposes the hashes.

## 7. What Linumerator will not do on principle

To stay safe to run on a live system and to avoid false alarms, Linumerator never:

- tries passwords against databases or services — it reads their configuration instead;
- captures network traffic to test for sniffing — it infers that from permissions and group
  membership;
- makes an interactive sudo call — it only uses the form of the command that never prompts;
- copies secrets into its output — it reports that a file such as the password-hash file is
  readable, never its contents.

## 8. A session socket you can reach is control; an agent socket you can reach is not

A `tmux` or `screen` server runs as its owner and does whatever a connecting client asks, so
being able to connect to its socket is a shell as that owner — a root-owned socket is a root
shell. This was confirmed directly: an ordinary user connected to a root `tmux` socket and ran
a command as root. Linumerator reports such a socket.

An `ssh-agent` socket is different, even though it looks similar. The agent checks **who** is
connecting and refuses anyone whose account does not match its own — so making the socket
world-writable does **not** let another user borrow the loaded keys. This was tested the same
way: with the socket opened to everyone, a second user was still refused. Reporting a writable
agent socket as a way in would be a false alarm, so Linumerator does not — it reports only the
session sockets that genuinely hand over control. This is the same discipline as the setuid and
root-group cases above: the permission bit is not the whole story; what the program actually
does with the connection decides whether it is a finding.

The same holds for the session programs themselves, and it changes between versions. Newer
tmux (3.3 and later) keeps its own list of who may connect and turns everyone else away, even
when the socket is open to all; only a person the session owner explicitly added gets in. GNU
screen behaves similarly — tested with everything opened up, it still refused another user.
So Linumerator asks the program's own list on newer tmux, and does not report screen at all.

When Linumerator does need to ask a tmux session for its list, it asks **as the session's
owner**, never as root. Whatever is listening on a socket can tell the connecting tmux client
to start a program, so a scanner connecting as root to a socket someone else controls would
hand that person root. An assessment tool must never become the way in.

## 9. A container socket, or being in the `docker` group, only matters if a rootful daemon answers

Talking to a container runtime's socket is a root shell on the host — *when the daemon on the
other end runs as root*. That is not a given. The daemon owns the socket it listens on, so a
socket owned by an ordinary user belongs to a **rootless** Docker or Podman: connecting to it
gives you that user, not root. Linumerator looks at who owns the socket and reports the owner it
actually hands over — root for a root-owned socket, the ordinary user (a lesser finding) for a
rootless one. The same correction applies inside a container: a daemon socket mounted in from
the host is an escape to host root only if it is the host's root-owned socket, not the
container's own rootless one.

Being in the `docker` group is reported the same careful way. The group only reaches root if
there is actually a rootful daemon for its members to talk to: the group owns a running socket,
or the service is set to start on its own. On a rootless-Docker host the group exists but leads
nowhere, and if the socket has been handed to a different group the `docker` group cannot use it
at all. Linumerator checks for a reachable rootful daemon before reporting the group; the group
on its own is not a finding.

## 10. Having a powerful capability in a container is not the same as being able to escape

A container that holds `CAP_SYS_ADMIN` looks like it can mount the host's disk and walk out. In
practice a single capability is rarely enough: the default seccomp filter blocks the `mount`
call, an AppArmor or SELinux profile confines what the process can touch, and the host's disks
may not even be visible inside the container. Reporting "has CAP_SYS_ADMIN" as an escape would
raise an alarm on ordinary hardened containers that cannot actually get out. Linumerator reports
the escape only when every piece is in place at once: the capability is held in the host's own
user namespace, no seccomp filter is applied, no confining security profile is in force, and a
real host disk is present to mount. Short of all four, it stays quiet.

## 11. The loader does not search every library path the same way

A writable directory in a program's built-in library search path (its RPATH/RUNPATH) lets an
attacker drop a malicious library the program will load. But the dynamic loader has rules about
which of those paths it actually uses, and a path it never consults is not a way in. Two rules
matter. First, a program can carry both an old-style `RPATH` and a newer `RUNPATH`; when it has
both, the loader uses only the `RUNPATH` and ignores the `RPATH` entirely — so a writable
`RPATH` directory on such a program is a false alarm. Second, these paths often contain the
token `$ORIGIN`, meaning "the directory the program really lives in" — and the loader expands it
from the program's real location, following any symlink, not from the name used to launch it.
Linumerator follows both rules: it checks `RUNPATH` in preference to `RPATH`, and resolves
`$ORIGIN` against the binary's real path, so it names the directory the loader will genuinely
search.

A third rule: the loader only searches these paths when it has a library to find. A program
built with no library dependencies at all (no `DT_NEEDED` entries — `-nostdlib` or static
builds) loads nothing of its own; testing with `LD_DEBUG=libs` confirmed the loader never
looked in its library path. The exception is a preloaded library (from `/etc/ld.so.preload` or
an `LD_PRELOAD` the service sets): one named without a directory is looked up through the
program's `RUNPATH` or `RPATH`, and the preload's own dependencies through its `RPATH`.
Linumerator skips the dependency-free case unless such a preload is in effect. A line commented
out with `#` in `/etc/ld.so.preload` preloads nothing and does not count.

---

**In short:** Linumerator reports a problem when there is a real way for an attacker to use it,
and stays quiet — or drops to low severity — when there is not. A missing finding is usually a
deliberate choice, made after testing the behaviour on a real system, not an oversight.
