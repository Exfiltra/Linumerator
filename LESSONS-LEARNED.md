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

---

**In short:** Linumerator reports a problem when there is a real way for an attacker to use it,
and stays quiet — or drops to low severity — when there is not. A missing finding is usually a
deliberate choice, made after testing the behaviour on a real system, not an oversight.
