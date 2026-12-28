#!/usr/bin/env bash
#
# fulltest.sh — plant privilege-escalation + false-positive scenarios covering
# ALL live checks (T-01..T-27, including T-20/T-21/T-23/T-24/T-26/T-27 and the
# named-ACL false negative), so you can run the scanner by hand and eyeball its
# output against the manifest this prints. Pairs with fulltest-revert.sh.
#
# IT MODIFIES REAL SYSTEM STATE: /etc/group, /etc/shadow mode, an /etc/ssh host-key
# mode, /etc/sudoers.d, /etc/doas.conf, ld.so.conf, ASLR + ptrace sysctls, docker
# and exports config, /usr/local/{bin,sbin} modes, and plants SUID binaries and
# cron/systemd units. Original modes/values are saved under /opt/st/.orig so the
# revert can restore them exactly. THROWAWAY VM ONLY.
#
# Usage:  sudo ./fulltest.sh            # plant + print manifest
#         sudo ./fulltest-revert.sh     # undo + drift check
#
# The scanner is NOT run here. After planting, run YOUR tool as the identity named
# in the "see as" column of the manifest (root sees everything; stt01 for the sudo
# cases; stlow for the generic low-priv view).
set -u

ROOT=/opt/st
ORIG="$ROOT/.orig"
SUDOER=stt01       # sudo/doas RULE test user — deliberately kept OUT of every admin
                   # group so T-01/T-02/T-17 exercise the planted rules, not group noise
SUDOG=stsudo       # sudo-GROUP foothold user for the token-hijack case (T-03 only)
LOW=stlow          # generic unprivileged user to run the scan as
VIC=stvic          # cron/service run-as victim (T-07, T-08)
MEM=stmem          # group-membership test user (T-12, T-15)

say(){ printf '%s\n' "$*"; }
hd(){ printf '\n==== %s ====\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { say "must run as root"; exit 2; }
[ -e "$ROOT/.state" ] && { say "already planted (found $ROOT/.state). Run fulltest-revert.sh first."; exit 2; }

mkdir -p "$ROOT" "$ORIG"
: > "$ROOT/.state"
# save_mode PATH  -> record current octal mode+owner so revert can restore it
save_mode(){ [ -e "$1" ] && printf '%s %s %s\n' "$1" "$(stat -c '%a' "$1")" "$(stat -c '%U:%G' "$1")" >> "$ORIG/modes"; }
save_val(){ printf '%s %s\n' "$1" "$(cat "$1" 2>/dev/null)" >> "$ORIG/vals"; }

if [ -f /etc/debian_version ]; then DEB=1; else DEB=0; fi

hd "SETUP users"
for u in "$SUDOER" "$SUDOG" "$LOW" "$VIC" "$MEM"; do useradd -m "$u" 2>/dev/null && say "created $u" || say "$u exists"; done

# ---------------------------------------------------------------- T-01 sudo rules
hd "T-01 sudo rules  (see as: $SUDOER via 'sudo -l', or root)"
cat > /etc/sudoers.d/st_t01 <<EOF
# POSITIVE: GTFOBins editor as root with no password -> must be flagged (root)
$SUDOER ALL=(ALL) NOPASSWD: /usr/bin/vim
# FP (audit #3): group-only run-as -> runs as $SUDOER with group adm, NOT root
$SUDOER ALL=(:adm) NOPASSWD: ALL
# FP (audit #4): rule scoped to another host -> must NOT apply here
$SUDOER nosuchhost123=(ALL) NOPASSWD: ALL
# FP (audit #4): pinned action subcommand, no pager/breakout -> must NOT be flagged
$SUDOER ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx
# FP (audit #4): grant then later deny of same cmd (last-match wins) -> NOT runnable
$SUDOER ALL=(ALL) NOPASSWD: /usr/bin/less
$SUDOER ALL=(ALL) NOPASSWD: !/usr/bin/less
EOF
if visudo -cf /etc/sudoers.d/st_t01 >/dev/null 2>&1; then say "planted /etc/sudoers.d/st_t01 (1 real + 4 FP cases)"; else rm -f /etc/sudoers.d/st_t01; say "!! st_t01 invalid, removed"; fi

# ---------------------------------------------------------------- T-02 LD_PRELOAD via sudoers
hd "T-02 LD_PRELOAD through sudoers  (see as: $SUDOER or root)"
cat > /etc/sudoers.d/st_t02 <<EOF
# POSITIVE: env_keep preserves LD_PRELOAD -> any sudo cmd becomes code exec as root
Defaults env_keep += LD_PRELOAD
$SUDOER ALL=(ALL) NOPASSWD: /usr/bin/id
EOF
if visudo -cf /etc/sudoers.d/st_t02 >/dev/null 2>&1; then say "planted /etc/sudoers.d/st_t02 (global env_keep LD_PRELOAD)"; else rm -f /etc/sudoers.d/st_t02; say "!! st_t02 invalid, removed"; fi

# ---------------------------------------------------------------- T-03 sudo token hijack
hd "T-03 sudo token hijack  (see as: $SUDOG; needs ptrace_scope=0 + admin group)"
save_val /proc/sys/kernel/yama/ptrace_scope
echo 0 > /proc/sys/kernel/yama/ptrace_scope 2>/dev/null && say "set ptrace_scope=0" || say "(no Yama ptrace_scope on this host)"
if [ "$DEB" -eq 1 ]; then ADMG=sudo; else ADMG=wheel; fi
# Use a DEDICATED user for the admin-group foothold. If we put $SUDOER in the sudo
# group instead, the stock %sudo/%wheel ALL=(ALL) ALL rule would (a) add noise to the
# T-01 scan of $SUDOER and (b) make T-17 skip every doas rule for $SUDOER as a
# non-escalation (already root-equivalent) — masking the real T-17 positive.
gpasswd -a "$SUDOG" "$ADMG" >/dev/null 2>&1 && say "added $SUDOG to $ADMG (POSITIVE: foothold in sudo-capable group; $SUDOER stays non-admin)"

# ---------------------------------------------------------------- T-04 exploitable SUID
hd "T-04 exploitable SUID  (see as: anyone)"
cp /bin/bash "$ROOT/st_rootbash" 2>/dev/null && chown root:root "$ROOT/st_rootbash" && chmod 4755 "$ROOT/st_rootbash" \
  && say "POSITIVE: $ROOT/st_rootbash = 4755 renamed copy of bash (content match)"

# ---------------------------------------------------------------- T-05 SUID in bad location
hd "T-05 SUID in attacker-controlled location  (see as: anyone)"
cp /bin/bash /tmp/st_suidbash 2>/dev/null && chown root:root /tmp/st_suidbash && chmod 4755 /tmp/st_suidbash \
  && say "POSITIVE/#7: 4755 root bash in sticky /tmp -> 'planted backdoor' finding"
save_mode /usr/local/bin
chmod 0777 /usr/local/bin
cp /bin/bash /usr/local/bin/st_ulbash 2>/dev/null && chown root:root /usr/local/bin/st_ulbash && chmod 4755 /usr/local/bin/st_ulbash
say "#7: world-writable /usr/local/bin holding a SUID (also T-04 + T-16)"

# ---------------------------------------------------------------- T-06 dangerous caps
hd "T-06 file capabilities  (see as: anyone; needs setcap)"
cp /bin/true /usr/local/bin/st_cap 2>/dev/null
if command -v setcap >/dev/null && setcap cap_setuid+ep /usr/local/bin/st_cap 2>/dev/null; then
  say "POSITIVE: /usr/local/bin/st_cap has cap_setuid=ep (Critical)"
else say "(setcap unavailable; T-06 positive skipped)"; rm -f /usr/local/bin/st_cap; fi
say "NOTE #6: also check the scanner does NOT flag stock newuidmap/newgidmap (RHEL/Fedora)"

# ---------------------------------------------------------------- T-07 cron
hd "T-07 cron  (see as: root; /etc/cron.d is world-readable so $LOW sees the lines too)"
mkdir -p "$ROOT/t07"
# POSITIVE: world-writable script run by root cron
printf '#!/bin/sh\n: t07w\n' > "$ROOT/t07/wscript.sh"; chown root:root "$ROOT/t07/wscript.sh"; chmod 0777 "$ROOT/t07/wscript.sh"
printf '* * * * * root %s/t07/wscript.sh\n' "$ROOT" > /etc/cron.d/st_t07_writable
# POSITIVE: root 0755 script in a world-writable NON-sticky dir
mkdir -p "$ROOT/t07/repldir"; chmod 0777 "$ROOT/t07/repldir"
printf '#!/bin/sh\n: t07r\n' > "$ROOT/t07/repldir/script.sh"; chown root:root "$ROOT/t07/repldir/script.sh"; chmod 0755 "$ROOT/t07/repldir/script.sh"
printf '* * * * * root %s/t07/repldir/script.sh\n' "$ROOT" > /etc/cron.d/st_t07_dir
# POSITIVE: PATH= includes writable dir + relative command, runs as $VIC
mkdir -p "$ROOT/t07/pbin"; chmod 0777 "$ROOT/t07/pbin"
printf 'PATH=%s/t07/pbin:/usr/bin:/bin\n* * * * * %s st_relcmd\n' "$ROOT" "$VIC" > /etc/cron.d/st_t07_path
# FP (audit #1): redirect target treated as executable. /var/log is 775 root:syslog on Ubuntu.
touch /var/log/st_t07.log
printf '* * * * * root /usr/bin/true >> /var/log/st_t07.log\n' > /etc/cron.d/st_t07_fp_redirect
# FP (audit #2b): absolute glob -> expansions are /-prefixed, never option-like
printf '* * * * * root /usr/bin/tar czf /tmp/st_t07.tgz /etc/skel/*\n' > /etc/cron.d/st_t07_fp_wild
# NEGATIVE (TC6): root 0755 script in a STICKY writable dir -> NOT replaceable
mkdir -p "$ROOT/t07/stickydir"; chmod 1777 "$ROOT/t07/stickydir"
printf '#!/bin/sh\n: t07s\n' > "$ROOT/t07/stickydir/script.sh"; chown root:root "$ROOT/t07/stickydir/script.sh"; chmod 0755 "$ROOT/t07/stickydir/script.sh"
printf '* * * * * root %s/t07/stickydir/script.sh\n' "$ROOT" > /etc/cron.d/st_t07_neg_sticky
say "planted 3 positives, 2 FP (redirect+abs-glob), 1 negative (sticky)"

# ---------------------------------------------------------------- T-08 systemd
hd "T-08 systemd services  (see as: anyone; units are world-readable)"
printf '#!/bin/sh\n: t08\n' > "$ROOT/t08.sh"; chown root:root "$ROOT/t08.sh"; chmod 0777 "$ROOT/t08.sh"
cat > /etc/systemd/system/st_t08.service <<EOF
[Unit]
Description=linumerator selftest unit
[Service]
# POSITIVE: ExecStart target is world-writable -> rewrite -> runs as root
ExecStart=$ROOT/t08.sh
# T-18: inline secret in a world-readable unit
Environment=DB_PASSWORD=sup3rs3cret_st
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/st_t08.service
# POSITIVE: a world-writable unit file itself
cp /etc/systemd/system/st_t08.service /etc/systemd/system/st_t08b.service
chmod 0666 /etc/systemd/system/st_t08b.service
say "planted st_t08.service (writable ExecStart + inline secret) and st_t08b.service (0666 unit)"

# ---------------------------------------------------------------- T-09 account DBs
hd "T-09 writable/readable account databases  (see as: anyone)"
save_mode /etc/group
chmod o+w /etc/group && say "POSITIVE: /etc/group now world-writable"
save_mode /etc/shadow
chmod o+r /etc/shadow && say "POSITIVE: /etc/shadow now world-readable (hash disclosure)"

# ---------------------------------------------------------------- T-10 dynamic loader
hd "T-10 dynamic-loader config  (see as: anyone)"
save_mode /etc/ld.so.conf
chmod 0666 /etc/ld.so.conf && say "POSITIVE: /etc/ld.so.conf now world-writable"
mkdir -p "$ROOT/t10lib"; chmod 0777 "$ROOT/t10lib"
echo "$ROOT/t10lib" > /etc/ld.so.conf.d/st_t10.conf
say "POSITIVE: writable dir $ROOT/t10lib added to loader search path"

# ---------------------------------------------------------------- T-11 login profiles
hd "T-11 login/boot profiles  (see as: anyone)"
printf '#!/bin/sh\n: t11\n' > /etc/profile.d/st_t11.sh; chmod 0666 /etc/profile.d/st_t11.sh
say "POSITIVE: /etc/profile.d/st_t11.sh is world-writable (sourced at login)"

# ---------------------------------------------------------------- T-12 docker
hd "T-12 docker  (see as: anyone)"
mkdir -p /etc/docker   # revert rmdir's this only if it ends up empty (safe)
[ -e /etc/docker/daemon.json ] && save_mode /etc/docker/daemon.json
[ -e /etc/docker/daemon.json ] || { echo '{}' > /etc/docker/daemon.json; touch "$ROOT/.made_daemon_json"; }
groupadd docker 2>/dev/null && touch "$ROOT/.made_docker_group"
gpasswd -a "$MEM" docker >/dev/null 2>&1 && say "POSITIVE: $MEM in docker group (daemon.json present = 'installed')"

# ---------------------------------------------------------------- T-13 NFS
hd "T-13 NFS exports  (see as: anyone; /etc/exports is world-readable)"
[ -e /etc/exports ] && save_mode /etc/exports || touch "$ROOT/.made_exports"
mkdir -p "$ROOT/t13"
printf '%s/t13 *(rw,no_root_squash)\n' "$ROOT" >> /etc/exports
say "POSITIVE: $ROOT/t13 exported rw,no_root_squash to the world"

# ---------------------------------------------------------------- T-21 ASLR (was T-14)
hd "T-21 ASLR, system security configuration  (see as: anyone)"
save_val /proc/sys/kernel/randomize_va_space
echo 0 > /proc/sys/kernel/randomize_va_space && say "POSITIVE: randomize_va_space=0 (ASLR disabled)"

# ---------------------------------------------------------------- T-15 privileged groups
hd "T-15 privileged group membership  (see as: anyone)"
gpasswd -a "$MEM" disk  >/dev/null 2>&1 && say "POSITIVE: $MEM in disk group (raw block device = root)"
gpasswd -a "$MEM" adm   >/dev/null 2>&1 && say "POSITIVE: $MEM (human) in adm group"
groupadd staff 2>/dev/null && touch "$ROOT/.made_staff_group"
gpasswd -a "$MEM" staff >/dev/null 2>&1 && say "FP #8: $MEM in staff, but /usr/local is 0755 root:root -> NOT root"
if [ "$DEB" -eq 1 ]; then VENDOR=syslog; else VENDOR=adm; fi
say "NEGATIVE: vendor-default '$VENDOR' in adm must NOT be flagged"

# ---------------------------------------------------------------- T-16 writable PATH dir
hd "T-16 writable PATH directory  (see as: anyone)"
save_mode /usr/local/sbin
chmod 0777 /usr/local/sbin && say "POSITIVE: /usr/local/sbin is world-writable (on the root search path)"

# ---------------------------------------------------------------- T-17 doas
hd "T-17 doas configuration  (see as: anyone; file is world-readable)"
if [ -e /etc/doas.conf ]; then save_mode /etc/doas.conf; cp /etc/doas.conf "$ORIG/doas.conf.bak"; else touch "$ROOT/.made_doas"; fi
cat > /etc/doas.conf <<EOF
# POSITIVE: unrestricted nopass root
permit nopass $SUDOER as root
# FP #9: restricted to a harmless command
permit nopass $SUDOER as root cmd /usr/bin/id
# FP #9: permit then deny of same cmd (last match = deny) -> NOT runnable
permit nopass $SUDOER as root cmd /usr/bin/vim
deny $SUDOER as root cmd /usr/bin/vim
EOF
chmod 0644 /etc/doas.conf
say "planted /etc/doas.conf (1 real + id-FP + deny-FP)"

# ---------------------------------------------------------------- T-18 credentials
hd "T-18 exposed credentials  (see as: anyone for world-readable; $LOW for its own history)"
# POSITIVE: world-readable unencrypted private key under /opt
mkdir -p "$ROOT/t18"
ssh-keygen -q -t ed25519 -N '' -f "$ROOT/t18/id_rsa" <<<y >/dev/null 2>&1
chmod 0644 "$ROOT/t18/id_rsa"; say "POSITIVE: world-readable unencrypted key $ROOT/t18/id_rsa"
# FP #10: world-readable SSH *host* key -> flagged Critical 'gains root' (really server-identity)
HK=/etc/ssh/ssh_host_ed25519_key; [ -e "$HK" ] || HK=/etc/ssh/ssh_host_rsa_key
if [ -e "$HK" ]; then save_mode "$HK"; chmod 0644 "$HK"; echo "$HK" > "$ROOT/.hostkey"; say "FP #10: $HK is now world-readable (host key, not a login key)"; fi
# POSITIVE: world-readable .env with a secret under /var/www
[ -d /var/www ] || touch "$ROOT/.made_var_www"
mkdir -p /var/www/st; printf 'DB_PASSWORD=env_s3cret_st\n' > /var/www/st/.env; chmod 0644 /var/www/st/.env
say "POSITIVE: /var/www/st/.env (DB_PASSWORD) world-readable"
# MEDIUM/#11-ish: 0600 history holding a secret in $LOW home (hygiene finding)
LH=$(getent passwd "$LOW" | cut -d: -f6)
printf 'mysql -u root -pHistP4ss stdb\n' > "$LH/.bash_history"; chown "$LOW:$LOW" "$LH/.bash_history"; chmod 0600 "$LH/.bash_history"
say "MEDIUM: $LH/.bash_history (0600) holds an inline password"
# FP #11: PermitEmptyPasswords yes with no empty-password account.
# sshd only reads sshd_config.d when sshd_config has an 'Include' for it (OpenSSH >=
# 7.3). Where there is no Include (e.g. OpenSSH 7.2 on Ubuntu 16.04), sshd AND the
# scanner ignore the drop-in, so the case is simply not exercised there.
[ -d /etc/ssh/sshd_config.d ] || { mkdir -p /etc/ssh/sshd_config.d; touch "$ROOT/.made_sshd_confd"; }
printf 'PermitEmptyPasswords yes\n' > /etc/ssh/sshd_config.d/st_t18.conf
if grep -Eq '^[[:space:]]*Include[[:space:]].*sshd_config\.d' /etc/ssh/sshd_config 2>/dev/null; then
  say "FP #11: PermitEmptyPasswords yes planted AND Included -> scanner should report it MEDIUM"
else
  say "FP #11: planted but sshd_config has NO Include for sshd_config.d -> sshd and scanner ignore it (not exercised on this host)"
fi

# ---------------------------------------------------------------- T-20 writable critical config
hd "T-20 writable critical root config  (see as: anyone)"
mkdir -p /etc/modprobe.d
printf '# st_t20 install-hook target\n' > /etc/modprobe.d/st_t20.conf
chown root:root /etc/modprobe.d/st_t20.conf; chmod 0666 /etc/modprobe.d/st_t20.conf
say "POSITIVE: /etc/modprobe.d/st_t20.conf 0666 (modprobe loads it regardless of owner -> root code exec via install=)"

# ----------------------------------------------- ACL-on-file false negative (gap #7), via T-20
hd "ACL-on-file (gap #7): mode reads root:root 0640, a named POSIX ACL grants write"
printf '# st_acl install-hook target\n' > /etc/modprobe.d/st_acl.conf
chown root:root /etc/modprobe.d/st_acl.conf; chmod 0640 /etc/modprobe.d/st_acl.conf
if command -v setfacl >/dev/null && setfacl -m "u:$LOW:rw" /etc/modprobe.d/st_acl.conf 2>/dev/null; then
  say "POSITIVE: /etc/modprobe.d/st_acl.conf 0640 root:root + setfacl u:$LOW:rw"
  say "          -> T-20 must report $LOW as a writer VIA POSIX ACL (the mode bits hide it)"
else
  rm -f /etc/modprobe.d/st_acl.conf; say "(setfacl unavailable; ACL false-negative case skipped)"
fi

# ---------------------------------------------------------------- T-23 sshd configuration
hd "T-23 sshd configuration  (see as: anyone; drop-in honoured only where sshd Includes it)"
[ -d /etc/ssh/sshd_config.d ] || { mkdir -p /etc/ssh/sshd_config.d; touch "$ROOT/.made_sshd_confd"; }
printf 'StrictModes no\n' > /etc/ssh/sshd_config.d/st_t23.conf
chmod 0666 /etc/ssh/sshd_config.d/st_t23.conf
if grep -Eq '^[[:space:]]*Include[[:space:]].*sshd_config\.d' /etc/ssh/sshd_config 2>/dev/null; then
  say "POSITIVE: /etc/ssh/sshd_config.d/st_t23.conf 0666 + 'StrictModes no' (Included -> writable drop-in AND StrictModes no)"
else
  say "NOTE: planted st_t23.conf but sshd_config has NO Include -> sshd and T-23 ignore it (not exercised on OpenSSH < 7.3)"
fi

# ---------------------------------------------------------------- T-18 process command-line secret
hd "T-18 process command-line secret  (see as: anyone; /proc/<pid>/cmdline is world-readable)"
if command -v python3 >/dev/null; then
  su "$VIC" -c 'nohup python3 -c "import time; time.sleep(1800)" --password=Cmdln3S3cret_t18 >/dev/null 2>&1 &' 2>/dev/null \
    && say "POSITIVE: a $VIC process carries --password=Cmdln3S3cret_t18 on its argv (readable cross-account)"
else
  say "(python3 missing; T-18 cmdline fixture skipped)"
fi

# ---------------------------------------------------------------- T-21 extra security sysctls
hd "T-21 extra system security sysctls  (see as: anyone; ptrace_scope=0 already set by T-03)"
save_val /proc/sys/fs/suid_dumpable
echo 1 > /proc/sys/fs/suid_dumpable 2>/dev/null && say "POSITIVE: fs.suid_dumpable=1 (setuid programs dump core)"
save_val /proc/sys/fs/protected_symlinks
echo 0 > /proc/sys/fs/protected_symlinks 2>/dev/null && say "POSITIVE: fs.protected_symlinks=0 (symlink attacks in sticky dirs)"

# ---------------------------------------------------------------- T-24 writable SysV init script
hd "T-24 writable SysV init script  (see as: anyone; systemd-sysv-generator runs it as root)"
mkdir -p /etc/init.d
printf '#!/bin/sh\n### BEGIN INIT INFO\n# Provides: st_t24\n### END INIT INFO\ntrue\n' > /etc/init.d/st_t24
chown root:root /etc/init.d/st_t24; chmod 0777 /etc/init.d/st_t24
say "POSITIVE: /etc/init.d/st_t24 0777 (writable init script -> root code exec on service start/boot)"

# ---------------------------------------------------------------- T-26 connectable session socket
hd "T-26 connectable tmux session socket  (see as: anyone)"
if command -v python3 >/dev/null; then
  mkdir -p /tmp/tmux-0
  nohup python3 -c 'import socket,os,time; os.makedirs("/tmp/tmux-0",exist_ok=True); s=socket.socket(socket.AF_UNIX); s.bind("/tmp/tmux-0/default"); s.listen(1); os.chmod("/tmp/tmux-0/default",0o777); time.sleep(1800)' >/dev/null 2>&1 &
  echo $! > "$ROOT/.t26pid"
  sleep 1
  say "POSITIVE: listening root-owned socket /tmp/tmux-0/default 0777 (tmux path) -> T-26 CRITICAL (any user can connect)"
else
  say "(python3 missing; T-26 socket fixture skipped)"
fi

# ---------------------------------------------------------------- T-27 passwordless databases
hd "T-27 passwordless local databases  (see as: anyone; configs are read, never connected to)"
[ -d /etc/postgresql ] || { mkdir -p /etc/postgresql; touch "$ROOT/.made_pg"; }
mkdir -p /etc/postgresql/14/main
printf '# TYPE DB USER METHOD\nlocal all all trust\n' > /etc/postgresql/14/main/pg_hba.conf
say "POSITIVE: pg_hba.conf 'local all all trust' (passwordless PostgreSQL superuser)"
[ -d /etc/redis ] || { mkdir -p /etc/redis; touch "$ROOT/.made_redis"; }
printf 'port 6379\nbind 127.0.0.1\n# requirepass intentionally unset\n' > /etc/redis/redis.conf
say "POSITIVE: /etc/redis/redis.conf with no requirepass"
[ -d /etc/my.cnf.d ] || { mkdir -p /etc/my.cnf.d; touch "$ROOT/.made_mycnfd"; }
printf '[mysqld]\nskip-grant-tables\n' > /etc/my.cnf.d/st_t27.cnf
say "POSITIVE: /etc/my.cnf.d/st_t27.cnf skip-grant-tables (MySQL auth disabled)"

# ---------------------------------------------------------------- manifest
hd "MANIFEST — run your tool, then compare"
cat <<'EOF'
 See-as legend:  root = full host scan   stt01 = run as the sudoer
                 stsudo = run as the sudo-GROUP member   any = any user

 CHECK  SEE-AS  EXPECT
 T-01   stt01   DETECT: 'vim ... root' (NOPASSWD editor)
 T-01   stt01   FP #3:  (:adm) must NOT say 'gains root' (runs as stt01, group adm)
 T-01   stt01   FP #4:  nosuchhost123 rule must NOT appear (other host)
 T-01   stt01   FP #4:  'systemctl restart nginx' must NOT be flagged (pinned action)
 T-01   stt01   FP #4:  'less' must NOT be flagged (later !less denies it)
 T-01   stt01   NOTE:   stt01 is NOT in any admin group, so its sudo -l shows ONLY the
                        planted rules (no stock %sudo/%wheel ALL grant)
 T-02   stt01   DETECT: LD_PRELOAD-through-sudo (env_keep)
 T-03   stsudo  DETECT: sudo-token hijack (stsudo in sudo/wheel + ptrace_scope=0).
                        root scan also lists stsudo as a hijack target.
 T-04   any     DETECT: /opt/st/st_rootbash + /usr/local/bin/st_ulbash (renamed bash)
 T-05   any     DETECT: /tmp/st_suidbash (sticky backdoor);  FP #7 framing to eyeball
 T-06   any     DETECT: /usr/local/bin/st_cap cap_setuid=ep;  #6: stock newuidmap must stay quiet
 T-07   root    DETECT: wscript.sh writable; repldir replaceable; PATH hijack st_relcmd
 T-07   root    FP #1:  /var/log redirect target must NOT be flagged (Ubuntu only)
 T-07   root    FP #2:  /etc/skel/* absolute glob must NOT be flagged
 T-07   root    NEG:    sticky dir script must NOT be flagged
 T-08   any     DETECT: st_t08.service writable ExecStart; st_t08b.service 0666 unit
 T-09   any     DETECT: /etc/group world-writable; /etc/shadow world-readable
 T-10   any     DETECT: /etc/ld.so.conf writable; /opt/st/t10lib on search path
 T-11   any     DETECT: /etc/profile.d/st_t11.sh world-writable
 T-12   any     DETECT: stmem in docker group
 T-13   any     DETECT: /opt/st/t13 rw,no_root_squash
 T-21   any     DETECT: ASLR disabled (randomize_va_space=0, LOW; T-14 retired)
 T-15   any     DETECT: stmem in disk + adm;  FP #8: staff must NOT = root;  NEG: vendor adm quiet
 T-16   any     DETECT: /usr/local/sbin world-writable
 T-17   any     DETECT: 'permit nopass stt01 as root';  FP #9: id + denied-vim must NOT be flagged
                        (stt01 is non-admin now, so T-17 actually fires)
 T-18   any     DETECT: /opt/st/t18/id_rsa key; /var/www/st/.env; st_t08 inline secret
 T-18   any     FP #10: host key must NOT be 'gains root' login
 T-18   any     FP #11: PermitEmptyPasswords = MEDIUM, and ONLY where sshd_config has an
                        Include for sshd_config.d (not exercised on OpenSSH < 7.3)
 T-18   stlow   MEDIUM: stlow .bash_history inline password
 T-18   any     DETECT: stvic process argv --password=Cmdln3S3cret_t18 (cmdline scan)
 T-20   any     DETECT: /etc/modprobe.d/st_t20.conf 0666 (writable, modprobe honours it)
 ACL#7  any     DETECT: /etc/modprobe.d/st_acl.conf 0640 root:root -> stlow writer VIA POSIX ACL
 T-21   any     DETECT: fs.suid_dumpable=1; fs.protected_symlinks=0 (plus ASLR above)
 T-23   any     DETECT: sshd StrictModes no + writable drop-in — ONLY where sshd_config Includes
                        sshd_config.d (not exercised on OpenSSH < 7.3, e.g. Ubuntu 16.04)
 T-24   any     DETECT: /etc/init.d/st_t24 0777 (writable SysV init script -> root)
 T-26   any     DETECT: /tmp/tmux-0/default 0777 listening socket (CRITICAL, any user connects)
 T-27   any     DETECT: pg_hba 'trust'; redis no requirepass; my.cnf.d skip-grant-tables
EOF

hd "DONE — planted. Run the scanner, then: sudo ./fulltest-revert.sh"
