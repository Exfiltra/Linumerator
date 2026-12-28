#!/usr/bin/env bash
#
# fulltest-revert.sh — undo everything fulltest.sh planted and verify the host is
# back to baseline (zero drift). Restores saved modes/sysctls from /opt/st/.orig.
# Run as root.
set -u

ROOT=/opt/st
ORIG="$ROOT/.orig"
SUDOER=stt01 SUDOG=stsudo LOW=stlow VIC=stvic MEM=stmem
[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 2; }
[ -e "$ROOT/.state" ] || echo "note: no $ROOT/.state (plant may not have run); reverting best-effort"

echo "==== REVERT ===="
if [ -f /etc/debian_version ]; then ADMG=sudo; else ADMG=wheel; fi

# 1) sudoers / doas / cron / systemd / ld.so / profile drop-ins
rm -f /etc/sudoers.d/st_t01 /etc/sudoers.d/st_t02
rm -f /etc/cron.d/st_t07_writable /etc/cron.d/st_t07_dir /etc/cron.d/st_t07_path \
      /etc/cron.d/st_t07_fp_redirect /etc/cron.d/st_t07_fp_wild /etc/cron.d/st_t07_neg_sticky
rm -f /var/log/st_t07.log /tmp/st_t07.tgz
rm -f /etc/systemd/system/st_t08.service /etc/systemd/system/st_t08b.service
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/ld.so.conf.d/st_t10.conf /etc/profile.d/st_t11.sh
rm -f /etc/ssh/sshd_config.d/st_t18.conf /etc/ssh/sshd_config.d/st_t23.conf
# T-20 / ACL#7 / T-24 / T-27 planted files
rm -f /etc/modprobe.d/st_t20.conf /etc/modprobe.d/st_acl.conf
rm -f /etc/init.d/st_t24
rm -f /etc/my.cnf.d/st_t27.cnf
[ -e "$ROOT/.made_pg" ]    && rm -rf /etc/postgresql
[ -e "$ROOT/.made_redis" ] && rm -rf /etc/redis
[ -e "$ROOT/.made_mycnfd" ] && rmdir /etc/my.cnf.d 2>/dev/null
# T-26 listening socket: kill the holder process (owned by root, not a test user) then
# remove the socket and the tmux dir we created.
[ -e "$ROOT/.t26pid" ] && kill "$(cat "$ROOT/.t26pid")" 2>/dev/null
rm -f /tmp/tmux-0/default; rmdir /tmp/tmux-0 2>/dev/null
# doas.conf: delete only if we created it; otherwise restore the ORIGINAL contents we
# backed up (save_mode alone would restore the mode but leave the selftest's rules).
if [ -e "$ROOT/.made_doas" ]; then rm -f /etc/doas.conf
elif [ -e "$ORIG/doas.conf.bak" ]; then cp "$ORIG/doas.conf.bak" /etc/doas.conf; fi

# 2) planted SUID / cap binaries and scratch files
rm -f /tmp/st_suidbash /usr/local/bin/st_ulbash /usr/local/bin/st_cap
rm -rf /var/www/st

# 2b) directories we created (rmdir only removes them if now empty, so a dir that
# already existed with other content is never touched)
[ -e "$ROOT/.made_sshd_confd" ] && rmdir /etc/ssh/sshd_config.d 2>/dev/null
[ -e "$ROOT/.made_var_www" ]    && rmdir /var/www 2>/dev/null

# 3) /etc/exports line (or whole file if we created it)
if [ -e "$ROOT/.made_exports" ]; then rm -f /etc/exports
elif [ -e /etc/exports ]; then sed -i "\#^$ROOT/t13 #d" /etc/exports; fi

# 4) docker config/group we may have created
[ -e "$ROOT/.made_daemon_json" ] && rm -f /etc/docker/daemon.json
rmdir /etc/docker 2>/dev/null || true   # removes /etc/docker only if now empty (safe)

# 5) group memberships (stsudo holds the admin-group foothold; also strip stt01 in
# case an older plant added it there)
gpasswd -d "$SUDOG" "$ADMG" >/dev/null 2>&1
gpasswd -d "$SUDOER" "$ADMG" >/dev/null 2>&1
for g in docker disk adm staff; do gpasswd -d "$MEM" "$g" >/dev/null 2>&1; done
[ -e "$ROOT/.made_docker_group" ] && groupdel docker 2>/dev/null
[ -e "$ROOT/.made_staff_group" ]  && groupdel staff  2>/dev/null

# 6) restore saved sysctls (ptrace_scope, randomize_va_space)
if [ -f "$ORIG/vals" ]; then
  while read -r path val; do [ -w "$path" ] && echo "$val" > "$path" 2>/dev/null; done < "$ORIG/vals"
fi

# 7) restore saved modes/owners (/etc/group, /etc/shadow, host key, ld.so.conf, /usr/local/{bin,sbin}, …)
if [ -f "$ORIG/modes" ]; then
  while read -r path mode owner; do
    [ -e "$path" ] || continue
    chmod "$mode" "$path" 2>/dev/null
    chown "$owner" "$path" 2>/dev/null
  done < "$ORIG/modes"
fi

# 8) delete test users + homes (kill their procs first)
for u in "$SUDOER" "$SUDOG" "$LOW" "$VIC" "$MEM"; do pkill -u "$u" 2>/dev/null; done
sleep 1
for u in "$SUDOER" "$SUDOG" "$LOW" "$VIC" "$MEM"; do userdel -r "$u" 2>/dev/null; done

# 9) snapshot what the drift check needs (saved originals + markers) BEFORE deleting
# the scratch root, then remove scanner logs and the scratch root itself.
exp_ptrace=""; exp_aslr=""; exp_ldso=""; exp_dumpable=""; exp_symlinks=""
if [ -f "$ORIG/vals" ]; then
  while read -r p val; do case "$p" in
    *ptrace_scope)        exp_ptrace=$val ;;
    *randomize_va_space)  exp_aslr=$val ;;
    *suid_dumpable)       exp_dumpable=$val ;;
    *protected_symlinks)  exp_symlinks=$val ;;
  esac; done < "$ORIG/vals"
fi
[ -f "$ORIG/modes" ] && exp_ldso=$(awk '$1=="/etc/ld.so.conf"{print $2}' "$ORIG/modes")
hostkey=$([ -e "$ROOT/.hostkey" ] && cat "$ROOT/.hostkey" || echo "")
made_doas=$([ -e "$ROOT/.made_doas" ] && echo 1 || echo 0)
made_sshd_confd=$([ -e "$ROOT/.made_sshd_confd" ] && echo 1 || echo 0)
made_var_www=$([ -e "$ROOT/.made_var_www" ] && echo 1 || echo 0)
made_pg=$([ -e "$ROOT/.made_pg" ] && echo 1 || echo 0)
made_redis=$([ -e "$ROOT/.made_redis" ] && echo 1 || echo 0)

rm -f /root/linumerator-report-*.log /tmp/linumerator-report-*.log /home/*/linumerator-report-*.log 2>/dev/null
rm -rf "$ROOT"

# restart cron so it forgets removed cron.d entries
systemctl restart crond 2>/dev/null || systemctl restart cron 2>/dev/null || true

echo "==== DRIFT CHECK ===="
drift=0; note(){ printf '  %-30s %s\n' "$1:" "$2"; }
fail(){ note "$1" "$2"; drift=1; }

# test users + scratch root gone
for u in "$SUDOER" "$SUDOG" "$LOW" "$VIC" "$MEM"; do
  getent passwd "$u" >/dev/null 2>&1 && fail "user $u" "still present" || note "user $u" "absent"
done
[ -d "$ROOT" ] && fail "$ROOT" "still present" || note "$ROOT" "absent"

# planted drop-ins + files gone
v="$(ls /etc/sudoers.d/st_* /etc/cron.d/st_* /etc/systemd/system/st_* /etc/profile.d/st_t11.sh \
       /etc/ld.so.conf.d/st_t10.conf /etc/ssh/sshd_config.d/st_t18.conf /etc/ssh/sshd_config.d/st_t23.conf \
       /etc/modprobe.d/st_t20.conf /etc/modprobe.d/st_acl.conf /etc/init.d/st_t24 /etc/my.cnf.d/st_t27.cnf \
       /etc/postgresql/14/main/pg_hba.conf /etc/redis/redis.conf /tmp/tmux-0/default \
       /tmp/st_suidbash /usr/local/bin/st_ulbash /usr/local/bin/st_cap 2>/dev/null | tr '\n' ' ')"
[ -z "$v" ] && note "planted files" "all absent" || fail "planted files" "$v"

# doas.conf: if we created it -> must be gone; else the ORIGINAL must be back (no selftest rules)
if [ "$made_doas" = 1 ]; then
  [ -e /etc/doas.conf ] && fail "doas.conf" "still present (we created it)" || note "doas.conf" "absent (we created it)"
elif grep -q 'FP #9' /etc/doas.conf 2>/dev/null; then
  fail "doas.conf" "selftest rules NOT restored"
else
  note "doas.conf" "restored to original"
fi

# directories we created must be gone
[ "$made_sshd_confd" = 1 ] && { [ -d /etc/ssh/sshd_config.d ] && fail "sshd_config.d" "dir we created remains" || note "sshd_config.d" "removed"; }
[ "$made_var_www" = 1 ]    && { [ -d /var/www ]              && fail "/var/www" "dir we created remains"       || note "/var/www" "removed"; }

# /etc/exports line removed
grep -q "/opt/st/t13" /etc/exports 2>/dev/null && fail "/etc/exports" "t13 export line remains" || note "/etc/exports" "clean"

# modes restored (host key mode comes back via the saved modes file)
note "/etc/group"      "$(stat -c '%a %U:%G' /etc/group 2>/dev/null)"
note "/etc/shadow"     "$(stat -c '%a %U:%G' /etc/shadow 2>/dev/null)"
note "/usr/local/sbin" "$(stat -c '%a' /usr/local/sbin 2>/dev/null)"
note "/usr/local/bin"  "$(stat -c '%a' /usr/local/bin 2>/dev/null)"
[ -n "$hostkey" ] && note "host key" "$(stat -c '%a' "$hostkey" 2>/dev/null)  $hostkey"
if [ -n "$exp_ldso" ]; then
  cur=$(stat -c '%a' /etc/ld.so.conf 2>/dev/null)
  [ "$cur" = "$exp_ldso" ] && note "/etc/ld.so.conf" "$cur (restored)" || fail "/etc/ld.so.conf" "$cur != saved $exp_ldso"
fi

# sysctls compared to the saved originals (not just printed)
cur=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)
if [ -n "$exp_ptrace" ]; then [ "$cur" = "$exp_ptrace" ] && note "ptrace_scope" "$cur (restored)" || fail "ptrace_scope" "$cur != saved $exp_ptrace"
else note "ptrace_scope" "${cur:-n/a}"; fi
cur=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)
if [ -n "$exp_aslr" ]; then [ "$cur" = "$exp_aslr" ] && note "ASLR" "$cur (restored)" || fail "ASLR" "$cur != saved $exp_aslr"
else note "ASLR" "${cur:-n/a}"; fi
# extra T-21 sysctls restored from saved vals (suid_dumpable, protected_symlinks)
cur=$(cat /proc/sys/fs/suid_dumpable 2>/dev/null)
if [ -n "$exp_dumpable" ]; then [ "$cur" = "$exp_dumpable" ] && note "suid_dumpable" "$cur (restored)" || fail "suid_dumpable" "$cur != saved $exp_dumpable"
else note "suid_dumpable" "${cur:-n/a}"; fi
cur=$(cat /proc/sys/fs/protected_symlinks 2>/dev/null)
if [ -n "$exp_symlinks" ]; then [ "$cur" = "$exp_symlinks" ] && note "protected_symlinks" "$cur (restored)" || fail "protected_symlinks" "$cur != saved $exp_symlinks"
else note "protected_symlinks" "${cur:-n/a}"; fi

# database config dirs we created must be gone
[ "$made_pg" = 1 ]    && { [ -d /etc/postgresql ] && fail "/etc/postgresql" "dir we created remains" || note "/etc/postgresql" "removed"; }
[ "$made_redis" = 1 ] && { [ -d /etc/redis ]      && fail "/etc/redis" "dir we created remains"      || note "/etc/redis" "removed"; }
# T-26 socket + dir gone
[ -S /tmp/tmux-0/default ] && fail "tmux socket" "still present" || note "tmux socket" "absent"

# group memberships stripped
for g in docker disk adm staff; do case "$(getent group "$g" 2>/dev/null)" in *"$MEM"*) fail "group $g" "still has $MEM";; esac; done
case "$(getent group "$ADMG" 2>/dev/null)" in *"$SUDOG"*) fail "group $ADMG" "still has $SUDOG";; esac

# sanity: shadow/group bits no longer world-exposed
case "$(stat -c '%a' /etc/shadow 2>/dev/null)" in *[4567]) fail "WARN shadow" "still o+r";; esac
case "$(stat -c '%a' /etc/group 2>/dev/null)"  in *[2367]) fail "WARN group" "still o+w";; esac

echo
if [ "$drift" -eq 0 ]; then echo "ZERO DRIFT — host back to baseline"; exit 0
else echo "DRIFT DETECTED — inspect the items above"; exit 1; fi
