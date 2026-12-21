#!/usr/bin/env bash
#
# impacttest-revert.sh — Undo everything impacttest.sh planted and verify the
# host is back to baseline (zero drift). Restores saved modes, sysctls, and
# backed-up system files (including /etc/*- backup files per CHANGE-12).
# Run as root.
set -u

ROOT=/opt/st_impact
ORIG="$ROOT/.orig"

U_SUDO=stimp_sudo
U_ADM=stimp_adm
U_LOW=stimp_low
U_VIC=stimp_vic
U_MEM=stimp_mem

[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 2; }
[ -e "$ROOT/.state" ] || echo "note: no $ROOT/.state (impacttest may not have run); reverting best-effort"
if [ -f /etc/debian_version ]; then ADMG=sudo; else ADMG=wheel; fi

echo "==== REVERT ===="

# 1) Stop dummy background process and unmount NFS loopback if still mounted
if [ -f "$ROOT/t18_proc.pid" ]; then
  pkill -P "$(cat "$ROOT/t18_proc.pid")" 2>/dev/null || true
  kill "$(cat "$ROOT/t18_proc.pid")" 2>/dev/null || true
fi
pkill -f 'stimp_proc' 2>/dev/null || true
if mountpoint -q "$ROOT/t13_mnt" 2>/dev/null; then
  umount "$ROOT/t13_mnt" 2>/dev/null || umount -l "$ROOT/t13_mnt" 2>/dev/null || true
fi

# 2) Remove per-user crontab before deleting user
crontab -u "$U_VIC" -r 2>/dev/null || true

# 3) Remove planted drop-ins, units, hooks, scripts, and binaries
rm -f /etc/sudoers.d/stimp_t01 /etc/sudoers.d/stimp_t01_pub /etc/sudoers.d/stimp_t02 /etc/sudoers.d/stimp_t20
rm -f /etc/cron.d/stimp_t07a /etc/cron.d/stimp_t07b /etc/cron.d/stimp_t07c \
      /etc/cron.d/stimp_t07e /etc/cron.d/stimp_t07f
rm -f /etc/systemd/system/stimp_t08a.service /etc/systemd/system/stimp_t08b.service \
      /etc/systemd/system/stimp_t08c.service /etc/systemd/system/stimp_t08d.service \
      /etc/systemd/system/stimp_t08e.timer
rm -rf /etc/systemd/system/stimp_t08d.service.d
rm -f /etc/profile.d/stimp_t01_edit.sh /etc/profile.d/stimp_t11.sh /etc/profile.d/stimp_t16_path.sh
rm -f /etc/update-motd.d/99-stimp-t11
rm -f /etc/ld.so.conf.d/stimp_t10.conf
rm -f /etc/pam.d/stimp_t20
rm -f /etc/udev/rules.d/99-stimp-t20.rules
rm -f /etc/apt/apt.conf.d/99stimp_t20 /etc/dnf/plugins/stimp_t20.conf
rm -f /etc/ssh/sshd_config.d/00-stimp-t23.conf /etc/ssh/sshd_config.d/00-stimp-t23w.conf
rm -f /etc/shadow.bak
rm -f /var/log/stimp_t15_adm.log
rm -f /tmp/stimp_t05_suid /var/tmp/stimp_t05_suid /tmp/stimp_t16b_dot
rm -f /usr/local/bin/stimp_t05_rpath /usr/local/bin/stimp_t06_setuid /usr/local/bin/stimp_t06_dacread
rm -f /usr/local/sbin/stimp_t16a
rm -rf /var/www/stimp_t18

# 4) Remove directories we created (rmdir only removes if empty)
[ -e "$ROOT/.made_var_www" ] && rmdir /var/www 2>/dev/null || true
[ -e "$ROOT/.made_daemon_json" ] && rm -f /etc/docker/daemon.json
[ -e "$ROOT/.made_docker_dir" ] && rmdir /etc/docker 2>/dev/null || true

# 5) Restore backed-up config files
restore_bak() {
  local dst="$1" tag="$2"
  if [ -f "$ORIG/had_${tag}" ]; then
    if [ "$(cat "$ORIG/had_${tag}")" = "1" ] && [ -e "$ORIG/bak_${tag}" ]; then
      cp -a "$ORIG/bak_${tag}" "$dst"
    else
      rm -f "$dst"
    fi
  fi
}

restore_bak /etc/doas.conf doas_conf
restore_bak /etc/login.defs login_defs
restore_bak /etc/ssh/sshd_config sshd_config
restore_bak /etc/ld.so.preload ld_so_preload
restore_bak /etc/default/grub default_grub

if [ -e "$ROOT/.made_exports" ]; then
  rm -f /etc/exports
elif [ -e /etc/exports ]; then
  sed -i "\#^$ROOT/t13 #d" /etc/exports 2>/dev/null || true
fi

# 6) Strip group memberships and delete test users + homes
gpasswd -d "$U_ADM" "$ADMG" >/dev/null 2>&1 || true
for g in docker disk adm shadow staff; do
  gpasswd -d "$U_MEM" "$g" >/dev/null 2>&1 || true
done
for u in "$U_SUDO" "$U_ADM" "$U_LOW" "$U_VIC" "$U_MEM"; do
  pkill -u "$u" 2>/dev/null || true
done
sleep 1
for u in "$U_SUDO" "$U_ADM" "$U_LOW" "$U_VIC" "$U_MEM"; do
  userdel -r "$u" 2>/dev/null || true
done
groupdel stimp_cgrp 2>/dev/null || true
[ -e "$ROOT/.made_docker_group" ] && groupdel docker 2>/dev/null || true
[ -e "$ROOT/.made_staff_group" ]  && groupdel staff  2>/dev/null || true

# Restore account DBs and '-' backups so useradd/userdel leaves zero drift (CHANGE-12).
for f in passwd group shadow gshadow subuid subgid; do
  restore_bak "/etc/$f" "etc_${f}"
  restore_bak "/etc/${f}-" "etc_${f}_dash"
done

# 7) Restore saved sysctls
if [ -f "$ORIG/vals" ]; then
  while read -r path val; do
    [ -w "$path" ] && printf '%s\n' "$val" > "$path" 2>/dev/null || true
  done < "$ORIG/vals"
fi

# 8) Restore saved modes/owners
if [ -f "$ORIG/modes" ]; then
  while read -r path mode owner; do
    [ -e "$path" ] || continue
    chmod "$mode" "$path" 2>/dev/null || true
    chown "$owner" "$path" 2>/dev/null || true
  done < "$ORIG/modes"
fi

# 9) Snapshot drift-check expectations before deleting scratch root
exp_vals=""
[ -f "$ORIG/vals" ] && exp_vals="$(cat "$ORIG/vals")"
exp_modes=""
[ -f "$ORIG/modes" ] && exp_modes="$(cat "$ORIG/modes")"
made_doas=0; [ -f "$ORIG/had_doas_conf" ] && [ "$(cat "$ORIG/had_doas_conf")" = "0" ] && made_doas=1
made_preload=0; [ -f "$ORIG/had_ld_so_preload" ] && [ "$(cat "$ORIG/had_ld_so_preload")" = "0" ] && made_preload=1

# 10) Reload system daemons and remove scratch root + report logs
rm -f /root/linumerator-report-*.log /tmp/linumerator-report-*.log /home/*/linumerator-report-*.log 2>/dev/null || true
rm -rf "$ROOT"
systemctl daemon-reload 2>/dev/null || true
command -v ldconfig >/dev/null && ldconfig 2>/dev/null || true
command -v exportfs >/dev/null && exportfs -ra >/dev/null 2>&1 || true
command -v udevadm >/dev/null && udevadm control --reload-rules 2>/dev/null || true
systemctl restart crond 2>/dev/null || systemctl restart cron 2>/dev/null || true

# =============================================================================
echo "==== DRIFT CHECK ===="
drift=0
note() { printf '  %-32s %s\n' "$1:" "$2"; }
fail() { note "$1" "$2"; drift=1; }

for u in "$U_SUDO" "$U_ADM" "$U_LOW" "$U_VIC" "$U_MEM"; do
  getent passwd "$u" >/dev/null 2>&1 && fail "user $u" "still present" || note "user $u" "absent"
done
[ -d "$ROOT" ] && fail "$ROOT" "still present" || note "$ROOT" "absent"

leftover="$(ls /etc/sudoers.d/stimp_* /etc/cron.d/stimp_* /etc/systemd/system/stimp_* \
  /etc/profile.d/stimp_* /etc/update-motd.d/99-stimp-t11 /etc/ld.so.conf.d/stimp_* \
  /etc/pam.d/stimp_* /etc/udev/rules.d/99-stimp-* /etc/apt/apt.conf.d/99stimp_* \
  /etc/dnf/plugins/stimp_* /etc/ssh/sshd_config.d/00-stimp-* /etc/shadow.bak \
  /var/log/stimp_t15_adm.log /tmp/stimp_t05_suid /var/tmp/stimp_t05_suid /tmp/stimp_t16b_dot \
  /usr/local/bin/stimp_* /usr/local/sbin/stimp_* 2>/dev/null | tr '\n' ' ')"
[ -z "$leftover" ] && note "planted files" "all absent" || fail "planted files" "$leftover"

if [ "$made_doas" = "1" ]; then
  [ -e /etc/doas.conf ] && fail "/etc/doas.conf" "still present (created by test)" || note "/etc/doas.conf" "absent (restored)"
fi
if [ "$made_preload" = "1" ]; then
  [ -e /etc/ld.so.preload ] && fail "/etc/ld.so.preload" "still present (created by test)" || note "/etc/ld.so.preload" "absent (restored)"
fi
grep -q "/opt/st_impact/t13" /etc/exports 2>/dev/null && fail "/etc/exports" "t13 line remains" || note "/etc/exports" "clean"
grep -q "UMASK 000" /etc/login.defs 2>/dev/null && fail "/etc/login.defs" "UMASK 000 remains" || note "/etc/login.defs" "clean"
grep -q "stimp_t" /etc/ssh/sshd_config 2>/dev/null && fail "/etc/ssh/sshd_config" "stimp entry remains" || note "/etc/ssh/sshd_config" "clean"

# Verify saved sysctls match
if [ -n "$exp_vals" ]; then
  while read -r p val; do
    [ -r "$p" ] || continue
    cur="$(cat "$p" 2>/dev/null)"
    [ "$cur" = "$val" ] && note "$p" "$cur (restored)" || fail "$p" "$cur != saved $val"
  done <<< "$exp_vals"
fi

# Verify saved modes/owners match
if [ -n "$exp_modes" ]; then
  while read -r p mode owner; do
    [ -e "$p" ] || continue
    cur_m="$(stat -c '%a' "$p" 2>/dev/null)"
    cur_o="$(stat -c '%U:%G' "$p" 2>/dev/null)"
    if [ "$cur_m" = "$mode" ] && [ "$cur_o" = "$owner" ]; then
      note "$p" "$cur_m $cur_o (restored)"
    else
      fail "$p" "$cur_m $cur_o != saved $mode $owner"
    fi
  done <<< "$exp_modes"
fi

# Sanity: shadow/group bits not world-exposed
case "$(stat -c '%a' /etc/shadow 2>/dev/null)" in *[4567]) fail "WARN /etc/shadow" "still o+r";; esac
case "$(stat -c '%a' /etc/group 2>/dev/null)"  in *[2367]) fail "WARN /etc/group" "still o+w";; esac
case "$(stat -c '%a' /etc/passwd 2>/dev/null)" in *[2367]) fail "WARN /etc/passwd" "still o+w";; esac

echo
if [ "$drift" -eq 0 ]; then
  echo "ZERO DRIFT — host back to baseline"
  exit 0
else
  echo "DRIFT DETECTED — inspect the items above"
  exit 1
fi
