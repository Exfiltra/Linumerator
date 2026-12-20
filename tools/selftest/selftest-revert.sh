#!/usr/bin/env bash
#
# selftest-revert.sh — undo everything selftest.sh planted
# and verify the host is back to baseline (zero drift). Run as root.
#
# Usage:  sudo ./selftest-revert.sh
set -u

ROOT=/opt/st
VICTIM=stvictim
MEMBER=sttest

[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 2; }

echo "==== REVERT ===="

# Remove per-user crontabs first (so userdel has nothing left behind).
crontab -u "$VICTIM" -r 2>/dev/null

# Drop group memberships, then delete the test users and their homes.
gpasswd -d "$MEMBER" disk >/dev/null 2>&1
gpasswd -d "$MEMBER" adm  >/dev/null 2>&1
for u in "$VICTIM" "$MEMBER"; do
  pkill -u "$u" 2>/dev/null
done
sleep 1
for u in "$VICTIM" "$MEMBER"; do
  userdel -r "$u" 2>/dev/null
done

# Remove planted files, cron drop-ins, the crontab-tool backup cache, and any report
# logs the scanner wrote.
rm -rf "$ROOT"
rm -f /etc/cron.d/sttc2 /etc/cron.d/sttc6
rm -rf /root/.cache/crontab
rm -f /root/linumerator-report-*.log /tmp/linumerator-report-*.log /home/*/linumerator-report-*.log 2>/dev/null

# Restart cron so it forgets the removed spool entries (service name differs by distro).
systemctl restart crond 2>/dev/null || systemctl restart cron 2>/dev/null || true

echo "==== DRIFT CHECK ===="
drift=0
chk() { # label, actual, expected-absent?
  printf '  %-26s %s\n' "$1:" "$2"
}
v_victim=$(getent passwd "$VICTIM" || echo absent)
v_member=$(getent passwd "$MEMBER" || echo absent)
v_root=$(ls -d "$ROOT" 2>/dev/null || echo absent)
v_cron="$(ls /etc/cron.d/sttc2 /etc/cron.d/sttc6 2>/dev/null | tr '\n' ' ')"; [ -z "$v_cron" ] && v_cron=absent
v_spool="[$(ls -A /var/spool/cron 2>/dev/null | tr '\n' ' ')$(ls -A /var/spool/cron/crontabs 2>/dev/null | tr '\n' ' ')]"
v_cache=$(ls -d /root/.cache/crontab 2>/dev/null || echo absent)
v_adm="$(getent group adm)"
v_disk="$(getent group disk)"
v_logs=$(ls /root/linumerator-report-*.log /tmp/linumerator-report-*.log 2>/dev/null | wc -l)

chk "$VICTIM"          "$v_victim"
chk "$MEMBER"          "$v_member"
chk "$ROOT"            "$v_root"
chk "cron.d drop-ins"  "$v_cron"
chk "spool contents"   "$v_spool"
chk "crontab cache"    "$v_cache"
chk "adm group"        "$v_adm"
chk "disk group"       "$v_disk"
chk "report logs"      "$v_logs"

for v in "$v_victim" "$v_member" "$v_root" "$v_cron" "$v_cache"; do
  [ "$v" = absent ] || drift=1
done
[ "$v_logs" = 0 ] || drift=1
case "$v_adm$v_disk" in *"$MEMBER"*) drift=1;; esac

echo
if [ "$drift" -eq 0 ]; then echo "ZERO DRIFT — host back to baseline"; exit 0
else echo "DRIFT DETECTED — inspect the items above"; exit 1; fi
