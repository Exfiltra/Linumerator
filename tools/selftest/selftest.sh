#!/usr/bin/env bash
#
# selftest.sh — plant a set of privilege-escalation scenarios, run the
# scanner, and report whether each was detected (or, for negative cases, correctly
# NOT flagged). Pairs with selftest-revert.sh, which removes everything.
#
# These scenarios need root visibility (per-user cron spools are 0700 root; the disk
# group check reads /etc/group): run this as root. It plants REAL misconfigurations,
# so always run the revert script afterwards. For VM testing only.
#
# Usage:  sudo ./selftest.sh [/path/to/linumerator]
#         (default binary: /opt/linumerator)
set -u

BIN="${1:-/opt/linumerator}"
ROOT=/opt/st                      # scratch root for planted files
VICTIM=stvictim                   # a job-owning / cron user (escalation target)
MEMBER=sttest                     # a group-membership test user
PASS=0 FAIL=0

say()  { printf '%s\n' "$*"; }
hd()   { printf '\n==== %s ====\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { say "must run as root"; exit 2; }
[ -x "$BIN" ]        || { say "scanner not found/executable: $BIN"; exit 2; }

# Distro-aware per-user crontab spool directory (informational only; we install with
# the crontab(1) tool, which writes the correct path and mode for the host).
if [ -f /etc/debian_version ]; then SPOOL=/var/spool/cron/crontabs; else SPOOL=/var/spool/cron; fi

hd "SETUP"
useradd -m "$VICTIM" 2>/dev/null; useradd -m "$MEMBER" 2>/dev/null
mkdir -p "$ROOT"

# --- TC1  (T-07 / Issue 1+): per-user crontab (0600) runs a world-writable script.
#     The job runs as $VICTIM; a writable script is a user-to-user escalation.
printf '#!/bin/sh\n: tc1\n' > "$ROOT/tc1.sh"; chown root:root "$ROOT/tc1.sh"; chmod 0777 "$ROOT/tc1.sh"
printf '* * * * * %s/tc1.sh\n' "$ROOT" | crontab -u "$VICTIM" -
say "TC1  per-user crontab -> world-writable script ($SPOOL/$VICTIM)"

# --- TC2  (T-07 / Issue 5): root-owned 0755 script in a world-writable, NON-sticky
#     dir. The file is not writable, but the dir lets an attacker replace it.
mkdir -p "$ROOT/tc2dir"; chmod 0777 "$ROOT/tc2dir"
printf '#!/bin/sh\n: tc2\n' > "$ROOT/tc2dir/tc2.sh"; chown root:root "$ROOT/tc2dir/tc2.sh"; chmod 0755 "$ROOT/tc2dir/tc2.sh"
printf '* * * * * root %s/tc2dir/tc2.sh\n' "$ROOT" > /etc/cron.d/sttc2
say "TC2  writable parent dir -> replaceable root script (/etc/cron.d/sttc2)"

# --- TC3  (T-07 / Issue 6): crontab PATH= includes a writable dir; a bare relative
#     command resolves there, so it can be hijacked and run as $VICTIM.
mkdir -p "$ROOT/tc3bin"; chmod 0777 "$ROOT/tc3bin"
printf 'PATH=%s/tc3bin:/usr/bin:/bin\n* * * * * tc3job.sh\n' "$ROOT" | crontab -u "$VICTIM" - 2>/dev/null
# NB: a second crontab -u overwrites the first; install TC1+TC3 in one crontab instead:
printf 'PATH=%s/tc3bin:/usr/bin:/bin\n* * * * * %s/tc1.sh\n* * * * * tc3job.sh\n' "$ROOT" "$ROOT" | crontab -u "$VICTIM" -
say "TC3  writable PATH dir + relative command (crontab for $VICTIM)"

# --- TC4  (T-15 / Issue 3): membership of the disk group (raw block device = root).
gpasswd -a "$MEMBER" disk >/dev/null 2>&1
say "TC4  $MEMBER added to the disk group"

# --- TC5  (T-15): a human account added to the adm group must be flagged.
gpasswd -a "$MEMBER" adm >/dev/null 2>&1
say "TC5  $MEMBER added to the adm group"

# --- TC6  (T-07 / Issue 5 negative): same as TC2 but a STICKY dir. The sticky bit
#     stops a non-owner removing the root file, so this must NOT be flagged.
mkdir -p "$ROOT/tc6dir"; chmod 1777 "$ROOT/tc6dir"
printf '#!/bin/sh\n: tc6\n' > "$ROOT/tc6dir/tc6.sh"; chown root:root "$ROOT/tc6dir/tc6.sh"; chmod 0755 "$ROOT/tc6dir/tc6.sh"
printf '* * * * * root %s/tc6dir/tc6.sh\n' "$ROOT" > /etc/cron.d/sttc6
say "TC6  (negative) sticky dir -> root script NOT replaceable"

# --- TC7  (T-15 / Issue 2 negative): the vendor-default group account must NOT be
#     flagged (RHEL: adm:adm via primary GID; Debian: syslog:adm).
if [ -f /etc/debian_version ]; then VENDOR=syslog; else VENDOR=adm; fi
say "TC7  (negative) vendor-default $VENDOR in adm must NOT be flagged"

hd "RUN  ($BIN, as root)"
OUT="$(cd /root && NO_COLOR=1 "$BIN" 2>/dev/null)"

# ---- evaluation helpers ----------------------------------------------------
check_pos() { # name, pattern...
  local name="$1"; shift
  if printf '%s' "$OUT" | grep -qiE "$1"; then
    printf '  PASS  %s  (detected)\n' "$name"; PASS=$((PASS+1))
  else
    printf '  FAIL  %s  (NOT detected)\n' "$name"; FAIL=$((FAIL+1))
  fi
}
check_neg() { # name, pattern (must be ABSENT)
  local name="$1"; shift
  if printf '%s' "$OUT" | grep -qiE "$1"; then
    printf '  FAIL  %s  (wrongly flagged)\n' "$name"; FAIL=$((FAIL+1))
  else
    printf '  PASS  %s  (correctly silent)\n' "$name"; PASS=$((PASS+1))
  fi
}

hd "RESULTS"
check_pos "TC1 per-user cron writable script" "tc1\.sh.*(as|-> )?$VICTIM|tc1\.sh is run by a cron job as $VICTIM"
check_pos "TC2 writable parent dir"           "directory $ROOT/tc2dir writable"
check_pos "TC3 PATH hijack"                   "relative command 'tc3job\.sh'.*$ROOT/tc3bin"
check_pos "TC4 disk group"                    "account $MEMBER is in the disk group"
check_pos "TC5 adm group (human)"             "account $MEMBER is in the adm group"
check_neg "TC6 sticky dir (negative)"         "$ROOT/tc6dir"
check_neg "TC7 vendor-default adm (negative)" "account $VENDOR is in the adm group"

printf '\n==== SUMMARY: %d passed, %d failed ====\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] && { say "ALL TEST CASES PASSED"; exit 0; } || { say "SOME TEST CASES FAILED"; exit 1; }
