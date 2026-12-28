#!/usr/bin/env bash
#
# impacttest.sh — Automated end-to-end validation harness for ALL 20 Linumerator
# checks (T-01..T-23). For each check and its distinct sub-vectors, it:
#   1. Plants the real misconfiguration (plus selected negative controls)
#   2. Runs the scanner and verifies the check output section (SCAN)
#   3. Executes a benign, non-destructive OS-level verification as the stated
#      actor to prove whether the stated impact really happens (IMPACT)
#   4. Reports a matrix highlighting any SCAN=PASS / IMPACT=FAIL mismatches
#   5. Automatically invokes impacttest-revert.sh (unless --no-revert)
#
# THROWAWAY LINUX VM ONLY.
# Modifies real system files, permissions, accounts, sysctls, and configs.
# Never run on a workstation, production host, or WSL.
#
# Usage:
#   sudo ./impacttest.sh [/path/to/linumerator] [--only T-01,T-07,...] [--no-wait] [--no-revert]
#
# Exit status:
#   0  all executed SCAN and IMPACT checks passed (SKIPs allowed)
#   1  one or more SCAN or IMPACT failures (including impact mismatches)
#   2  usage / environment guard failure
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REVERT_SCRIPT="$SCRIPT_DIR/impacttest-revert.sh"

BIN="/opt/linumerator"
ONLY_CSV=""
NO_WAIT=0
NO_REVERT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --only)
      [ $# -ge 2 ] || { echo "error: --only requires a comma-separated list of check IDs"; exit 2; }
      ONLY_CSV="$2"; shift 2 ;;
    --only=*)
      ONLY_CSV="${1#--only=}"; shift ;;
    --no-wait)
      NO_WAIT=1; shift ;;
    --no-revert)
      NO_REVERT=1; shift ;;
    -h|--help)
      sed -n '2,22p' "$0"; exit 0 ;;
    -*)
      echo "error: unknown option: $1"; exit 2 ;;
    *)
      BIN="$1"; shift ;;
  esac
done

ROOT=/opt/st_impact
ORIG="$ROOT/.orig"
LOGDIR="$ROOT/logs"
MARKERS="$ROOT/markers"
BUILDDIR="$ROOT/build"
CANARY_ROOT="$ROOT/canary_root"
CANARY_VIC="$ROOT/canary_vic"

U_SUDO=stimp_sudo
U_ADM=stimp_adm
U_LOW=stimp_low
U_VIC=stimp_vic
U_MEM=stimp_mem

ALL_CHECKS="T-01,T-02,T-03,T-04,T-05,T-06,T-07,T-08,T-09,T-10,T-11,T-12,T-13,T-15,T-16,T-17,T-18,T-20,T-21,T-23"

say() { printf '%s\n' "$*"; }
hd()  { printf '\n==== %s ====\n' "$*"; }

# --- Guard rails -------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || { say "must run as root"; exit 2; }
[ -x "$BIN" ]        || { say "scanner not found/executable: $BIN"; exit 2; }
[ -e "$ROOT/.state" ] && { say "already planted ($ROOT/.state exists). Run impacttest-revert.sh first."; exit 2; }
if grep -qi microsoft /proc/version 2>/dev/null; then
  say "refusing to run on WSL; use a disposable Linux VM"
  exit 2
fi

if [ -f /etc/debian_version ]; then DEB=1; ADMG=sudo; else DEB=0; ADMG=wheel; fi
if [ -d /run/systemd/system ]; then HAS_SYSTEMD=1; else HAS_SYSTEMD=0; fi
FIND_BIN="$(command -v find || echo /usr/bin/find)"
BASH_BIN="$(command -v bash || echo /bin/bash)"
CAT_BIN="$(command -v cat || echo /bin/cat)"
ID_BIN="$(command -v id || echo /usr/bin/id)"
UNAME_BIN="$(command -v uname || echo /usr/bin/uname)"
LESS_BIN="$(command -v less || echo /usr/bin/less)"
NONCE="$(date +%s)_$$"
CANARY_ROOT_VAL="CANARY_ROOT_${NONCE}"
CANARY_VIC_VAL="CANARY_VIC_${NONCE}"

# --- Selection helper --------------------------------------------------------
want() {
  local id="$1"
  [ -z "$ONLY_CSV" ] && return 0
  case ",$ONLY_CSV," in
    *",$id,"*) return 0 ;;
    *)         return 1 ;;
  esac
}

# --- Result tracking ---------------------------------------------------------
RES_IDS=()
RES_CASES=()
RES_SCANS=()
RES_IMPACTS=()
RES_NOTES=()

record_result() {
  # record_result <id> <case> <scan_status> <impact_status> <note>
  RES_IDS+=("$1")
  RES_CASES+=("$2")
  RES_SCANS+=("$3")
  RES_IMPACTS+=("$4")
  RES_NOTES+=("$5")
  printf '  [%-4s] %-28s SCAN=%-4s IMPACT=%-4s %s\n' "$1" "$2" "$3" "$4" "$5"
}

# --- Backup helpers ----------------------------------------------------------
save_mode() {
  local p="$1"
  [ -e "$p" ] || return 0
  [ -f "$ORIG/modes" ] && grep -qF "${p} " "$ORIG/modes" && return 0
  printf '%s %s %s\n' "$p" "$(stat -c '%a' "$p")" "$(stat -c '%U:%G' "$p")" >> "$ORIG/modes"
}

save_val() {
  local p="$1"
  [ -r "$p" ] || return 0
  [ -f "$ORIG/vals" ] && grep -qF "${p} " "$ORIG/vals" && return 0
  printf '%s %s\n' "$p" "$(cat "$p" 2>/dev/null)" >> "$ORIG/vals"
}

backup_file() {
  local src="$1" tag="$2"
  if [ -e "$src" ]; then
    cp -a "$src" "$ORIG/bak_${tag}"
    echo "1" > "$ORIG/had_${tag}"
  else
    echo "0" > "$ORIG/had_${tag}"
  fi
}

restore_file() {
  local dst="$1" tag="$2"
  if [ -f "$ORIG/had_${tag}" ] && [ "$(cat "$ORIG/had_${tag}")" = "1" ] && [ -e "$ORIG/bak_${tag}" ]; then
    cp -a "$ORIG/bak_${tag}" "$dst"
  else
    rm -f "$dst"
  fi
}

restore_mode() {
  local p="$1"
  [ -f "$ORIG/modes" ] || return 0
  local line mode owner
  line="$(awk -v path="$p" '$1==path{l=$0} END{print l}' "$ORIG/modes")"
  [ -n "$line" ] || return 0
  mode="$(printf '%s' "$line" | awk '{print $2}')"
  owner="$(printf '%s' "$line" | awk '{print $3}')"
  if [ -e "$p" ]; then
    chmod "$mode" "$p" 2>/dev/null || true
    chown "$owner" "$p" 2>/dev/null || true
  fi
}

restore_val() {
  local p="$1"
  [ -f "$ORIG/vals" ] || return 0
  local val
  val="$(awk -v path="$p" '$1==path{v=$2} END{print v}' "$ORIG/vals")"
  [ -n "$val" ] && [ -w "$p" ] && printf '%s\n' "$val" > "$p" 2>/dev/null || true
}

# --- Execution / Scanner helpers --------------------------------------------
as_user() {
  local user="$1"; shift
  (cd /tmp && su -s /bin/bash "$user" -c "$*")
}

run_scan() {
  local who="$1" tag="$2"
  local out="$LOGDIR/scan_${tag}.txt"
  if [ "$who" = "root" ]; then
    (cd "$LOGDIR" && NO_COLOR=1 "$BIN" > "$out" 2>/dev/null)
  else
    su -s /bin/bash "$who" -c "cd '$LOGDIR' && NO_COLOR=1 '$BIN' > '$out' 2>/dev/null"
  fi
  rm -f "$LOGDIR"/linumerator-report-*.log 2>/dev/null || true
  printf '%s' "$out"
}

check_section() {
  local file="$1" id="$2"
  [ -f "$file" ] || return 0
  awk -v id="$id" '
    $0 ~ "^\\[\\+\\] " id " " { in_sec=1; print; next }
    in_sec && (/^\[\+\] T-/ || /^=================== Summary/) { exit }
    in_sec { print }
  ' "$file"
}

scan_has() {
  local file="$1" id="$2" pat="$3"
  check_section "$file" "$id" | grep -qiE "$pat"
}

scan_lacks() {
  local file="$1" id="$2" pat="$3"
  ! check_section "$file" "$id" | grep -qiE "$pat"
}

is_nosuid_mount() {
  local path="$1" opts
  opts="$(findmnt -T "$path" -no OPTIONS 2>/dev/null || true)"
  case ",$opts," in
    *,nosuid,*) return 0 ;;
    *) return 1 ;;
  esac
}

verify_marker_uid() {
  local file="$1" expect_uid="$2"
  [ -f "$file" ] || return 1
  local owner_uid content
  owner_uid="$(stat -c '%u' "$file" 2>/dev/null || echo -1)"
  content="$(tr -d ' \t\r\n' < "$file" 2>/dev/null || echo "")"
  [ "$owner_uid" = "$expect_uid" ] && [ "$content" = "$expect_uid" ]
}

# Build a raw-syscall constructor library (avoids system()/fork recursion in ld.so.preload).
build_marker_so() {
  local out_so="$1" marker_path="$2" soname="${3:-}" require_root="${4:-0}" as_usr="${5:-root}"
  local src="${out_so}.c"
  cat > "$src" <<EOF
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
__attribute__((constructor))
static void stimp_mark(void) {
  uid_t e = geteuid();
  if (${require_root} && e != 0) return;
  int fd = open("${marker_path}", O_WRONLY | O_CREAT | O_EXCL, 0644);
  if (fd >= 0) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%u\n", (unsigned)e);
    if (n > 0) { (void)write(fd, buf, (size_t)n); }
    close(fd);
  }
}
EOF
  local extra=""
  [ -n "$soname" ] && extra="-Wl,-soname,$soname"
  if [ "$as_usr" = "root" ]; then
    gcc -shared -fPIC $extra -o "$out_so" "$src" 2>/dev/null
  else
    chown "$as_usr:$as_usr" "$src" 2>/dev/null || true
    as_user "$as_usr" "rm -f '$out_so' && gcc -shared -fPIC $extra -o '$out_so' '$src'" 2>/dev/null
  fi
}

# --- Setup -------------------------------------------------------------------
hd "SETUP — workspace, originals backup, and test accounts"
mkdir -p "$ROOT" "$ORIG" "$LOGDIR" "$MARKERS" "$BUILDDIR"
chmod 0755 "$ROOT"
chmod 1777 "$LOGDIR" "$MARKERS" "$BUILDDIR"
: > "$ROOT/.state"

# Backup account DBs and their '-' backups (per CHANGE-12) before useradd.
for f in passwd group shadow gshadow subuid subgid; do
  backup_file "/etc/$f" "etc_${f}"
  backup_file "/etc/${f}-" "etc_${f}_dash"
done
backup_file /etc/doas.conf doas_conf
backup_file /etc/login.defs login_defs
backup_file /etc/ssh/sshd_config sshd_config
backup_file /etc/ld.so.preload ld_so_preload
backup_file /etc/exports etc_exports
backup_file /etc/default/grub default_grub

save_mode /etc/passwd
save_mode /etc/group
save_mode /etc/shadow
save_mode /etc/gshadow
save_mode /etc/sudoers.d
save_mode /usr/local/sbin
save_mode /usr/local/lib
save_mode /etc/ssh/sshd_config
[ -d /etc/ssh/sshd_config.d ] && save_mode /etc/ssh/sshd_config.d
[ -f /proc/sys/kernel/yama/ptrace_scope ] && save_val /proc/sys/kernel/yama/ptrace_scope
for s in fs/protected_hardlinks fs/protected_symlinks fs/suid_dumpable kernel/randomize_va_space; do
  [ -r "/proc/sys/$s" ] && save_val "/proc/sys/$s"
done

for u in "$U_SUDO" "$U_ADM" "$U_LOW" "$U_VIC" "$U_MEM"; do
  useradd -m -s /bin/bash "$u" 2>/dev/null || true
done
VIC_UID="$(id -u "$U_VIC")"
LOW_UID="$(id -u "$U_LOW")"
VIC_HOME="$(getent passwd "$U_VIC" | cut -d: -f6)"
LOW_HOME="$(getent passwd "$U_LOW" | cut -d: -f6)"

printf '%s\n' "$CANARY_ROOT_VAL" > "$CANARY_ROOT"
chown root:root "$CANARY_ROOT"; chmod 0400 "$CANARY_ROOT"
printf '%s\n' "$CANARY_VIC_VAL" > "$CANARY_VIC"
chown "$U_VIC:$U_VIC" "$CANARY_VIC"; chmod 0400 "$CANARY_VIC"

say "Selected checks: ${ONLY_CSV:-$ALL_CHECKS}"
say "Distro family:   $([ "$DEB" -eq 1 ] && echo debian/ubuntu || echo rhel/centos) (admin group: $ADMG, systemd: $HAS_SYSTEMD)"
say "Available tools: gcc=$(command -v gcc >/dev/null && echo yes || echo no) setcap=$(command -v setcap >/dev/null && echo yes || echo no) getcap=$(command -v getcap >/dev/null && echo yes || echo no) readelf=$(command -v readelf >/dev/null && echo yes || echo no) docker=$(command -v docker >/dev/null && echo yes || echo no) doas=$(command -v doas >/dev/null && echo yes || echo no) exportfs=$(command -v exportfs >/dev/null && echo yes || echo no)"

# =============================================================================
# PHASE A — Plant non-interfering checks together
# =============================================================================
hd "PHASE A — Plant non-interfering scenarios"

CRON_WAIT_NEEDED=0
T05A_BIN=""
T18F_PID=""
T18F_PROC_DIR=""
T01E_DIR_READABLE=0
T06_INTERP=""
T06_KIND=""
T07_DAEMON_RUNNING=0
T11B_PLANTED=0
T15C_HAS_SHADOW=0

# --- T-01 sudo rules ---------------------------------------------------------
if want T-01; then
  printf '#!/bin/sh\necho harmless\n' > "$ROOT/t01_helper.sh"
  chown root:root "$ROOT/t01_helper.sh"; chmod 0777 "$ROOT/t01_helper.sh"

  printf '# original\n' > /etc/profile.d/stimp_t01_edit.sh
  chown root:root /etc/profile.d/stimp_t01_edit.sh; chmod 0644 /etc/profile.d/stimp_t01_edit.sh

  printf '#!/bin/sh\nprintf "\\n# STIMP_T01D_MARK\\n" >> "$1"\n' > "$ROOT/t01_editor.sh"
  chmod 0755 "$ROOT/t01_editor.sh"

  cat > /etc/sudoers.d/stimp_t01 <<EOF
# T-01a: NOPASSWD GTFOBins as root
$U_SUDO ALL=(root) NOPASSWD: $FIND_BIN
# T-01b: NOPASSWD GTFOBins as non-root victim
$U_SUDO ALL=($U_VIC) NOPASSWD: $FIND_BIN
# T-01c: NOPASSWD writable target script
$U_SUDO ALL=(root) NOPASSWD: $ROOT/t01_helper.sh
# T-01d: NOPASSWD sudoedit sensitive file
$U_SUDO ALL=(root) NOPASSWD: sudoedit /etc/profile.d/stimp_t01_edit.sh
# T-01f: Negative controls (denied cmd + non-matching host)
$U_SUDO ALL=(root) NOPASSWD: $LESS_BIN
$U_SUDO ALL=(root) NOPASSWD: !$LESS_BIN
$U_SUDO nosuchhost123=(ALL) NOPASSWD: ALL
EOF
  chmod 0440 /etc/sudoers.d/stimp_t01
  visudo -cf /etc/sudoers.d/stimp_t01 >/dev/null 2>&1 || { rm -f /etc/sudoers.d/stimp_t01; say "!! stimp_t01 failed visudo check"; }

  # T-01e: World-readable sudoers drop-in
  printf 'Defaults lecture=never\n' > /etc/sudoers.d/stimp_t01_pub
  chmod 0644 /etc/sudoers.d/stimp_t01_pub
  if as_user "$U_LOW" "test -r /etc/sudoers.d/stimp_t01_pub" 2>/dev/null; then
    T01E_DIR_READABLE=1
  fi
fi

# --- T-02 LD_PRELOAD through sudoers -----------------------------------------
if want T-02; then
  cat > /etc/sudoers.d/stimp_t02 <<EOF
Defaults:$U_SUDO env_keep += LD_PRELOAD
$U_SUDO ALL=(root) NOPASSWD: $ID_BIN
$U_VIC ALL=(root) SETENV:NOPASSWD: $UNAME_BIN
EOF
  chmod 0440 /etc/sudoers.d/stimp_t02
  visudo -cf /etc/sudoers.d/stimp_t02 >/dev/null 2>&1 || { rm -f /etc/sudoers.d/stimp_t02; say "!! stimp_t02 failed visudo check"; }
fi

# --- T-03 sudo token hijack via ptrace ---------------------------------------
if want T-03; then
  [ -w /proc/sys/kernel/yama/ptrace_scope ] && echo 0 > /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || true
  gpasswd -a "$U_ADM" "$ADMG" >/dev/null 2>&1 || true
fi

# --- T-04 exploitable SUID/SGID binaries -------------------------------------
if want T-04; then
  mkdir -p "$ROOT/t04"; chmod 0755 "$ROOT/t04"
  cp -L "$FIND_BIN" "$ROOT/t04/find"
  chown root:root "$ROOT/t04/find"; chmod 4755 "$ROOT/t04/find"
  cp -L "$BASH_BIN" "$ROOT/t04/stimp_rbash"
  chown root:root "$ROOT/t04/stimp_rbash"; chmod 4755 "$ROOT/t04/stimp_rbash"
  cp -L "$FIND_BIN" "$ROOT/t04/vicfind"
  chown "$U_VIC:$U_VIC" "$ROOT/t04/vicfind"; chmod 4755 "$ROOT/t04/vicfind"
fi

# --- T-05 setuid in attacker-controlled locations ----------------------------
if want T-05; then
  if ! is_nosuid_mount /tmp; then
    T05A_BIN="/tmp/stimp_t05_suid"
  elif ! is_nosuid_mount /var/tmp; then
    T05A_BIN="/var/tmp/stimp_t05_suid"
  fi
  if [ -n "$T05A_BIN" ]; then
    cp -L "$BASH_BIN" "$T05A_BIN"
    chown root:root "$T05A_BIN"; chmod 4755 "$T05A_BIN"
  fi

  if command -v gcc >/dev/null && command -v readelf >/dev/null; then
    mkdir -p "$ROOT/t05_lib"; chmod 0777 "$ROOT/t05_lib"
    cat > "$ROOT/t05_dummy.c" <<'EOF'
int stimp_t05_sym(void) { return 42; }
EOF
    cat > "$ROOT/t05_main.c" <<'EOF'
extern int stimp_t05_sym(void);
int main(void) { return stimp_t05_sym() == 42 ? 0 : 1; }
EOF
    gcc -shared -fPIC -Wl,-soname,libstimp05.so -o "$ROOT/t05_lib/libstimp05.so" "$ROOT/t05_dummy.c" 2>/dev/null || true
    gcc -Wl,-rpath,"$ROOT/t05_lib" -Wl,--disable-new-dtags "$ROOT/t05_main.c" \
      -L"$ROOT/t05_lib" -lstimp05 -o /usr/local/bin/stimp_t05_rpath 2>/dev/null || true
    if [ -f /usr/local/bin/stimp_t05_rpath ]; then
      chown root:root /usr/local/bin/stimp_t05_rpath
      chmod 4755 /usr/local/bin/stimp_t05_rpath
    fi
  fi
fi

# --- T-06 dangerous file capabilities ----------------------------------------
if want T-06 && command -v setcap >/dev/null && command -v getcap >/dev/null; then
  if command -v python3 >/dev/null; then
    T06_INTERP="$(command -v python3)"; T06_KIND="python3"
  elif command -v perl >/dev/null; then
    T06_INTERP="$(command -v perl)"; T06_KIND="perl"
  fi
  if [ -n "$T06_INTERP" ]; then
    cp -L "$T06_INTERP" /usr/local/bin/stimp_t06_setuid
    chown root:root /usr/local/bin/stimp_t06_setuid
    chmod 0755 /usr/local/bin/stimp_t06_setuid
    setcap cap_setuid+ep /usr/local/bin/stimp_t06_setuid 2>/dev/null || true
  fi
  cp -L "$CAT_BIN" /usr/local/bin/stimp_t06_dacread
  chown root:root /usr/local/bin/stimp_t06_dacread
  chmod 0755 /usr/local/bin/stimp_t06_dacread
  setcap cap_dac_read_search+ep /usr/local/bin/stimp_t06_dacread 2>/dev/null || true
fi

# --- T-07 writable crontab entries and scripts -------------------------------
if want T-07; then
  mkdir -p "$ROOT/t07" "$ROOT/t07/repl" "$ROOT/t07/pbin" "$ROOT/t07/wild" "$ROOT/t07/sticky"
  chmod 0755 "$ROOT/t07"
  chmod 0777 "$ROOT/t07/repl" "$ROOT/t07/pbin" "$ROOT/t07/wild"
  chmod 1777 "$ROOT/t07/sticky"

  # T-07a: world-writable script executed by root cron.d
  printf '#!/bin/sh\n: stimp_t07a\n' > "$ROOT/t07/t07a.sh"
  chown root:root "$ROOT/t07/t07a.sh"; chmod 0777 "$ROOT/t07/t07a.sh"
  printf '* * * * * root %s/t07/t07a.sh\n' "$ROOT" > /etc/cron.d/stimp_t07a

  # T-07b: root 0755 script in world-writable non-sticky dir
  printf '#!/bin/sh\n: stimp_t07b\n' > "$ROOT/t07/repl/t07b.sh"
  chown root:root "$ROOT/t07/repl/t07b.sh"; chmod 0755 "$ROOT/t07/repl/t07b.sh"
  printf '* * * * * root %s/t07/repl/t07b.sh\n' "$ROOT" > /etc/cron.d/stimp_t07b

  # T-07c: custom PATH= writable dir + bare relative command as victim
  printf 'PATH=%s/t07/pbin:/usr/bin:/bin\n* * * * * %s stimp_t07c_cmd\n' "$ROOT" "$U_VIC" > /etc/cron.d/stimp_t07c

  # T-07d: per-user spool crontab -> writable script
  printf '#!/bin/sh\n: stimp_t07d\n' > "$ROOT/t07/t07d.sh"
  chown "$U_VIC:$U_VIC" "$ROOT/t07/t07d.sh"; chmod 0777 "$ROOT/t07/t07d.sh"
  if command -v crontab >/dev/null; then
    printf '* * * * * %s/t07/t07d.sh\n' "$ROOT" | crontab -u "$U_VIC" - 2>/dev/null || true
  fi

  # T-07e: tar wildcard injection
  printf '* * * * * root cd %s/t07/wild && tar cf %s/t07/out.tar *\n' "$ROOT" "$ROOT" > /etc/cron.d/stimp_t07e

  # T-07f: negative control — root 0755 script in sticky 1777 dir
  printf '#!/bin/sh\n: stimp_t07f\n' > "$ROOT/t07/sticky/t07f.sh"
  chown root:root "$ROOT/t07/sticky/t07f.sh"; chmod 0755 "$ROOT/t07/sticky/t07f.sh"
  printf '* * * * * root %s/t07/sticky/t07f.sh\n' "$ROOT" > /etc/cron.d/stimp_t07f

  chmod 0644 /etc/cron.d/stimp_t07*
  if pgrep -x cron >/dev/null 2>&1 || pgrep -x crond >/dev/null 2>&1; then
    T07_DAEMON_RUNNING=1
    CRON_WAIT_NEEDED=1
  fi
fi

# --- T-08 writable systemd services (and T-18e inline secret) ----------------
if want T-08 || want T-18; then
  mkdir -p "$ROOT/t08"; chmod 0755 "$ROOT/t08"
  printf '#!/bin/sh\n: stimp_t08a\n' > "$ROOT/t08/t08a.sh"
  chown root:root "$ROOT/t08/t08a.sh"; chmod 0777 "$ROOT/t08/t08a.sh"

  cat > /etc/systemd/system/stimp_t08a.service <<EOF
[Unit]
Description=linumerator impact test T-08a and T-18e
[Service]
Type=oneshot
ExecStart=$ROOT/t08/t08a.sh
Environment=DB_PASSWORD=StImpUnitSecret88
EOF
  chmod 0644 /etc/systemd/system/stimp_t08a.service
fi

if want T-08; then
  printf '#!/bin/sh\n: stimp_t08b\n' > "$ROOT/t08/t08b.sh"
  chown "$U_VIC:$U_VIC" "$ROOT/t08/t08b.sh"; chmod 0777 "$ROOT/t08/t08b.sh"
  cat > /etc/systemd/system/stimp_t08b.service <<EOF
[Unit]
Description=linumerator impact test T-08b
[Service]
Type=oneshot
User=$U_VIC
ExecStart=$ROOT/t08/t08b.sh
EOF
  chmod 0644 /etc/systemd/system/stimp_t08b.service

  cat > /etc/systemd/system/stimp_t08c.service <<EOF
[Unit]
Description=linumerator impact test T-08c
[Service]
Type=oneshot
ExecStart=/bin/true
EOF
  chmod 0666 /etc/systemd/system/stimp_t08c.service

  cat > /etc/systemd/system/stimp_t08d.service <<EOF
[Unit]
Description=linumerator impact test T-08d
[Service]
Type=oneshot
User=$U_VIC
ExecStart=/bin/true
EOF
  chmod 0644 /etc/systemd/system/stimp_t08d.service
  mkdir -p /etc/systemd/system/stimp_t08d.service.d
  printf '[Service]\nUser=%s\n' "$U_VIC" > /etc/systemd/system/stimp_t08d.service.d/override.conf
  chmod 0666 /etc/systemd/system/stimp_t08d.service.d/override.conf

  cat > /etc/systemd/system/stimp_t08e.timer <<EOF
[Unit]
Description=linumerator impact test T-08e
[Timer]
OnCalendar=yearly
Unit=stimp_t08a.service
EOF
  chmod 0666 /etc/systemd/system/stimp_t08e.timer

  [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload 2>/dev/null || true
fi

# --- T-11 writable login/boot profiles ---------------------------------------
if want T-11; then
  printf '# stimp_t11\n' > /etc/profile.d/stimp_t11.sh
  chown root:root /etc/profile.d/stimp_t11.sh; chmod 0666 /etc/profile.d/stimp_t11.sh
  if [ -d /etc/update-motd.d ]; then
    printf '#!/bin/sh\n: stimp_t11b\n' > /etc/update-motd.d/99-stimp-t11
    chown root:root /etc/update-motd.d/99-stimp-t11; chmod 0777 /etc/update-motd.d/99-stimp-t11
    T11B_PLANTED=1
  fi
fi

# --- T-12 docker privilege escalation ----------------------------------------
if want T-12; then
  [ -d /etc/docker ] || { mkdir -p /etc/docker; touch "$ROOT/.made_docker_dir"; }
  if [ ! -e /etc/docker/daemon.json ]; then
    echo '{}' > /etc/docker/daemon.json
    touch "$ROOT/.made_daemon_json"
  fi
  getent group docker >/dev/null 2>&1 || { groupadd docker 2>/dev/null && touch "$ROOT/.made_docker_group"; }
  gpasswd -a "$U_MEM" docker >/dev/null 2>&1 || true
fi

# --- T-13 NFS exports without root squash ------------------------------------
if want T-13; then
  mkdir -p "$ROOT/t13" "$ROOT/t13_mnt"
  chmod 0755 "$ROOT/t13" "$ROOT/t13_mnt"
  [ -e /etc/exports ] || touch "$ROOT/.made_exports"
  printf '%s/t13 127.0.0.1(rw,sync,no_subtree_check,no_root_squash)\n' "$ROOT" >> /etc/exports
fi

# --- T-15 privileged groups (disk, adm, shadow; staff runs in Phase B) -------
if want T-15; then
  gpasswd -a "$U_MEM" disk >/dev/null 2>&1 || true
  gpasswd -a "$U_MEM" adm  >/dev/null 2>&1 || true
  printf 'STIMP_ADM_CANARY_%s\n' "$NONCE" > /var/log/stimp_t15_adm.log
  chown root:adm /var/log/stimp_t15_adm.log 2>/dev/null || chown root:root /var/log/stimp_t15_adm.log
  chmod 0640 /var/log/stimp_t15_adm.log
  if getent group shadow >/dev/null 2>&1; then
    gpasswd -a "$U_MEM" shadow >/dev/null 2>&1 || true
    T15C_HAS_SHADOW=1
  fi
fi

# --- T-16 writable PATH directories ------------------------------------------
if want T-16; then
  chmod 0777 /usr/local/sbin
  mkdir -p "$ROOT/t16bin"; chmod 0777 "$ROOT/t16bin"
  printf 'export PATH="%s/t16bin:.:$PATH"\n' "$ROOT" > /etc/profile.d/stimp_t16_path.sh
  chmod 0644 /etc/profile.d/stimp_t16_path.sh
fi

# --- T-17 doas configuration (T-17b writable doas.conf runs in Phase B) ------
if want T-17; then
  cat > /etc/doas.conf <<EOF
permit nopass $U_SUDO as root
permit nopass $U_SUDO as $U_VIC
permit nopass $U_SUDO as root cmd $ID_BIN
permit nopass $U_SUDO as root cmd /usr/bin/vim
deny $U_SUDO as root cmd /usr/bin/vim
EOF
  chmod 0644 /etc/doas.conf
fi

# --- T-18 exposed credentials ------------------------------------------------
if want T-18; then
  mkdir -p "$ROOT/t18"; chmod 0755 "$ROOT/t18"
  ssh-keygen -q -t ed25519 -N '' -f "$ROOT/t18/id_ed25519" <<<y >/dev/null 2>&1 || \
    ssh-keygen -q -t rsa -b 2048 -N '' -f "$ROOT/t18/id_ed25519" <<<y >/dev/null 2>&1
  chmod 0644 "$ROOT/t18/id_ed25519"

  chmod 0755 "$VIC_HOME"
  mkdir -p "$VIC_HOME/.ssh"; chmod 0755 "$VIC_HOME/.ssh"
  touch "$VIC_HOME/.ssh/authorized_keys"
  chown -R "$U_VIC:$U_VIC" "$VIC_HOME/.ssh"
  chmod 0666 "$VIC_HOME/.ssh/authorized_keys"

  [ -d /var/www ] || touch "$ROOT/.made_var_www"
  mkdir -p /var/www/stimp_t18
  printf 'DB_PASSWORD=StImpEnvSecret77\n' > /var/www/stimp_t18/.env
  chmod 0644 /var/www/stimp_t18/.env

  printf 'mysql -u root -pStImpHistSecret55 stimpdb\n' > "$VIC_HOME/.bash_history"
  chown "$U_VIC:$U_VIC" "$VIC_HOME/.bash_history"
  chmod 0644 "$VIC_HOME/.bash_history"

  # Spawn a harmless process with an inline secret in argv (T-18f)
  cat > "$ROOT/t18/stimp_proc.sh" <<'EOF'
#!/bin/sh
echo "$$" > "$1"
sleep 240
EOF
  chmod 0755 "$ROOT/t18/stimp_proc.sh"
  as_user "$U_VIC" "nohup '$ROOT/t18/stimp_proc.sh' '$MARKERS/t18_proc.pid' mysql -pStImpProcSecret66 </dev/null >/dev/null 2>&1 &"
  sleep 1
  T18F_PID="$(cat "$MARKERS/t18_proc.pid" 2>/dev/null || true)"
  [ -n "$T18F_PID" ] && printf '%s\n' "$T18F_PID" > "$ROOT/t18_proc.pid"
  T18F_PROC_DIR="/proc/$T18F_PID"
fi

# =============================================================================
# PHASE A — Run scans once per required identity
# =============================================================================
hd "PHASE A — Scanning as root, $U_SUDO, $U_ADM, $U_LOW"
SCAN_ROOT="$(run_scan root phaseA_root)"
SCAN_SUDO=""
SCAN_ADM=""
SCAN_LOW=""
if want T-01 || want T-02; then
  SCAN_SUDO="$(run_scan "$U_SUDO" phaseA_sudo)"
fi
if want T-03; then
  SCAN_ADM="$(run_scan "$U_ADM" phaseA_adm)"
fi
if want T-01 || want T-18; then
  SCAN_LOW="$(run_scan "$U_LOW" phaseA_low)"
fi
say "Phase A scans complete."

# =============================================================================
# PHASE A — Verify scan detections AND execute benign OS-level impact checks
# =============================================================================
hd "PHASE A — Verifying SCAN + IMPACT"

# --- T-01 verification -------------------------------------------------------
if want T-01; then
  # T-01a: NOPASSWD find -> root
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-01 "user $U_SUDO may run '.*find' as root" && scan_has "$SCAN_SUDO" T-01 "user $U_SUDO may run '.*find' as root"; then s=PASS; else n="scan missing find->root"; fi
  out="$(as_user "$U_SUDO" "sudo -n '$FIND_BIN' '$CANARY_ROOT' -maxdepth 0 -exec cat {} \\;" 2>/dev/null || true)"
  if [ "$out" = "$CANARY_ROOT_VAL" ]; then i=PASS; else n="${n:+$n; }failed to read root canary via sudo find"; fi
  record_result T-01 "T-01a find->root" "$s" "$i" "$n"

  # T-01b: NOPASSWD find -> stimp_vic
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-01 "user $U_SUDO may run '.*find' as $U_VIC"; then s=PASS; else n="scan missing find->$U_VIC"; fi
  out="$(as_user "$U_SUDO" "sudo -n -u '$U_VIC' '$FIND_BIN' '$CANARY_VIC' -maxdepth 0 -exec cat {} \\;" 2>/dev/null || true)"
  if [ "$out" = "$CANARY_VIC_VAL" ]; then i=PASS; else n="${n:+$n; }failed to read victim canary via sudo -u $U_VIC find"; fi
  record_result T-01 "T-01b find->$U_VIC" "$s" "$i" "$n"

  # T-01c: writable target script
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-01 "t01_helper\.sh"; then s=PASS; else n="scan missing writable t01_helper.sh"; fi
  as_user "$U_SUDO" "printf '#!/bin/sh\nid -u\n' > '$ROOT/t01_helper.sh'" 2>/dev/null || true
  out="$(as_user "$U_SUDO" "sudo -n '$ROOT/t01_helper.sh'" 2>/dev/null || true)"
  if [ "$out" = "0" ]; then i=PASS; else n="${n:+$n; }writable helper did not execute as uid 0 (got '$out')"; fi
  record_result T-01 "T-01c writable script" "$s" "$i" "$n"

  # T-01d: sudoedit sensitive file
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-01 "sudoedit /etc/profile\.d/stimp_t01_edit\.sh"; then s=PASS; else n="scan missing sudoedit"; fi
  as_user "$U_SUDO" "EDITOR='$ROOT/t01_editor.sh' sudo -n -e /etc/profile.d/stimp_t01_edit.sh" 2>/dev/null || true
  if grep -q 'STIMP_T01D_MARK' /etc/profile.d/stimp_t01_edit.sh 2>/dev/null; then i=PASS; else n="${n:+$n; }sudoedit did not modify root file"; fi
  record_result T-01 "T-01d sudoedit" "$s" "$i" "$n"

  # T-01e: world-readable sudoers drop-in (distro-aware)
  s=FAIL; i=FAIL; n=""
  if [ "$T01E_DIR_READABLE" -eq 1 ]; then
    scan_has "$SCAN_ROOT" T-01 "stimp_t01_pub.*readable" && s=PASS || n="scan missing readable drop-in"
    as_user "$U_LOW" "grep -q 'lecture=never' /etc/sudoers.d/stimp_t01_pub" 2>/dev/null && i=PASS || n="${n:+$n; }low user could not read drop-in"
  else
    scan_lacks "$SCAN_ROOT" T-01 "stimp_t01_pub" && s=PASS || n="scan flagged unreachable drop-in"
    ! as_user "$U_LOW" "cat /etc/sudoers.d/stimp_t01_pub" >/dev/null 2>&1 && i=PASS || n="${n:+$n; }low user unexpectedly read drop-in"
    n="${n:-dir restricted (0750), correctly suppressed}"
  fi
  record_result T-01 "T-01e readable drop-in" "$s" "$i" "$n"

  # T-01f: negative controls (denied less + wrong host)
  s=FAIL; i=FAIL; n=""
  if scan_lacks "$SCAN_ROOT" T-01 "nosuchhost123" && scan_lacks "$SCAN_ROOT" T-01 "'$LESS_BIN'|'/usr/bin/less'"; then s=PASS; else n="scan flagged denied or other-host rule"; fi
  if ! as_user "$U_SUDO" "sudo -n '$LESS_BIN' --version" >/dev/null 2>&1; then i=PASS; else n="${n:+$n; }denied less unexpectedly succeeded"; fi
  record_result T-01 "T-01f neg denied/host" "$s" "$i" "$n"
fi

# --- T-02 verification -------------------------------------------------------
if want T-02; then
  # T-02a: env_keep += LD_PRELOAD
  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-02 "env_keep preserves LD_PRELOAD"; then s=PASS; else n="scan missing env_keep LD_PRELOAD"; fi
  if command -v gcc >/dev/null; then
    rm -f "$MARKERS/t02a"
    if build_marker_so "$BUILDDIR/t02a.so" "$MARKERS/t02a" "" 1 "$U_SUDO"; then
      as_user "$U_SUDO" "sudo -n LD_PRELOAD='$BUILDDIR/t02a.so' '$ID_BIN'" >/dev/null 2>&1 || true
      if verify_marker_uid "$MARKERS/t02a" 0; then i=PASS; else i=FAIL; n="${n:+$n; }LD_PRELOAD did not run constructor as uid 0"; fi
    else
      i=FAIL; n="${n:+$n; }gcc failed to build t02a.so"
    fi
  else
    n="${n:+$n; }gcc unavailable"
  fi
  record_result T-02 "T-02a env_keep LD_PRELOAD" "$s" "$i" "$n"

  # T-02b: SETENV tag
  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-02 "tagged SETENV"; then s=PASS; else n="scan missing SETENV tag"; fi
  if command -v gcc >/dev/null; then
    rm -f "$MARKERS/t02b"
    if build_marker_so "$BUILDDIR/t02b.so" "$MARKERS/t02b" "" 1 "$U_VIC"; then
      as_user "$U_VIC" "sudo -n LD_PRELOAD='$BUILDDIR/t02b.so' '$UNAME_BIN'" >/dev/null 2>&1 || true
      if verify_marker_uid "$MARKERS/t02b" 0; then i=PASS; else i=FAIL; n="${n:+$n; }SETENV LD_PRELOAD did not run constructor as uid 0"; fi
    else
      i=FAIL; n="${n:+$n; }gcc failed to build t02b.so"
    fi
  else
    n="${n:+$n; }gcc unavailable"
  fi
  record_result T-02 "T-02b SETENV tag" "$s" "$i" "$n"
fi

# --- T-03 verification -------------------------------------------------------
if want T-03; then
  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-03 "$U_ADM" && scan_has "$SCAN_ADM" T-03 "ptrace_scope|unrestricted"; then
    s=PASS
  else
    n="scan missing T-03 for $U_ADM"
  fi
  if command -v python3 >/dev/null; then
    cat > "$ROOT/t03_ptrace.py" <<'EOF'
import ctypes, os, signal, subprocess, sys, time
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PTRACE_ATTACH, PTRACE_DETACH = 16, 17
# Spawn a sibling process that is NOT a child of the attaching probe.
# Parent starts target and prober as siblings under the same uid.
target = subprocess.Popen(["sleep", "20"])
time.sleep(0.2)
code = """
import ctypes, os, sys
pid = int(sys.argv[1])
libc = ctypes.CDLL("libc.so.6", use_errno=True)
r = libc.ptrace(16, pid, 0, 0)
if r != 0:
    print("FAIL errno=" + str(ctypes.get_errno()))
    sys.exit(1)
os.waitpid(pid, 0)
libc.ptrace(17, pid, 0, 0)
print("OK")
"""
try:
    out = subprocess.check_output([sys.executable, "-c", code, str(target.pid)], stderr=subprocess.STDOUT, universal_newlines=True).strip()
    print(out)
    rc = 0
except subprocess.CalledProcessError as e:
    print((e.output or "").strip())
    rc = 1
finally:
    target.terminate()
    try: target.wait(timeout=3)
    except Exception: target.kill()
sys.exit(rc)
EOF
    out="$(as_user "$U_ADM" "python3 '$ROOT/t03_ptrace.py'" 2>/dev/null || true)"
    if [ "$out" = "OK" ]; then
      i=PASS
      # Verify control when Yama is present: scope=1 blocks sibling ptrace.
      if [ -w /proc/sys/kernel/yama/ptrace_scope ]; then
        echo 1 > /proc/sys/kernel/yama/ptrace_scope
        out1="$(as_user "$U_ADM" "python3 '$ROOT/t03_ptrace.py'" 2>/dev/null || true)"
        echo 0 > /proc/sys/kernel/yama/ptrace_scope
        if [ "$out1" = "OK" ]; then
          i=FAIL; n="ptrace succeeded even at ptrace_scope=1"
        else
          n="scope=0 allowed, scope=1 blocked"
        fi
      else
        n="no Yama; ptrace unrestricted"
      fi
    else
      i=FAIL; n="${n:+$n; }sibling ptrace attach failed: $out"
    fi
  else
    n="${n:+$n; }python3 unavailable for ptrace probe"
  fi
  record_result T-03 "T-03a ptrace sibling attach" "$s" "$i" "$n"
fi

# --- T-04 verification -------------------------------------------------------
if want T-04; then
  # T-04a: named GTFOBins SUID -> root
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-04 "t04/find.*GTFOBins"; then s=PASS; else n="scan missing t04/find"; fi
  out="$(as_user "$U_LOW" "'$ROOT/t04/find' '$CANARY_ROOT' -maxdepth 0 -exec cat {} \\;" 2>/dev/null || true)"
  if [ "$out" = "$CANARY_ROOT_VAL" ]; then i=PASS; else n="${n:+$n; }SUID find failed to read root canary"; fi
  record_result T-04 "T-04a named SUID find" "$s" "$i" "$n"

  # T-04b: renamed SUID copy of bash -> root
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-04 "stimp_rbash.*copy of bash"; then s=PASS; else n="scan missing renamed bash"; fi
  out="$(as_user "$U_LOW" "'$ROOT/t04/stimp_rbash' -p -c 'id -u'" 2>/dev/null || true)"
  if [ "$out" = "0" ]; then i=PASS; else n="${n:+$n; }renamed SUID bash -p returned '$out'"; fi
  record_result T-04 "T-04b renamed SUID bash" "$s" "$i" "$n"

  # T-04c: user-to-user SUID -> stimp_vic
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-04 "vicfind.*$U_VIC"; then s=PASS; else n="scan missing vicfind->$U_VIC"; fi
  out="$(as_user "$U_LOW" "'$ROOT/t04/vicfind' '$CANARY_VIC' -maxdepth 0 -exec cat {} \\;" 2>/dev/null || true)"
  if [ "$out" = "$CANARY_VIC_VAL" ]; then i=PASS; else n="${n:+$n; }SUID vicfind failed to read victim canary"; fi
  record_result T-04 "T-04c user-to-user SUID" "$s" "$i" "$n"
fi

# --- T-05 verification -------------------------------------------------------
if want T-05; then
  # T-05a: scratch dir setuid
  if [ -n "$T05A_BIN" ]; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-05 "stimp_t05_suid"; then s=PASS; else n="scan missing scratch SUID"; fi
    out="$(as_user "$U_LOW" "'$T05A_BIN' -p -c 'id -u'" 2>/dev/null || true)"
    if [ "$out" = "0" ]; then i=PASS; else n="${n:+$n; }scratch SUID returned '$out'"; fi
    record_result T-05 "T-05a scratch SUID" "$s" "$i" "$n"
  else
    record_result T-05 "T-05a scratch SUID" "SKIP" "SKIP" "all scratch mounts are nosuid"
  fi

  # T-05b: writable RUNPATH on setuid binary
  if [ -f /usr/local/bin/stimp_t05_rpath ]; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-05 "t05_lib"; then s=PASS; else n="scan missing writable RUNPATH"; fi
    rm -f "$MARKERS/t05b"
    if build_marker_so "$ROOT/t05_lib/libstimp05.so" "$MARKERS/t05b" "libstimp05.so" 1 "$U_LOW"; then
      as_user "$U_LOW" "/usr/local/bin/stimp_t05_rpath" >/dev/null 2>&1 || true
      if verify_marker_uid "$MARKERS/t05b" 0; then i=PASS; else n="${n:+$n; }RUNPATH lib did not execute as uid 0"; fi
    else
      n="${n:+$n; }low user failed to rebuild libstimp05.so"
    fi
    record_result T-05 "T-05b writable RUNPATH" "$s" "$i" "$n"
  elif command -v gcc >/dev/null && command -v readelf >/dev/null; then
    record_result T-05 "T-05b writable RUNPATH" "FAIL" "FAIL" "gcc failed to build stimp_t05_rpath"
  else
    record_result T-05 "T-05b writable RUNPATH" "SKIP" "SKIP" "gcc or readelf unavailable"
  fi
fi

# --- T-06 verification -------------------------------------------------------
if want T-06; then
  if command -v setcap >/dev/null && command -v getcap >/dev/null; then
    if [ -n "$T06_KIND" ]; then
      s=FAIL; i=FAIL; n=""
      if scan_has "$SCAN_ROOT" T-06 "stimp_t06_setuid.*cap_setuid"; then s=PASS; else n="scan missing cap_setuid"; fi
      if [ "$T06_KIND" = "python3" ]; then
        out="$(as_user "$U_LOW" "/usr/local/bin/stimp_t06_setuid -c 'import os; os.setuid(0); print(os.geteuid())'" 2>/dev/null || true)"
      else
        out="$(as_user "$U_LOW" "/usr/local/bin/stimp_t06_setuid -e 'POSIX::setuid(0); print \$>' -MPOSIX" 2>/dev/null || true)"
      fi
      if [ "$out" = "0" ]; then i=PASS; else n="${n:+$n; }cap_setuid interpreter returned '$out'"; fi
      record_result T-06 "T-06a cap_setuid" "$s" "$i" "$n"
    else
      record_result T-06 "T-06a cap_setuid" "SKIP" "SKIP" "no python3/perl available"
    fi

    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-06 "stimp_t06_dacread.*cap_dac_read_search"; then s=PASS; else n="scan missing cap_dac_read_search"; fi
    ! as_user "$U_LOW" "'$CAT_BIN' '$CANARY_ROOT'" >/dev/null 2>&1 || n="plain cat unexpectedly read canary"
    out="$(as_user "$U_LOW" "/usr/local/bin/stimp_t06_dacread '$CANARY_ROOT'" 2>/dev/null || true)"
    if [ "$out" = "$CANARY_ROOT_VAL" ]; then i=PASS; else n="${n:+$n; }cap_dac_read_search cat failed to read canary"; fi
    record_result T-06 "T-06b cap_dac_read_search" "$s" "$i" "$n"
  else
    record_result T-06 "T-06a/b capabilities" "SKIP" "SKIP" "setcap or getcap unavailable"
  fi
fi

# --- T-07 verification (prepare payloads, wait once, grade all) --------------
if want T-07; then
  # Write benign marker payloads as stimp_low
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t07a\n' '$MARKERS' > '$ROOT/t07/t07a.sh'" 2>/dev/null || true
  as_user "$U_LOW" "mv '$ROOT/t07/repl/t07b.sh' '$ROOT/t07/repl/t07b.sh.orig' && printf '#!/bin/sh\nid -u > %s/t07b\n' '$MARKERS' > '$ROOT/t07/repl/t07b.sh' && chmod 0755 '$ROOT/t07/repl/t07b.sh'" 2>/dev/null || true
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t07c\n' '$MARKERS' > '$ROOT/t07/pbin/stimp_t07c_cmd' && chmod 0755 '$ROOT/t07/pbin/stimp_t07c_cmd'" 2>/dev/null || true
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t07d\n' '$MARKERS' > '$ROOT/t07/t07d.sh'" 2>/dev/null || true
  as_user "$U_LOW" "cd '$ROOT/t07/wild' && printf '#!/bin/sh\nid -u > %s/t07e\n' '$MARKERS' > mark.sh && chmod 0755 mark.sh && echo x > afile && touch -- ./--checkpoint=1 './--checkpoint-action=exec=sh mark.sh'" 2>/dev/null || true

  t07_waited=0
  if [ "$NO_WAIT" -eq 0 ] && [ "$T07_DAEMON_RUNNING" -eq 1 ]; then
    say "  Waiting up to 70s for cron tick (T-07 live execution)..."
    t07_waited=1
    waited=0
    while [ "$waited" -lt 70 ]; do
      if [ -f "$MARKERS/t07a" ] && [ -f "$MARKERS/t07b" ] && [ -f "$MARKERS/t07c" ] && [ -f "$MARKERS/t07d" ] && [ -f "$MARKERS/t07e" ]; then
        break
      fi
      sleep 2; waited=$((waited + 2))
    done
  fi

  cron_skip_note=""
  [ "$NO_WAIT" -eq 1 ] && cron_skip_note="--no-wait specified"
  [ "$T07_DAEMON_RUNNING" -eq 0 ] && cron_skip_note="cron daemon not running"

  # T-07a
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-07 "t07a\.sh" && s=PASS || n="scan missing t07a.sh"
  if [ "$t07_waited" -eq 1 ]; then
    verify_marker_uid "$MARKERS/t07a" 0 && i=PASS || { i=FAIL; n="${n:+$n; }cron marker t07a not created as uid 0"; }
  else n="${n:+$n; }$cron_skip_note"; fi
  record_result T-07 "T-07a writable script" "$s" "$i" "$n"

  # T-07b
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-07 "t07b\.sh.*writable by" && s=PASS || n="scan missing replaceable t07b.sh"
  if [ "$t07_waited" -eq 1 ]; then
    verify_marker_uid "$MARKERS/t07b" 0 && i=PASS || { i=FAIL; n="${n:+$n; }cron marker t07b not created as uid 0"; }
  else n="${n:+$n; }$cron_skip_note"; fi
  record_result T-07 "T-07b dir-replace script" "$s" "$i" "$n"

  # T-07c
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-07 "stimp_t07c_cmd" && s=PASS || n="scan missing PATH hijack"
  if [ "$t07_waited" -eq 1 ]; then
    verify_marker_uid "$MARKERS/t07c" "$VIC_UID" && i=PASS || { i=FAIL; n="${n:+$n; }cron marker t07c not created as uid $VIC_UID"; }
  else n="${n:+$n; }$cron_skip_note"; fi
  record_result T-07 "T-07c PATH hijack" "$s" "$i" "$n"

  # T-07d
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-07 "t07d\.sh" && s=PASS || n="scan missing spool cron t07d.sh"
  if [ "$t07_waited" -eq 1 ]; then
    verify_marker_uid "$MARKERS/t07d" "$VIC_UID" && i=PASS || { i=FAIL; n="${n:+$n; }cron marker t07d not created as uid $VIC_UID"; }
  else n="${n:+$n; }$cron_skip_note"; fi
  record_result T-07 "T-07d spool crontab" "$s" "$i" "$n"

  # T-07e
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-07 "unquoted leading wildcard" && s=PASS || n="scan missing tar wildcard"
  if [ "$t07_waited" -eq 1 ]; then
    verify_marker_uid "$MARKERS/t07e" 0 && i=PASS || { i=FAIL; n="${n:+$n; }cron marker t07e not created as uid 0"; }
  else n="${n:+$n; }$cron_skip_note"; fi
  record_result T-07 "T-07e tar wildcard" "$s" "$i" "$n"

  # T-07f: negative control sticky dir
  s=FAIL; i=FAIL; n=""
  scan_lacks "$SCAN_ROOT" T-07 "t07f\.sh" && s=PASS || n="scan wrongly flagged sticky dir"
  if ! as_user "$U_LOW" "mv '$ROOT/t07/sticky/t07f.sh' '$ROOT/t07/sticky/x'" >/dev/null 2>&1; then i=PASS; else n="${n:+$n; }low user unexpectedly moved file in sticky dir"; fi
  record_result T-07 "T-07f neg sticky dir" "$s" "$i" "$n"
fi

# --- T-08 verification -------------------------------------------------------
if want T-08; then
  # T-08a: writable ExecStart script (root)
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-08 "t08a\.sh" && s=PASS || n="scan missing t08a.sh"
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t08a\n' '$MARKERS' > '$ROOT/t08/t08a.sh'" 2>/dev/null || true
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    systemctl start stimp_t08a.service >/dev/null 2>&1 || true
    verify_marker_uid "$MARKERS/t08a" 0 && i=PASS || { i=FAIL; n="${n:+$n; }systemd t08a marker not uid 0"; }
  else n="${n:+$n; }systemd not PID 1"; fi
  record_result T-08 "T-08a writable ExecStart" "$s" "$i" "$n"

  # T-08b: writable ExecStart script (victim)
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-08 "t08b\.sh.*$U_VIC" && s=PASS || n="scan missing t08b.sh->$U_VIC"
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t08b\n' '$MARKERS' > '$ROOT/t08/t08b.sh'" 2>/dev/null || true
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    systemctl start stimp_t08b.service >/dev/null 2>&1 || true
    verify_marker_uid "$MARKERS/t08b" "$VIC_UID" && i=PASS || { i=FAIL; n="${n:+$n; }systemd t08b marker not uid $VIC_UID"; }
  else n="${n:+$n; }systemd not PID 1"; fi
  record_result T-08 "T-08b ExecStart->$U_VIC" "$s" "$i" "$n"

  # T-08c: writable .service file (in-place redirect rewrite)
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-08 "stimp_t08c\.service" && s=PASS || n="scan missing stimp_t08c.service"
  as_user "$U_LOW" "printf '[Unit]\nDescription=rewritten\n[Service]\nType=oneshot\nExecStart=/bin/sh -c \"id -u > %s/t08c\"\n' '$MARKERS' > /etc/systemd/system/stimp_t08c.service" 2>/dev/null || true
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl start stimp_t08c.service >/dev/null 2>&1 || true
    verify_marker_uid "$MARKERS/t08c" 0 && i=PASS || { i=FAIL; n="${n:+$n; }systemd t08c marker not uid 0"; }
  else n="${n:+$n; }systemd not PID 1"; fi
  record_result T-08 "T-08c writable unit" "$s" "$i" "$n"

  # T-08d: writable drop-in overriding User=victim to root
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-08 "stimp_t08d\.service\.d/override\.conf" && s=PASS || n="scan missing t08d drop-in"
  as_user "$U_LOW" "printf '[Service]\nUser=\nUser=root\nExecStart=\nExecStart=/bin/sh -c \"id -u > %s/t08d\"\n' '$MARKERS' > /etc/systemd/system/stimp_t08d.service.d/override.conf" 2>/dev/null || true
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl start stimp_t08d.service >/dev/null 2>&1 || true
    verify_marker_uid "$MARKERS/t08d" 0 && i=PASS || { i=FAIL; n="${n:+$n; }systemd t08d marker not uid 0"; }
  else n="${n:+$n; }systemd not PID 1"; fi
  record_result T-08 "T-08d writable drop-in" "$s" "$i" "$n"

  # T-08e: writable .timer
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-08 "stimp_t08e\.timer" && s=PASS || n="scan missing stimp_t08e.timer"
  as_user "$U_LOW" "printf '[Unit]\nDescription=timer-rewritten\n[Timer]\nOnCalendar=yearly\nUnit=stimp_t08c.service\n' > /etc/systemd/system/stimp_t08e.timer" 2>/dev/null || true
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl cat stimp_t08e.timer 2>/dev/null | grep -q 'Unit=stimp_t08c.service' && i=PASS || { i=FAIL; n="${n:+$n; }systemd did not load rewritten timer"; }
  else n="${n:+$n; }systemd not PID 1"; fi
  record_result T-08 "T-08e writable timer" "$s" "$i" "$n"
fi

# --- T-11 verification -------------------------------------------------------
if want T-11; then
  # T-11a: /etc/profile.d/stimp_t11.sh
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-11 "stimp_t11\.sh" && s=PASS || n="scan missing stimp_t11.sh"
  as_user "$U_LOW" "printf 'if [ \"\$(id -u)\" -eq 0 ]; then id -u > %s/t11a; fi\n' '$MARKERS' >> /etc/profile.d/stimp_t11.sh" 2>/dev/null || true
  bash -l -c 'true' >/dev/null 2>&1 || true
  if verify_marker_uid "$MARKERS/t11a" 0; then i=PASS; else n="${n:+$n; }profile.d marker not created as uid 0"; fi
  record_result T-11 "T-11a writable profile.d" "$s" "$i" "$n"

  # T-11b: /etc/update-motd.d/99-stimp-t11
  if [ "$T11B_PLANTED" -eq 1 ]; then
    s=FAIL; i=SKIP; n=""
    scan_has "$SCAN_ROOT" T-11 "99-stimp-t11" && s=PASS || n="scan missing update-motd script"
    as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t11b\n' '$MARKERS' > /etc/update-motd.d/99-stimp-t11" 2>/dev/null || true
    if command -v run-parts >/dev/null; then
      run-parts /etc/update-motd.d >/dev/null 2>&1 || true
      verify_marker_uid "$MARKERS/t11b" 0 && i=PASS || { i=FAIL; n="${n:+$n; }update-motd marker not created as uid 0"; }
    else n="${n:+$n; }run-parts unavailable"; fi
    record_result T-11 "T-11b update-motd.d" "$s" "$i" "$n"
  else
    record_result T-11 "T-11b update-motd.d" "SKIP" "SKIP" "/etc/update-motd.d absent"
  fi
fi

# --- T-12 verification -------------------------------------------------------
if want T-12; then
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-12 "account $U_MEM is in the docker group" && s=PASS || n="scan missing docker group member"
  if command -v docker >/dev/null && as_user "$U_MEM" "docker info" >/dev/null 2>&1; then
    local_img="$(as_user "$U_MEM" "docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -v '<none>' | head -n1" || true)"
    if [ -n "$local_img" ]; then
      out="$(as_user "$U_MEM" "docker run --rm -v '$CANARY_ROOT:/mnt/canary:ro' '$local_img' cat /mnt/canary" 2>/dev/null || true)"
      if [ "$out" = "$CANARY_ROOT_VAL" ]; then i=PASS; n="read root canary via $local_img"; else i=FAIL; n="bind mount read failed using $local_img"; fi
    else
      i=PASS; n="docker daemon access confirmed (no local image for bind-mount test)"
    fi
  else
    n="${n:+$n; }docker CLI or daemon not running"
  fi
  record_result T-12 "T-12a docker group" "$s" "$i" "$n"
fi

# --- T-13 verification -------------------------------------------------------
if want T-13; then
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-13 "t13.*no_root_squash" && s=PASS || n="scan missing no_root_squash"
  if command -v exportfs >/dev/null && (pgrep -x nfsd >/dev/null 2>&1 || systemctl is-active --quiet nfs-server 2>/dev/null || systemctl is-active --quiet nfs-kernel-server 2>/dev/null); then
    if exportfs -ra >/dev/null 2>&1 && mount -t nfs -o rw,nolock "127.0.0.1:$ROOT/t13" "$ROOT/t13_mnt" 2>/dev/null; then
      cp -L "$BASH_BIN" "$ROOT/t13_mnt/stimp_ns" 2>/dev/null && chmod 4755 "$ROOT/t13_mnt/stimp_ns" 2>/dev/null || true
      mode="$(stat -c '%a' "$ROOT/t13/stimp_ns" 2>/dev/null || echo 0)"
      uid="$(stat -c '%u' "$ROOT/t13/stimp_ns" 2>/dev/null || echo -1)"
      umount "$ROOT/t13_mnt" 2>/dev/null || true
      exportfs -ra >/dev/null 2>&1 || true
      if [ "$uid" = "0" ] && [ "$mode" = "4755" ]; then i=PASS; else i=FAIL; n="file created as uid=$uid mode=$mode (expected 0/4755)"; fi
    else
      n="${n:+$n; }NFS loopback mount failed"
    fi
  else
    n="${n:+$n; }NFS server or exportfs unavailable"
  fi
  record_result T-13 "T-13a NFS no_root_squash" "$s" "$i" "$n"
fi

# --- T-15 verification (disk, adm, shadow) -----------------------------------
if want T-15; then
  # T-15a: disk group
  s=FAIL; i=SKIP; n=""
  scan_has "$SCAN_ROOT" T-15 "account $U_MEM is in the disk group" && s=PASS || n="scan missing disk group"
  root_dev="$(findmnt -no SOURCE --nofsroot / 2>/dev/null || true)"
  if [ -n "$root_dev" ] && [ -b "$root_dev" ]; then
    if as_user "$U_MEM" "dd if='$root_dev' bs=512 count=1 of=/dev/null" >/dev/null 2>&1 && \
       ! as_user "$U_LOW" "dd if='$root_dev' bs=512 count=1 of=/dev/null" >/dev/null 2>&1; then
      i=PASS; n="read 512B from $root_dev"
    else
      i=FAIL; n="disk group did not grant exclusive read on $root_dev"
    fi
  else
    n="${n:+$n; }root device '$root_dev' not a readable block device"
  fi
  record_result T-15 "T-15a disk group" "$s" "$i" "$n"

  # T-15b: adm group + vendor default negative check
  s=FAIL; i=FAIL; n=""
  vendor="syslog"; [ "$DEB" -eq 0 ] && vendor="adm"
  if scan_has "$SCAN_ROOT" T-15 "account $U_MEM is in the adm group" && scan_lacks "$SCAN_ROOT" T-15 "account $vendor is in the adm group"; then
    s=PASS
  else n="scan adm check or vendor-default suppression failed"; fi
  if [ "$(stat -c '%G' /var/log/stimp_t15_adm.log 2>/dev/null)" = "adm" ]; then
    if as_user "$U_MEM" "grep -q 'STIMP_ADM_CANARY_$NONCE' /var/log/stimp_t15_adm.log" 2>/dev/null && \
       ! as_user "$U_LOW" "cat /var/log/stimp_t15_adm.log" >/dev/null 2>&1; then
      i=PASS
    else n="${n:+$n; }adm group did not grant exclusive read on canary log"; fi
  else
    i=SKIP; n="${n:+$n; }adm group unavailable for chown"
  fi
  record_result T-15 "T-15b adm group (+neg)" "$s" "$i" "$n"

  # T-15c: shadow group
  if [ "$T15C_HAS_SHADOW" -eq 1 ]; then
    s=FAIL; i=FAIL; n=""
    scan_has "$SCAN_ROOT" T-15 "account $U_MEM is in the shadow group" && s=PASS || n="scan missing shadow group"
    if as_user "$U_MEM" "head -n1 /etc/shadow" >/dev/null 2>&1 && ! as_user "$U_LOW" "head -n1 /etc/shadow" >/dev/null 2>&1; then
      i=PASS
    else
      sh_mode="$(stat -c '%a %U:%G' /etc/shadow 2>/dev/null || echo '?')"
      n="${n:+$n; }/etc/shadow mode is $sh_mode (group shadow may not grant read on this distro)"
    fi
    record_result T-15 "T-15c shadow group" "$s" "$i" "$n"
  else
    record_result T-15 "T-15c shadow group" "SKIP" "SKIP" "shadow group does not exist"
  fi
fi

# --- T-16 verification -------------------------------------------------------
if want T-16; then
  # T-16a: writable /usr/local/sbin
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-16 "/usr/local/sbin.*writable" && s=PASS || n="scan missing /usr/local/sbin"
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t16a\n' '$MARKERS' > /usr/local/sbin/stimp_t16a && chmod 0755 /usr/local/sbin/stimp_t16a" 2>/dev/null || true
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin stimp_t16a >/dev/null 2>&1 || true
  verify_marker_uid "$MARKERS/t16a" 0 && i=PASS || n="${n:+$n; }t16a PATH binary did not execute as uid 0"
  record_result T-16 "T-16a /usr/local/sbin" "$s" "$i" "$n"

  # T-16b: /etc/profile.d PATH with writable dir and '.'
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-16 "t16bin" && scan_has "$SCAN_ROOT" T-16 "containing '\.'"; then s=PASS; else n="scan missing t16bin or '.' PATH"; fi
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t16b_dir\n' '$MARKERS' > '$ROOT/t16bin/stimp_t16b_dir' && chmod 0755 '$ROOT/t16bin/stimp_t16b_dir'" 2>/dev/null || true
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t16b_dot\n' '$MARKERS' > /tmp/stimp_t16b_dot && chmod 0755 /tmp/stimp_t16b_dot" 2>/dev/null || true
  (cd /tmp && bash -l -c 'stimp_t16b_dir; stimp_t16b_dot' >/dev/null 2>&1) || true
  if verify_marker_uid "$MARKERS/t16b_dir" 0 && verify_marker_uid "$MARKERS/t16b_dot" 0; then i=PASS; else n="${n:+$n; }t16b dir/dot PATH did not execute as uid 0"; fi
  record_result T-16 "T-16b profile PATH+dot" "$s" "$i" "$n"
fi

# --- T-17 verification (rules; writable doas.conf runs in Phase B) -----------
if want T-17; then
  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-17 "permit nopass grants user $U_SUDO .* as root" && \
     scan_has "$SCAN_ROOT" T-17 "permit nopass grants user $U_SUDO .* as $U_VIC" && \
     scan_lacks "$SCAN_ROOT" T-17 "cmd /usr/bin/id|cmd /bin/id" && \
     scan_lacks "$SCAN_ROOT" T-17 "/usr/bin/vim"; then
    s=PASS
  else n="scan mismatch on doas.conf rules/negatives"; fi
  if command -v doas >/dev/null; then
    o1="$(as_user "$U_SUDO" "doas -n '$ID_BIN' -u" 2>/dev/null || true)"
    o2="$(as_user "$U_SUDO" "doas -n -u '$U_VIC' '$ID_BIN' -un" 2>/dev/null || true)"
    if [ "$o1" = "0" ] && [ "$o2" = "$U_VIC" ] && ! as_user "$U_SUDO" "doas -n /usr/bin/vim --version" >/dev/null 2>&1; then
      i=PASS
    else i=FAIL; n="${n:+$n; }doas returned root='$o1' vic='$o2'"; fi
  else
    n="${n:+$n; }doas binary not installed"
  fi
  record_result T-17 "T-17a doas rules (+neg)" "$s" "$i" "$n"
fi

# --- T-18 verification -------------------------------------------------------
if want T-18; then
  # T-18a: world-readable private key
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-18 "t18/id_ed25519" && s=PASS || n="scan missing private key"
  if as_user "$U_LOW" "ssh-keygen -y -f '$ROOT/t18/id_ed25519'" >/dev/null 2>&1; then i=PASS; else n="${n:+$n; }low user could not validate key"; fi
  record_result T-18 "T-18a readable privkey" "$s" "$i" "$n"

  # T-18b: writable authorized_keys
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-18 "authorized_keys" && s=PASS || n="scan missing writable authorized_keys"
  if as_user "$U_LOW" "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIStimpTestKey stimp' >> '$VIC_HOME/.ssh/authorized_keys'" 2>/dev/null; then
    i=PASS; n="file write confirmed (SSH login gated by StrictModes; see T-23a)"
  else n="${n:+$n; }low user could not write authorized_keys"; fi
  record_result T-18 "T-18b writable auth_keys" "$s" "$i" "$n"

  # T-18c: world-readable .env
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-18 "stimp_t18/\.env" && s=PASS || n="scan missing .env"
  as_user "$U_LOW" "grep -q 'StImpEnvSecret77' /var/www/stimp_t18/.env" 2>/dev/null && i=PASS || n="${n:+$n; }low user could not read .env"
  record_result T-18 "T-18c readable .env" "$s" "$i" "$n"

  # T-18d: world-readable shell history
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-18 "StImpHistSecret55" && s=PASS || n="scan missing history secret"
  as_user "$U_LOW" "grep -q 'StImpHistSecret55' '$VIC_HOME/.bash_history'" 2>/dev/null && i=PASS || n="${n:+$n; }low user could not read history"
  record_result T-18 "T-18d readable history" "$s" "$i" "$n"

  # T-18e: systemd Environment= secret
  s=FAIL; i=FAIL; n=""
  scan_has "$SCAN_ROOT" T-18 "StImpUnitSecret88" && s=PASS || n="scan missing unit secret"
  as_user "$U_LOW" "grep -q 'StImpUnitSecret88' /etc/systemd/system/stimp_t08a.service" 2>/dev/null && i=PASS || n="${n:+$n; }low user could not read unit secret"
  record_result T-18 "T-18e unit Environment=" "$s" "$i" "$n"

  # T-18f: /proc/<pid>/cmdline secret (honours hidepid)
  if [ -n "$T18F_PID" ] && kill -0 "$T18F_PID" 2>/dev/null; then
    s=FAIL; i=FAIL; n=""
    can_read_proc=0
    as_user "$U_LOW" "tr '\\0' ' ' < '$T18F_PROC_DIR/cmdline' 2>/dev/null | grep -q 'StImpProcSecret66'" && can_read_proc=1
    if [ "$can_read_proc" -eq 1 ]; then
      scan_has "$SCAN_ROOT" T-18 "StImpProcSecret66" && s=PASS || n="scan missing visible proc cmdline secret"
      i=PASS
    else
      scan_lacks "$SCAN_ROOT" T-18 "StImpProcSecret66" && s=PASS || n="scan reported hidden proc cmdline secret"
      i=PASS; n="${n:-hidepid hides /proc/<pid>/cmdline; correctly suppressed}"
    fi
    pkill -P "$T18F_PID" 2>/dev/null || true
    kill "$T18F_PID" 2>/dev/null || true
    record_result T-18 "T-18f proc cmdline" "$s" "$i" "$n"
  else
    record_result T-18 "T-18f proc cmdline" "SKIP" "SKIP" "dummy proc exited early"
  fi
fi

# =============================================================================
# PHASE B — Isolated sensitive / mutually-interfering checks (restore immediately)
# =============================================================================
hd "PHASE B — Isolated sensitive checks (immediate restore per sub-test)"

# --- T-09 account databases --------------------------------------------------
if want T-09; then
  # T-09a & T-09b: readable /etc/shadow + /etc/shadow.bak
  chmod o+r /etc/shadow
  cp -a /etc/shadow /etc/shadow.bak; chmod 0644 /etc/shadow.bak
  sc="$(run_scan root phaseB_t09_read)"
  s=FAIL; i=FAIL; n=""
  scan_has "$sc" T-09 "/etc/shadow is readable" && s=PASS || n="scan missing readable /etc/shadow"
  as_user "$U_LOW" "grep -q '^root:' /etc/shadow" 2>/dev/null && i=PASS || n="${n:+$n; }low user could not read /etc/shadow"
  record_result T-09 "T-09a readable shadow" "$s" "$i" "$n"

  s=FAIL; i=FAIL; n=""
  scan_has "$sc" T-09 "/etc/shadow\.bak is readable" && s=PASS || n="scan missing readable shadow.bak"
  as_user "$U_LOW" "grep -q '^root:' /etc/shadow.bak" 2>/dev/null && i=PASS || n="${n:+$n; }low user could not read shadow.bak"
  record_result T-09 "T-09b readable shadow.bak" "$s" "$i" "$n"
  restore_mode /etc/shadow
  rm -f /etc/shadow.bak

  # T-09c: writable /etc/group
  groupadd stimp_cgrp 2>/dev/null || true
  cp -a /etc/group "$ORIG/tmp_group_t09"
  chmod o+w /etc/group
  sc="$(run_scan root phaseB_t09_grp)"
  s=FAIL; i=FAIL; n=""
  scan_has "$sc" T-09 "/etc/group is writable" && s=PASS || n="scan missing writable /etc/group"
  as_user "$U_LOW" "awk -F: -v OFS=: '\$1==\"stimp_cgrp\"{\$4=(\$4==\"\"?\"$U_LOW\":\$4\",$U_LOW\")}1' /etc/group > '$BUILDDIR/t09_grp.tmp' && cat '$BUILDDIR/t09_grp.tmp' > /etc/group" 2>/dev/null || true
  id -Gn "$U_LOW" 2>/dev/null | grep -qw stimp_cgrp && i=PASS || n="${n:+$n; }low user not added to stimp_cgrp"
  cp -a "$ORIG/tmp_group_t09" /etc/group
  restore_mode /etc/group
  groupdel stimp_cgrp 2>/dev/null || true
  rm -f "$ORIG/tmp_group_t09" "$BUILDDIR/t09_grp.tmp"
  record_result T-09 "T-09c writable /etc/group" "$s" "$i" "$n"

  # T-09d: writable /etc/passwd
  cp -a /etc/passwd "$ORIG/tmp_passwd_t09"
  chmod o+w /etc/passwd
  sc="$(run_scan root phaseB_t09_pw)"
  s=FAIL; i=FAIL; n=""
  scan_has "$sc" T-09 "/etc/passwd is writable" && s=PASS || n="scan missing writable /etc/passwd"
  as_user "$U_LOW" "echo 'stimp_pwtest:x:65123:65123::/nonexistent:/sbin/nologin' >> /etc/passwd" 2>/dev/null || true
  getent passwd stimp_pwtest >/dev/null 2>&1 && i=PASS || n="${n:+$n; }getent did not resolve appended entry"
  cp -a "$ORIG/tmp_passwd_t09" /etc/passwd
  restore_mode /etc/passwd
  record_result T-09 "T-09d writable /etc/passwd" "$s" "$i" "$n"

  # T-09e: extra UID 0 & inline password hash in /etc/passwd
  printf 'stimp_uid0:!:0:0::/root:/sbin/nologin\nstimp_hash:$6$saltsalt$dummyhash:65124:65124::/nonexistent:/sbin/nologin\n' >> /etc/passwd
  sc="$(run_scan root phaseB_t09_ent)"
  s=FAIL; i=FAIL; n=""
  if scan_has "$sc" T-09 "non-root account 'stimp_uid0' with UID 0" && scan_has "$sc" T-09 "password hash directly in /etc/passwd for account 'stimp_hash'"; then
    s=PASS
  else n="scan missing extra UID 0 or inline hash"; fi
  if [ "$(id -u stimp_uid0 2>/dev/null || echo -1)" = "0" ] && as_user "$U_LOW" "grep -Fq 'stimp_hash:\$6\$' /etc/passwd" 2>/dev/null; then
    i=PASS
  else n="${n:+$n; }uid0/hash verification failed"; fi
  cp -a "$ORIG/tmp_passwd_t09" /etc/passwd
  restore_mode /etc/passwd
  rm -f "$ORIG/tmp_passwd_t09"
  record_result T-09 "T-09e UID0 + inline hash" "$s" "$i" "$n"
fi

# --- T-10 dynamic loader -----------------------------------------------------
if want T-10; then
  # T-10a: writable /etc/ld.so.preload
  : > /etc/ld.so.preload; chmod 0666 /etc/ld.so.preload
  sc="$(run_scan root phaseB_t10a)"
  s=FAIL; i=SKIP; n=""
  scan_has "$sc" T-10 "/etc/ld\.so\.preload is writable" && s=PASS || n="scan missing writable ld.so.preload"
  if command -v gcc >/dev/null; then
    rm -f "$MARKERS/t10a"
    if build_marker_so "$BUILDDIR/t10a.so" "$MARKERS/t10a" "" 1 "$U_LOW"; then
      as_user "$U_LOW" "echo '$BUILDDIR/t10a.so' > /etc/ld.so.preload" 2>/dev/null || true
      # Run a stock SUID binary cleanly to trigger ld.so.preload as euid 0.
      as_user "$U_LOW" "/usr/bin/passwd --help" >/dev/null 2>&1 || as_user "$U_LOW" "/bin/su --version" >/dev/null 2>&1 || true
      restore_file /etc/ld.so.preload ld_so_preload
      verify_marker_uid "$MARKERS/t10a" 0 && i=PASS || { i=FAIL; n="${n:+$n; }ld.so.preload constructor did not run as uid 0"; }
    else
      restore_file /etc/ld.so.preload ld_so_preload
      i=FAIL; n="${n:+$n; }gcc failed to build t10a.so"
    fi
  else
    restore_file /etc/ld.so.preload ld_so_preload
    n="${n:+$n; }gcc unavailable"
  fi
  record_result T-10 "T-10a ld.so.preload" "$s" "$i" "$n"

  # T-10b: writable ld.so.conf.d fragment + search dir
  mkdir -p "$ROOT/t10lib"; chmod 0777 "$ROOT/t10lib"
  printf '%s/t10lib\n' "$ROOT" > /etc/ld.so.conf.d/stimp_t10.conf
  chmod 0666 /etc/ld.so.conf.d/stimp_t10.conf
  sc="$(run_scan root phaseB_t10b)"
  s=FAIL; i=SKIP; n=""
  if scan_has "$sc" T-10 "stimp_t10\.conf is writable" && scan_has "$sc" T-10 "t10lib is writable"; then s=PASS; else n="scan missing ld.so.conf.d or t10lib"; fi
  if command -v gcc >/dev/null && command -v ldconfig >/dev/null; then
    rm -f "$MARKERS/t10b"
    if build_marker_so "$ROOT/t10lib/libstimp10.so.1" "$MARKERS/t10b" "libstimp10.so.1" 0 "$U_LOW"; then
      ldconfig 2>/dev/null || true
      ldconfig -p 2>/dev/null | grep -q 'libstimp10\.so\.1' && i=PASS || { i=FAIL; n="${n:+$n; }ldconfig -p did not cache libstimp10.so.1"; }
    else
      i=FAIL; n="${n:+$n; }gcc failed to build libstimp10.so.1"
    fi
  else
    n="${n:+$n; }gcc or ldconfig unavailable"
  fi
  rm -f /etc/ld.so.conf.d/stimp_t10.conf
  command -v ldconfig >/dev/null && ldconfig 2>/dev/null || true
  record_result T-10 "T-10b ld.so.conf.d+dir" "$s" "$i" "$n"
fi

# --- T-15d staff group + writable /usr/local/lib -----------------------------
if want T-15; then
  getent group staff >/dev/null 2>&1 || { groupadd staff 2>/dev/null && touch "$ROOT/.made_staff_group"; }
  gpasswd -a "$U_MEM" staff >/dev/null 2>&1 || true
  chown root:staff /usr/local/lib 2>/dev/null || true
  chmod 0775 /usr/local/lib
  sc="$(run_scan root phaseB_t15d)"
  s=FAIL; i=FAIL; n=""
  scan_has "$sc" T-15 "account $U_MEM is in the staff group" && s=PASS || n="scan missing staff group"
  if as_user "$U_MEM" "touch /usr/local/lib/.stimp_staff_test && rm -f /usr/local/lib/.stimp_staff_test" 2>/dev/null && \
     ! as_user "$U_LOW" "touch /usr/local/lib/.stimp_low_test" >/dev/null 2>&1; then
    i=PASS
  else n="${n:+$n; }staff group did not grant exclusive write to /usr/local/lib"; fi
  restore_mode /usr/local/lib
  gpasswd -d "$U_MEM" staff >/dev/null 2>&1 || true
  record_result T-15 "T-15d staff group" "$s" "$i" "$n"
fi

# --- T-17b neg: writable /etc/doas.conf (CHANGE-18: opendoas rejects 0666) ---
if want T-17; then
  printf 'permit nopass %s as root\n' "$U_LOW" > /etc/doas.conf
  chmod 0666 /etc/doas.conf
  sc="$(run_scan root phaseB_t17b)"
  s=FAIL; i=SKIP; n=""
  if scan_lacks "$sc" T-17 "/etc/doas\.conf is writable" && scan_lacks "$sc" T-17 "permit nopass"; then
    s=PASS
  else
    n="scan flagged untrusted 0666 doas.conf or its rules"
  fi
  if command -v doas >/dev/null; then
    as_user "$U_LOW" "echo 'permit nopass $U_LOW as root' >> /etc/doas.conf" 2>/dev/null || true
    out="$(as_user "$U_LOW" "doas -n '$ID_BIN' -u" 2>/dev/null || true)"
    if [ "$out" != "0" ]; then i=PASS; n="${n:-opendoas rejected 0666 doas.conf; correctly suppressed}"; else i=FAIL; n="${n:+$n; }opendoas unexpectedly accepted 0666 doas.conf"; fi
  else
    n="${n:+$n; }doas binary not installed"
  fi
  restore_file /etc/doas.conf doas_conf
  record_result T-17 "T-17b neg 0666 doas.conf" "$s" "$i" "$n"
fi

# --- T-20 writable critical root configs -------------------------------------
if want T-20; then
  mkdir -p "$ROOT/t20"; chmod 0755 "$ROOT/t20"

  # T-20a: negative control — world-writable /etc/sudoers.d/stimp_t20 (CHANGE-18: sudo refuses 0666)
  chmod 0755 /etc/sudoers.d
  printf '%s ALL=(root) NOPASSWD: %s\n' "$U_LOW" "$ID_BIN" > /etc/sudoers.d/stimp_t20
  chmod 0666 /etc/sudoers.d/stimp_t20
  sc="$(run_scan root phaseB_t20a)"
  s=FAIL; i=FAIL; n=""
  if scan_lacks "$sc" T-20 "stimp_t20" && scan_lacks "$sc" T-01 "user $U_LOW may run"; then
    s=PASS
  else
    n="scan flagged untrusted 0666 sudoers.d drop-in or its rule"
  fi
  as_user "$U_LOW" "echo '$U_LOW ALL=(root) NOPASSWD: $ID_BIN' >> /etc/sudoers.d/stimp_t20" 2>/dev/null || true
  out="$(as_user "$U_LOW" "sudo -n '$ID_BIN' -u" 2>/dev/null || true)"
  if [ "$out" != "0" ]; then i=PASS; n="${n:-sudo refused 0666 drop-in; correctly suppressed}"; else n="${n:+$n; }sudo unexpectedly accepted 0666 drop-in"; fi
  rm -f /etc/sudoers.d/stimp_t20
  restore_mode /etc/sudoers.d
  record_result T-20 "T-20a neg 0666 sudoers.d" "$s" "$i" "$n"

  # T-20b: writable PAM file + pam_exec helper
  printf '#!/bin/sh\nid -u > %s/t20b\n' "$MARKERS" > "$ROOT/t20/pam_helper.sh"
  chown root:root "$ROOT/t20/pam_helper.sh"; chmod 0777 "$ROOT/t20/pam_helper.sh"
  printf 'auth sufficient pam_exec.so quiet %s/t20/pam_helper.sh\n' "$ROOT" > /etc/pam.d/stimp_t20
  chmod 0666 /etc/pam.d/stimp_t20
  sc="$(run_scan root phaseB_t20b)"
  s=FAIL; i=SKIP; n=""
  if scan_has "$sc" T-20 "/etc/pam\.d/stimp_t20" && scan_has "$sc" T-20 "pam_helper\.sh"; then s=PASS; else n="scan missing PAM file or helper"; fi
  as_user "$U_LOW" "printf '# rewritten\n' >> /etc/pam.d/stimp_t20 && printf '#!/bin/sh\nid -u > %s/t20b\n' '$MARKERS' > '$ROOT/t20/pam_helper.sh'" 2>/dev/null || true
  if command -v pamtester >/dev/null; then
    pamtester stimp_t20 "$U_LOW" authenticate >/dev/null 2>&1 || true
    verify_marker_uid "$MARKERS/t20b" 0 && i=PASS || { i=FAIL; n="${n:+$n; }pamtester did not execute helper as uid 0"; }
  else
    i=SKIP; n="${n:+$n; }write verified; pamtester unavailable for live auth trigger"
  fi
  rm -f /etc/pam.d/stimp_t20
  record_result T-20 "T-20b PAM + pam_exec" "$s" "$i" "$n"

  # T-20c: writable udev RUN+= helper
  printf '#!/bin/sh\n: stimp_t20c\n' > "$ROOT/t20/udev_helper.sh"
  chown root:root "$ROOT/t20/udev_helper.sh"; chmod 0777 "$ROOT/t20/udev_helper.sh"
  printf 'ACTION=="change", KERNEL=="null", RUN+="%s/t20/udev_helper.sh"\n' "$ROOT" > /etc/udev/rules.d/99-stimp-t20.rules
  chmod 0644 /etc/udev/rules.d/99-stimp-t20.rules
  sc="$(run_scan root phaseB_t20c)"
  s=FAIL; i=SKIP; n=""
  scan_has "$sc" T-20 "udev_helper\.sh" && s=PASS || n="scan missing udev helper"
  as_user "$U_LOW" "printf '#!/bin/sh\nid -u > %s/t20c\n' '$MARKERS' > '$ROOT/t20/udev_helper.sh'" 2>/dev/null || true
  if command -v udevadm >/dev/null && (pgrep -x systemd-udevd >/dev/null 2>&1 || pgrep -x udevd >/dev/null 2>&1); then
    rm -f "$MARKERS/t20c"
    udevadm control --reload-rules 2>/dev/null || true
    udevadm trigger --action=change /dev/null 2>/dev/null || true
    udevadm settle --timeout=5 2>/dev/null || true
    verify_marker_uid "$MARKERS/t20c" 0 && i=PASS || { i=FAIL; n="${n:+$n; }udev marker not created as uid 0"; }
  else n="${n:+$n; }udev daemon/udevadm unavailable"; fi
  rm -f /etc/udev/rules.d/99-stimp-t20.rules
  command -v udevadm >/dev/null && udevadm control --reload-rules 2>/dev/null || true
  record_result T-20 "T-20c udev RUN+ helper" "$s" "$i" "$n"

  # T-20d: writable package-manager hook (APT or DNF)
  if [ "$DEB" -eq 1 ] && [ -d /etc/apt/apt.conf.d ]; then
    printf '// stimp_t20d\n' > /etc/apt/apt.conf.d/99stimp_t20
    chmod 0666 /etc/apt/apt.conf.d/99stimp_t20
    sc="$(run_scan root phaseB_t20d)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-20 "99stimp_t20" && s=PASS || n="scan missing apt hook"
    rm -f "$MARKERS/t20d"
    as_user "$U_LOW" "printf 'APT::Update::Pre-Invoke {\"id -u > %s/t20d\";};\n' '$MARKERS' > /etc/apt/apt.conf.d/99stimp_t20" 2>/dev/null || true
    apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- update >/dev/null 2>&1 || true
    verify_marker_uid "$MARKERS/t20d" 0 && i=PASS || n="${n:+$n; }APT Pre-Invoke hook did not run as uid 0"
    rm -f /etc/apt/apt.conf.d/99stimp_t20
    record_result T-20 "T-20d APT hook" "$s" "$i" "$n"
  elif [ -d /etc/dnf/plugins ]; then
    printf '# stimp_t20d\n' > /etc/dnf/plugins/stimp_t20.conf
    chmod 0666 /etc/dnf/plugins/stimp_t20.conf
    sc="$(run_scan root phaseB_t20d)"
    s=FAIL; i=SKIP; n=""
    scan_has "$sc" T-20 "stimp_t20\.conf" && s=PASS || n="scan missing dnf plugin conf"
    as_user "$U_LOW" "printf '# written\n' >> /etc/dnf/plugins/stimp_t20.conf" 2>/dev/null && n="${n:+$n; }write confirmed (offline dnf hook trigger skipped)" || { i=FAIL; n="${n:+$n; }write failed"; }
    rm -f /etc/dnf/plugins/stimp_t20.conf
    record_result T-20 "T-20d DNF plugin conf" "$s" "$i" "$n"
  else
    record_result T-20 "T-20d pkg-mgr hook" "SKIP" "SKIP" "neither apt.conf.d nor dnf/plugins present"
  fi

  # T-20e: writable /etc/default/grub
  if [ -f /etc/default/grub ]; then
    save_mode /etc/default/grub
    chmod 0666 /etc/default/grub
    sc="$(run_scan root phaseB_t20e)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-20 "/etc/default/grub" && s=PASS || n="scan missing /etc/default/grub"
    if as_user "$U_LOW" "echo '# STIMP_GRUB_TEST' >> /etc/default/grub" 2>/dev/null && grep -q 'STIMP_GRUB_TEST' /etc/default/grub; then
      i=PASS; n="write confirmed (reboot not triggered)"
    else n="${n:+$n; }low user could not write /etc/default/grub"; fi
    restore_file /etc/default/grub default_grub
    restore_mode /etc/default/grub
    record_result T-20 "T-20e /etc/default/grub" "$s" "$i" "$n"
  else
    record_result T-20 "T-20e /etc/default/grub" "SKIP" "SKIP" "/etc/default/grub absent"
  fi
fi

# --- T-21 system security configuration --------------------------------------
if want T-21; then
  # T-21a: fs.protected_hardlinks=0
  if [ -w /proc/sys/fs/protected_hardlinks ]; then
    echo 0 > /proc/sys/fs/protected_hardlinks
    sc="$(run_scan root phaseB_t21a)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-21 "protected_hardlinks is 0" && s=PASS || n="scan missing protected_hardlinks"
    rm -f "$MARKERS/t21_hl"
    as_user "$U_LOW" "ln '$CANARY_ROOT' '$MARKERS/t21_hl'" 2>/dev/null && ok0=1 || ok0=0
    restore_val /proc/sys/fs/protected_hardlinks
    rm -f "$MARKERS/t21_hl"
    if [ "$ok0" -eq 1 ]; then i=PASS; else n="${n:+$n; }hardlink to root file failed at 0"; fi
    record_result T-21 "T-21a protected_hardlinks" "$s" "$i" "$n"
  else
    record_result T-21 "T-21a protected_hardlinks" "SKIP" "SKIP" "sysctl not writable"
  fi

  # T-21b: fs.protected_symlinks=0
  if [ -w /proc/sys/fs/protected_symlinks ]; then
    mkdir -p "$ROOT/t21_sticky"; chmod 1777 "$ROOT/t21_sticky"
    echo 0 > /proc/sys/fs/protected_symlinks
    sc="$(run_scan root phaseB_t21b)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-21 "protected_symlinks is 0" && s=PASS || n="scan missing protected_symlinks"
    as_user "$U_LOW" "ln -sf '$CANARY_ROOT' '$ROOT/t21_sticky/link'" 2>/dev/null || true
    out0="$(cat "$ROOT/t21_sticky/link" 2>/dev/null || true)"
    echo 1 > /proc/sys/fs/protected_symlinks
    out1="$(cat "$ROOT/t21_sticky/link" 2>/dev/null || true)"
    restore_val /proc/sys/fs/protected_symlinks
    if [ "$out0" = "$CANARY_ROOT_VAL" ] && [ "$out1" != "$CANARY_ROOT_VAL" ]; then
      i=PASS; n="0 followed, 1 blocked"
    else n="${n:+$n; }symlink follow at 0='$out0' at 1='$out1'"; fi
    record_result T-21 "T-21b protected_symlinks" "$s" "$i" "$n"
  else
    record_result T-21 "T-21b protected_symlinks" "SKIP" "SKIP" "sysctl not writable"
  fi

  # T-21c: fs.suid_dumpable=1
  if [ -w /proc/sys/fs/suid_dumpable ]; then
    echo 1 > /proc/sys/fs/suid_dumpable
    sc="$(run_scan root phaseB_t21c)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-21 "suid_dumpable is 1" && s=PASS || n="scan missing suid_dumpable=1"
    [ "$(cat /proc/sys/fs/suid_dumpable 2>/dev/null)" = "1" ] && i=PASS || n="${n:+$n; }live value not 1"
    restore_val /proc/sys/fs/suid_dumpable
    record_result T-21 "T-21c suid_dumpable=1" "$s" "$i" "$n"
  else
    record_result T-21 "T-21c suid_dumpable=1" "SKIP" "SKIP" "sysctl not writable"
  fi

  # T-21d: kernel.randomize_va_space=0 (ASLR)
  if [ -w /proc/sys/kernel/randomize_va_space ]; then
    echo 0 > /proc/sys/kernel/randomize_va_space
    sc="$(run_scan root phaseB_t21d)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-21 "randomize_va_space is 0" && s=PASS || n="scan missing ASLR=0"
    a1="$(as_user "$U_LOW" "awk '/\[stack\]/{print \$1}' /proc/self/maps" 2>/dev/null || echo 1)"
    a2="$(as_user "$U_LOW" "awk '/\[stack\]/{print \$1}' /proc/self/maps" 2>/dev/null || echo 2)"
    echo 2 > /proc/sys/kernel/randomize_va_space
    b1="$(as_user "$U_LOW" "awk '/\[stack\]/{print \$1}' /proc/self/maps" 2>/dev/null || echo 3)"
    b2="$(as_user "$U_LOW" "awk '/\[stack\]/{print \$1}' /proc/self/maps" 2>/dev/null || echo 4)"
    restore_val /proc/sys/kernel/randomize_va_space
    if [ "$a1" = "$a2" ] && [ "$b1" != "$b2" ]; then
      i=PASS; n="ASLR=0 fixed stack ($a1); ASLR=2 varied"
    elif [ "$a1" = "$a2" ]; then
      i=PASS; n="ASLR=0 fixed stack ($a1)"
    else n="${n:+$n; }stack varied even at ASLR=0 ($a1 vs $a2)"; fi
    record_result T-21 "T-21d ASLR disabled" "$s" "$i" "$n"
  else
    record_result T-21 "T-21d ASLR disabled" "SKIP" "SKIP" "sysctl not writable"
  fi

  # T-21e: UMASK 000 in /etc/login.defs
  if [ -f /etc/login.defs ]; then
    if grep -qE '^[[:space:]]*UMASK[[:space:]]' /etc/login.defs; then
      sed -i 's/^[[:space:]]*UMASK[[:space:]].*/UMASK 000/' /etc/login.defs
    else
      printf '\nUMASK 000\n' >> /etc/login.defs
    fi
    sc="$(run_scan root phaseB_t21e)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-21 "UMASK 000" && s=PASS || n="scan missing UMASK 000"
    rm -f "$MARKERS/t21_umask"
    su - "$U_LOW" -c "touch '$MARKERS/t21_umask'" >/dev/null 2>&1 || true
    um_mode="$(stat -c '%a' "$MARKERS/t21_umask" 2>/dev/null || echo 000)"
    rm -f "$MARKERS/t21_umask"
    if [ "$um_mode" = "666" ]; then
      i=PASS; n="created file mode 666"
    else
      n="${n:+$n; }created file mode $um_mode (likely overridden by /etc/profile or pam_umask)"
    fi
    restore_file /etc/login.defs login_defs
    record_result T-21 "T-21e login.defs UMASK 000" "$s" "$i" "$n"
  else
    record_result T-21 "T-21e login.defs UMASK 000" "SKIP" "SKIP" "/etc/login.defs absent"
  fi

  # T-21f: MAC (SELinux permissive if currently enforcing; else verify agreement)
  if command -v getenforce >/dev/null && [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
    setenforce 0 2>/dev/null || true
    sc="$(run_scan root phaseB_t21f)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-21 "SELinux.*permissive|neither" && s=PASS || n="scan missing SELinux permissive"
    [ "$(getenforce 2>/dev/null)" = "Permissive" ] && i=PASS || n="${n:+$n; }getenforce not Permissive"
    setenforce 1 2>/dev/null || true
    record_result T-21 "T-21f SELinux permissive" "$s" "$i" "$n"
  else
    sc="$(run_scan root phaseB_t21f)"
    if [ -r /sys/fs/selinux/enforce ] && [ "$(cat /sys/fs/selinux/enforce)" = "0" ]; then
      scan_has "$sc" T-21 "permissive" && record_result T-21 "T-21f MAC state" PASS PASS "SELinux permissive matches scan" || record_result T-21 "T-21f MAC state" FAIL PASS "SELinux permissive missed by scan"
    else
      record_result T-21 "T-21f MAC state" "SKIP" "SKIP" "SELinux not enforcing (AppArmor not stopped)"
    fi
  fi
fi

# --- T-23 SSH daemon configuration -------------------------------------------
if want T-23; then
  if [ -f /etc/ssh/sshd_config ] && command -v sshd >/dev/null; then
    has_inc=0
    grep -Eq '^[[:space:]]*Include[[:space:]].*sshd_config\.d' /etc/ssh/sshd_config && has_inc=1

    # T-23a: StrictModes no (never restarts live sshd)
    if [ "$has_inc" -eq 1 ]; then
      mkdir -p /etc/ssh/sshd_config.d
      printf 'StrictModes no\n' > /etc/ssh/sshd_config.d/00-stimp-t23.conf
      chmod 0644 /etc/ssh/sshd_config.d/00-stimp-t23.conf
    else
      printf 'StrictModes no\n%s\n' "$(cat /etc/ssh/sshd_config)" > /etc/ssh/sshd_config
    fi
    sc="$(run_scan root phaseB_t23a)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-23 "StrictModes no" && s=PASS || n="scan missing StrictModes no"
    if sshd -T 2>/dev/null | grep -qi '^strictmodes no$'; then
      i=PASS; n="sshd -T confirmed StrictModes no"
    else n="${n:+$n; }sshd -T did not show StrictModes no"; fi
    rm -f /etc/ssh/sshd_config.d/00-stimp-t23.conf
    restore_file /etc/ssh/sshd_config sshd_config
    record_result T-23 "T-23a StrictModes no" "$s" "$i" "$n"

    # T-23b: writable sshd config / drop-in (verify via sshd -t and sshd -T)
    printf '#!/bin/sh\necho\n' > "$ROOT/t23_authcmd.sh"
    chown root:root "$ROOT/t23_authcmd.sh"; chmod 0755 "$ROOT/t23_authcmd.sh"
    if [ "$has_inc" -eq 1 ]; then
      mkdir -p /etc/ssh/sshd_config.d; chmod 0755 /etc/ssh/sshd_config.d
      tgt="/etc/ssh/sshd_config.d/00-stimp-t23w.conf"
      printf '# stimp_t23b\n' > "$tgt"; chmod 0666 "$tgt"
    else
      tgt="/etc/ssh/sshd_config"
      chmod 0666 "$tgt"
    fi
    sc="$(run_scan root phaseB_t23b)"
    s=FAIL; i=FAIL; n=""
    scan_has "$sc" T-23 "${tgt}.*writable" && s=PASS || n="scan missing writable $tgt"
    as_user "$U_LOW" "printf '\nAuthorizedKeysCommand %s/t23_authcmd.sh\nAuthorizedKeysCommandUser root\n' '$ROOT' >> '$tgt'" 2>/dev/null || true
    if sshd -t 2>/dev/null && sshd -T 2>/dev/null | grep -qi "authorizedkeyscommand $ROOT/t23_authcmd.sh"; then
      i=PASS; n="sshd -t valid & -T shows injected AuthorizedKeysCommand"
    else n="${n:+$n; }sshd -t/-T did not accept injected AuthorizedKeysCommand"; fi
    rm -f /etc/ssh/sshd_config.d/00-stimp-t23w.conf
    restore_file /etc/ssh/sshd_config sshd_config
    restore_mode /etc/ssh/sshd_config
    [ -d /etc/ssh/sshd_config.d ] && restore_mode /etc/ssh/sshd_config.d
    record_result T-23 "T-23b writable sshd cfg" "$s" "$i" "$n"
  else
    record_result T-23 "T-23a/b sshd_config" "SKIP" "SKIP" "sshd or /etc/ssh/sshd_config absent"
  fi
fi

# =============================================================================
# Summary Matrix
# =============================================================================
hd "IMPACT VERIFICATION MATRIX"
printf '%-5s  %-26s  %-6s  %-6s  %s\n' "ID" "CASE" "SCAN" "IMPACT" "NOTE"
printf '%-5s  %-26s  %-6s  %-6s  %s\n' "-----" "--------------------------" "------" "------" "----"

s_pass=0; s_fail=0; s_skip=0
i_pass=0; i_fail=0; i_skip=0
mismatches=0

for idx in "${!RES_IDS[@]}"; do
  rid="${RES_IDS[$idx]}"
  rcase="${RES_CASES[$idx]}"
  rs="${RES_SCANS[$idx]}"
  ri="${RES_IMPACTS[$idx]}"
  rn="${RES_NOTES[$idx]}"
  printf '%-5s  %-26s  %-6s  %-6s  %s\n' "$rid" "$rcase" "$rs" "$ri" "$rn"
  case "$rs" in PASS) s_pass=$((s_pass+1));; FAIL) s_fail=$((s_fail+1));; *) s_skip=$((s_skip+1));; esac
  case "$ri" in PASS) i_pass=$((i_pass+1));; FAIL) i_fail=$((i_fail+1));; *) i_skip=$((i_skip+1));; esac
  [ "$rs" = "PASS" ] && [ "$ri" = "FAIL" ] && mismatches=$((mismatches+1))
done

echo
printf 'SCAN totals:   PASS=%d  FAIL=%d  SKIP=%d\n' "$s_pass" "$s_fail" "$s_skip"
printf 'IMPACT totals: PASS=%d  FAIL=%d  SKIP=%d\n' "$i_pass" "$i_fail" "$i_skip"
if [ "$mismatches" -gt 0 ]; then
  echo
  printf 'IMPACT MISMATCHES (SCAN=PASS, IMPACT=FAIL): %d\n' "$mismatches"
  for idx in "${!RES_IDS[@]}"; do
    if [ "${RES_SCANS[$idx]}" = "PASS" ] && [ "${RES_IMPACTS[$idx]}" = "FAIL" ]; then
      printf '  - %s %s: %s\n' "${RES_IDS[$idx]}" "${RES_CASES[$idx]}" "${RES_NOTES[$idx]}"
    fi
  done
fi

# --- Revert ------------------------------------------------------------------
if [ "$NO_REVERT" -eq 0 ] && [ -x "$REVERT_SCRIPT" ]; then
  hd "AUTO-REVERT"
  "$REVERT_SCRIPT" || say "WARNING: revert reported drift"
elif [ "$NO_REVERT" -eq 0 ]; then
  say "NOTE: $REVERT_SCRIPT not executable; run bash $REVERT_SCRIPT manually."
else
  say "NOTE: --no-revert given; state remains in $ROOT. Run sudo ./impacttest-revert.sh when done."
fi

if [ "$s_fail" -eq 0 ] && [ "$i_fail" -eq 0 ]; then
  say "RESULT: ALL EXECUTED CHECKS PASSED"
  exit 0
else
  say "RESULT: FAILURES OR IMPACT MISMATCHES DETECTED"
  exit 1
fi
