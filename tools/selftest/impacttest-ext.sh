#!/usr/bin/env bash
#
# impacttest-ext.sh — Extended end-to-end validation harness for the Linumerator
# checks and edge cases that impacttest.sh does NOT cover:
#   T-08  writable DT_RPATH/DT_RUNPATH dirs of a systemd ExecStart ELF binary
#   T-12  container-runtime edges: runtimes, socket-owner rule, docker-group
#         gating, privileged-vs-confined container escape, bind-mounted socket
#   T-24  writable SysV init scripts, inetd/xinetd config, and server binaries
#   T-25  writable/replaceable programs of RUNNING processes (exe + interp script)
#   T-26  session sockets (tmux server-access ACL)
#   T-27  database trust (pg_hba trust, redis no-requirepass, mysql skip-grant)
#
# For each check and its distinct sub-vectors it:
#   1. Plants the real misconfiguration (plus negative controls)
#   2. Runs the scanner and verifies the check output section (SCAN)
#   3. Executes a benign, non-destructive OS-level verification as the stated
#      actor to prove whether the stated impact really happens (IMPACT)
#   4. Reports a matrix highlighting any SCAN=PASS / IMPACT=FAIL mismatches
#   5. Reverts everything it planted (unless --no-revert), to ZERO drift
#
# THROWAWAY LINUX VM ONLY.
# Modifies real system files, permissions, accounts, services, and containers.
# Never run on a workstation, production host, or WSL.
#
# Usage:
#   sudo ./impacttest-ext.sh [/path/to/linumerator] [--only T-12,T-25,...] [--no-wait] [--no-revert]
#
# Exit status:
#   0  all executed SCAN and IMPACT checks passed (SKIPs allowed)
#   1  one or more SCAN or IMPACT failures (including impact mismatches)
#   2  usage / environment guard failure
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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
      sed -n '2,30p' "$0"; exit 0 ;;
    -*)
      echo "error: unknown option: $1"; exit 2 ;;
    *)
      BIN="$1"; shift ;;
  esac
done

ROOT=/opt/st_impact_ext
ORIG="$ROOT/.orig"
LOGDIR="$ROOT/logs"
MARKERS="$ROOT/markers"
BUILDDIR="$ROOT/build"
CANARY_ROOT="$ROOT/canary_root"
CANARY_VIC="$ROOT/canary_vic"

U_LOW=sext_low
U_VIC=sext_vic
U_MEM=sext_mem

ALL_CHECKS="T-08,T-12,T-24,T-25,T-26,T-27"

say() { printf '%s\n' "$*"; }
hd()  { printf '\n==== %s ====\n' "$*"; }

# --- Guard rails -------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || { say "must run as root"; exit 2; }
[ -x "$BIN" ]        || { say "scanner not found/executable: $BIN"; exit 2; }
[ -e "$ROOT/.state" ] && { say "already planted ($ROOT/.state exists). Re-run with --no-revert cleared, or remove $ROOT after reverting."; exit 2; }
if grep -qi microsoft /proc/version 2>/dev/null; then
  say "refusing to run on WSL; use a disposable Linux VM"
  exit 2
fi

if [ -f /etc/debian_version ]; then DEB=1; ADMG=sudo; else DEB=0; ADMG=wheel; fi
if [ -d /run/systemd/system ]; then HAS_SYSTEMD=1; else HAS_SYSTEMD=0; fi
BASH_BIN="$(command -v bash || echo /bin/bash)"
ID_BIN="$(command -v id || echo /usr/bin/id)"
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
  printf '  [%-4s] %-30s SCAN=%-4s IMPACT=%-4s %s\n' "$1" "$2" "$3" "$4" "$5"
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
  # `--` so a pattern that begins with '-' (e.g. "-> sext_vic") is not parsed as a grep flag (H-08).
  check_section "$file" "$id" | grep -qiE -- "$pat"
}

scan_lacks() {
  local file="$1" id="$2" pat="$3"
  ! check_section "$file" "$id" | grep -qiE -- "$pat"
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

# Build a raw-syscall constructor .so that records euid into a marker file.
build_marker_so() {
  local out_so="$1" marker_path="$2" soname="${3:-}" require_root="${4:-0}" as_usr="${5:-root}"
  local src="${out_so}.c"
  cat > "$src" <<EOF
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
__attribute__((constructor))
static void sext_mark(void) {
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

# Back up the account databases and their '-' backups BEFORE useradd/userdel touch
# them, so revert can restore them byte-for-byte (D-04; mirrors impacttest.sh CHANGE-12).
for f in passwd group shadow gshadow subuid subgid; do
  backup_file "/etc/$f" "etc_${f}"
  backup_file "/etc/${f}-" "etc_${f}_dash"
done

# --- Drift baseline / post-revert check (D-04) -------------------------------
# Every system file this harness mutates, so the post-revert DRIFT CHECK can prove
# zero drift. Account DBs and their '-' copies, plus the config files sections
# create/restore in place.
DRIFT_FILES="/etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/subuid /etc/subgid \
/etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- /etc/subuid- /etc/subgid- \
/etc/xinetd.conf /etc/inetd.conf /etc/redis/redis.conf /etc/my.cnf /etc/my.cnf.d/stext_t27.cnf"
record_drift_baseline() {
  : > "$ORIG/drift_baseline"
  local p
  for p in $DRIFT_FILES; do
    if [ -e "$p" ]; then
      printf '%s %s\n' "$p" "$(md5sum "$p" 2>/dev/null | awk '{print $1}')" >> "$ORIG/drift_baseline"
    else
      printf '%s ABSENT\n' "$p" >> "$ORIG/drift_baseline"
    fi
  done
}
drift_check() {
  [ -f "$ORIG/drift_baseline" ] || return 0
  local drift=0 total=0 p want have
  while read -r p want; do
    [ -n "$p" ] || continue
    total=$((total+1))
    if [ -e "$p" ]; then have="$(md5sum "$p" 2>/dev/null | awk '{print $1}')"; else have="ABSENT"; fi
    if [ "$have" != "$want" ]; then
      drift=$((drift+1))
      say "  DRIFT: $p  baseline=$want  now=$have"
    fi
  done < "$ORIG/drift_baseline"
  if [ "$drift" -eq 0 ]; then
    say "DRIFT CHECK: zero drift across $total tracked system files"
  else
    say "DRIFT CHECK: $drift of $total tracked system files drifted from baseline after revert"
  fi
}
record_drift_baseline

for u in "$U_LOW" "$U_VIC" "$U_MEM"; do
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
say "Available tools: gcc=$(command -v gcc >/dev/null && echo yes || echo no) readelf=$(command -v readelf >/dev/null && echo yes || echo no) patchelf=$(command -v patchelf >/dev/null && echo yes || echo no) docker=$(command -v docker >/dev/null && echo yes || echo no) podman=$(command -v podman >/dev/null && echo yes || echo no) tmux=$(command -v tmux >/dev/null && echo yes || echo no) unshare=$(command -v unshare >/dev/null && echo yes || echo no)"

# =============================================================================
# PHASE 1 — PLANT all scenarios
# =============================================================================
hd "PHASE 1 — Plant scenarios"

# ==== PLANT T-08 ====
if want T-08; then
  T08X_READY=0
  T08X_C1=0
  T08X_C2=0; T08X_C2_NOTE=""
  T08X_C3=0
  T08X_C4=0
  T08X_CFG=""

  if command -v gcc >/dev/null && command -v readelf >/dev/null; then
    T08X_READY=1
    [ "$HAS_SYSTEMD" -eq 0 ] && T08X_CFG="config-only (systemd not PID 1; unit parsed from file)"

    # x1 dirs: writable RUNPATH loader dir holding a REAL libstext08.so that agentd
    # NEEDs, so ld.so genuinely loads from it (H-04). x3 gets its OWN target-origin
    # lib dir so it never collides with x1 under probe.Dedupe (Path+Evidence) (H-10).
    mkdir -p "$ROOT/t08/src" "$ROOT/t08/bin" "$ROOT/t08/lib" "$ROOT/t08/safelib" \
             "$ROOT/t08/sym/real" "$ROOT/t08/sym/lib"
    chmod 0755 "$ROOT/t08" "$ROOT/t08/src" "$ROOT/t08/bin" "$ROOT/t08/sym" "$ROOT/t08/sym/real"
    chmod 0777 "$ROOT/t08/lib" "$ROOT/t08/sym/lib"
    chown root:root "$ROOT/t08/safelib"; chmod 0755 "$ROOT/t08/safelib"
    printf 'int main(void){return 0;}\n'          > "$ROOT/t08/src/agentd.c"
    printf 'int stext08_sym(void){return 42;}\n'  > "$ROOT/t08/src/dummy.c"
    chown root:root "$ROOT/t08/src/agentd.c" "$ROOT/t08/src/dummy.c"

    # --- x1: agentd NEEDs libstext08.so, resolved through a writable RUNPATH dir.
    #     --no-as-needed keeps the NEEDED entry even though main never calls it, so
    #     a constructor-only replacement .so loads and runs (H-04). A real NEEDED
    #     also keeps it reportable after the S-05 zero-NEEDED suppression fix.
    gcc -shared -fPIC -Wl,-soname,libstext08.so -o "$ROOT/t08/lib/libstext08.so" "$ROOT/t08/src/dummy.c" 2>/dev/null || true
    gcc -Wl,--no-as-needed,--enable-new-dtags,-rpath,'$ORIGIN/../lib' \
        -L "$ROOT/t08/lib" -lstext08 -o "$ROOT/t08/bin/agentd" "$ROOT/t08/src/agentd.c" 2>/dev/null || true
    if [ -f "$ROOT/t08/bin/agentd" ] \
       && readelf -d "$ROOT/t08/bin/agentd" 2>/dev/null | grep -qE '\((RPATH|RUNPATH)\)' \
       && readelf -d "$ROOT/t08/bin/agentd" 2>/dev/null | grep -q 'libstext08\.so'; then
      chown root:root "$ROOT/t08/bin/agentd"; chmod 0755 "$ROOT/t08/bin/agentd"
      cat > /etc/systemd/system/stext_t08.service <<EOF
[Unit]
Description=linumerator ext impact test T-08 writable RUNPATH dir
[Service]
Type=oneshot
ExecStart=$ROOT/t08/bin/agentd
EOF
      chmod 0644 /etc/systemd/system/stext_t08.service
      T08X_C1=1
    fi

    # --- x4: NEGATIVE safe 0755 root:root RUNPATH dir (must stay quiet) --------
    gcc -Wl,--enable-new-dtags,-rpath,'$ORIGIN/../safelib' -o "$ROOT/t08/bin/agentd_safe" "$ROOT/t08/src/agentd.c" 2>/dev/null || true
    if [ -f "$ROOT/t08/bin/agentd_safe" ] && readelf -d "$ROOT/t08/bin/agentd_safe" 2>/dev/null | grep -qE '\((RPATH|RUNPATH)\)'; then
      chown root:root "$ROOT/t08/bin/agentd_safe"; chmod 0755 "$ROOT/t08/bin/agentd_safe"
      cat > /etc/systemd/system/stext_t08_safe.service <<EOF
[Unit]
Description=linumerator ext impact test T-08 safe RUNPATH dir (negative)
[Service]
Type=oneshot
ExecStart=$ROOT/t08/bin/agentd_safe
EOF
      chmod 0644 /etc/systemd/system/stext_t08_safe.service
      T08X_C4=1
    fi

    # --- x3: $ORIGIN resolved from a symlink's REAL target, own lib dir (H-10) --
    gcc -shared -fPIC -Wl,-soname,libstext08.so -o "$ROOT/t08/sym/lib/libstext08.so" "$ROOT/t08/src/dummy.c" 2>/dev/null || true
    gcc -Wl,--no-as-needed,--enable-new-dtags,-rpath,'$ORIGIN/../lib' \
        -L "$ROOT/t08/sym/lib" -lstext08 -o "$ROOT/t08/sym/real/agentd" "$ROOT/t08/src/agentd.c" 2>/dev/null || true
    if [ -f "$ROOT/t08/sym/real/agentd" ] \
       && readelf -d "$ROOT/t08/sym/real/agentd" 2>/dev/null | grep -qE '\((RPATH|RUNPATH)\)' \
       && readelf -d "$ROOT/t08/sym/real/agentd" 2>/dev/null | grep -q 'libstext08\.so'; then
      chown root:root "$ROOT/t08/sym/real/agentd"; chmod 0755 "$ROOT/t08/sym/real/agentd"
      ln -sf "$ROOT/t08/sym/real/agentd" /usr/local/bin/stext_t08agentd
      cat > /etc/systemd/system/stext_t08_sym.service <<EOF
[Unit]
Description=linumerator ext impact test T-08 symlink \$ORIGIN real path
[Service]
Type=oneshot
ExecStart=/usr/local/bin/stext_t08agentd
EOF
      chmod 0644 /etc/systemd/system/stext_t08_sym.service
      T08X_C3=1
    fi

    # --- x2: NEGATIVE binary carrying BOTH DT_RPATH(->rp_evil 0777) and
    #     DT_RUNPATH(->rp_safe 0755). ld.so uses DT_RUNPATH only, so the scanner
    #     must name only the 0755 rp_safe (quiet) and suppress the 0777 rp_evil.
    #     Produced without patchelf by a tiny gcc helper that splits one
    #     colon-joined DT_RPATH into DT_RPATH + a DT_RUNPATH repurposed from the
    #     harmless DT_DEBUG entry (H-04). readelf confirms both tags before use.
    mkdir -p "$ROOT/t08/rp_evil" "$ROOT/t08/rp_safe"
    chmod 0777 "$ROOT/t08/rp_evil"
    chown root:root "$ROOT/t08/rp_safe"; chmod 0755 "$ROOT/t08/rp_safe"
    cat > "$BUILDDIR/elfdualtag.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
/* Split a single colon-joined DT_RPATH "EVIL:SAFE" into DT_RPATH=EVIL plus a
   DT_RUNPATH=SAFE by repurposing the harmless DT_DEBUG entry. ELF64 LE only. */
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  FILE *f = fopen(argv[1], "r+b"); if (!f) return 2;
  fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
  unsigned char *b = malloc(sz); if (!b || fread(b, 1, sz, f) != (size_t)sz) return 2;
  if (memcmp(b, "\x7f""ELF", 4) != 0 || b[4] != 2 || b[5] != 1) return 3; /* ELF64 LE */
  uint64_t shoff = *(uint64_t*)(b + 0x28);
  uint16_t shentsize = *(uint16_t*)(b + 0x3a);
  uint16_t shnum = *(uint16_t*)(b + 0x3c);
  uint64_t dynoff = 0, dynsize = 0, dynstr = 0; uint32_t dynlink = 0;
  for (int i = 0; i < shnum; i++) {
    unsigned char *sh = b + shoff + (uint64_t)i * shentsize;
    if (*(uint32_t*)(sh + 4) == 6) { dynoff = *(uint64_t*)(sh + 0x18); dynsize = *(uint64_t*)(sh + 0x20); dynlink = *(uint32_t*)(sh + 0x28); }
  }
  if (!dynoff) return 4;
  dynstr = *(uint64_t*)(b + shoff + (uint64_t)dynlink * shentsize + 0x18);
  uint64_t rpathoff = 0; long dbg = -1;
  for (uint64_t o = 0; o + 16 <= dynsize; o += 16) {
    int64_t tag = *(int64_t*)(b + dynoff + o);
    uint64_t val = *(uint64_t*)(b + dynoff + o + 8);
    if (tag == 15) rpathoff = val;      /* DT_RPATH  */
    if (tag == 21) dbg = dynoff + o;    /* DT_DEBUG  */
    if (tag == 0) break;
  }
  if (dbg < 0) return 5;
  char *s = (char*)(b + dynstr + rpathoff);
  char *colon = strchr(s, ':'); if (!colon) return 6;
  uint64_t safeoff = rpathoff + (colon - s) + 1;
  *colon = 0;                           /* truncate RPATH string at the colon */
  *(int64_t*)(b + dbg) = 29;            /* DT_RUNPATH */
  *(uint64_t*)(b + dbg + 8) = safeoff;
  fseek(f, 0, SEEK_SET); fwrite(b, 1, sz, f); fclose(f); return 0;
}
EOF
    if gcc -O2 -o "$BUILDDIR/elfdualtag" "$BUILDDIR/elfdualtag.c" 2>/dev/null; then
      gcc -Wl,--disable-new-dtags,-rpath,'$ORIGIN/../rp_evil:$ORIGIN/../rp_safe' -o "$ROOT/t08/bin/agentd_both" "$ROOT/t08/src/agentd.c" 2>/dev/null || true
      if [ -f "$ROOT/t08/bin/agentd_both" ] && "$BUILDDIR/elfdualtag" "$ROOT/t08/bin/agentd_both" 2>/dev/null \
         && readelf -d "$ROOT/t08/bin/agentd_both" 2>/dev/null | grep -E '\(RPATH\)'   | grep -q 'rp_evil' \
         && readelf -d "$ROOT/t08/bin/agentd_both" 2>/dev/null | grep -E '\(RUNPATH\)' | grep -q 'rp_safe'; then
        chown root:root "$ROOT/t08/bin/agentd_both"; chmod 0755 "$ROOT/t08/bin/agentd_both"
        cat > /etc/systemd/system/stext_t08_both.service <<EOF
[Unit]
Description=linumerator ext impact test T-08 RPATH+RUNPATH precedence (negative)
[Service]
Type=oneshot
ExecStart=$ROOT/t08/bin/agentd_both
EOF
        chmod 0644 /etc/systemd/system/stext_t08_both.service
        T08X_C2=1
      else
        rm -f "$ROOT/t08/bin/agentd_both"
        T08X_C2_NOTE="gcc helper could not emit distinct DT_RPATH+DT_RUNPATH tags"
      fi
    else
      T08X_C2_NOTE="gcc helper build failed; cannot emit both tags"
    fi

    [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload 2>/dev/null || true
  fi
fi
# ==== PLANT T-12 ====
if want T-12; then
  # Runtime detection (re-derived in each phase; SKIP whatever is absent).
  T12_DOCKER=""; command -v docker >/dev/null 2>&1 && T12_DOCKER="$(command -v docker)"
  T12_PODMAN=""; command -v podman >/dev/null 2>&1 && T12_PODMAN="$(command -v podman)"
  T12_DOCKER_SOCK=""
  for sp in /var/run/docker.sock /run/docker.sock; do
    if [ -S "$sp" ]; then T12_DOCKER_SOCK="$sp"; break; fi
  done

  # --- Case 1/2: docker group membership gating decision ----------------------
  # reach = live group-writable rootful socket (member will be reported)
  # neg   = docker installed, no socket, not enabled (member must NOT be reported)
  T12_DGMODE=skip
  if [ -n "$T12_DOCKER" ] && [ -n "$T12_DOCKER_SOCK" ]; then
    dsock_grp="$(stat -c '%G' "$T12_DOCKER_SOCK" 2>/dev/null || echo '?')"
    dsock_mode="$(stat -c '%a' "$T12_DOCKER_SOCK" 2>/dev/null || echo 0)"
    dsock_gd="${dsock_mode: -2:1}"
    case "$dsock_gd" in ''|*[!0-7]*) dsock_gd=0 ;; esac
    if getent group docker >/dev/null 2>&1 && [ "$dsock_grp" = "docker" ] && [ $(( dsock_gd & 2 )) -ne 0 ]; then
      T12_DGMODE=reach
    fi
  elif [ -n "$T12_DOCKER" ]; then
    # A sound negative requires the daemon NOT be enabled to auto-start
    # (dockerGroupReachesDaemon=false); otherwise membership legitimately reaches it.
    t12_en=0
    for up in /etc/systemd/system/sockets.target.wants/docker.socket \
              /etc/systemd/system/multi-user.target.wants/docker.service; do
      { [ -e "$up" ] || [ -L "$up" ]; } && t12_en=1
    done
    for rc in /etc/rc2.d /etc/rc3.d /etc/rc4.d /etc/rc5.d; do
      ls "$rc"/S*docker >/dev/null 2>&1 && t12_en=1
    done
    [ "$t12_en" -eq 0 ] && T12_DGMODE=neg
  fi
  printf '%s\n' "$T12_DGMODE" > "$ROOT/stext_t12_dgmode"

  if [ "$T12_DGMODE" = reach ] || [ "$T12_DGMODE" = neg ]; then
    if ! getent group docker >/dev/null 2>&1; then
      groupadd docker >/dev/null 2>&1 && : > "$ROOT/stext_t12_made_docker_group"
    fi
    if id -nG "$U_MEM" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
      echo preexisting > "$ROOT/stext_t12_dgroup_member"
    elif gpasswd -a "$U_MEM" docker >/dev/null 2>&1; then
      echo added > "$ROOT/stext_t12_dgroup_member"
    else
      echo failed > "$ROOT/stext_t12_dgroup_member"
    fi
  fi

  # --- Pull busybox for container cases (only if a runtime is up & net allows) -
  if [ -n "$T12_DOCKER" ] && docker info >/dev/null 2>&1; then
    if ! docker image inspect busybox >/dev/null 2>&1; then
      docker pull busybox >/dev/null 2>&1 && : > "$ROOT/stext_t12_docker_pulled"
    fi
  fi
  if [ -n "$T12_PODMAN" ]; then
    if ! podman image inspect docker.io/library/busybox >/dev/null 2>&1; then
      podman pull docker.io/library/busybox >/dev/null 2>&1 && : > "$ROOT/stext_t12_podman_pulled"
    fi
  fi

  # --- Case 3 prep: record the real docker.sock path only. The chmod 0666 is
  # isolated to Case 3 itself (save -> chmod -> rescan -> prove -> restore
  # immediately), so Phase 2, Case 1 and Case 5 all see the STOCK 0660 socket and
  # S-03 is not masked (H-01).
  if [ -n "$T12_DOCKER_SOCK" ]; then
    T12_SOCK_REAL="$(readlink -f "$T12_DOCKER_SOCK" 2>/dev/null || echo "$T12_DOCKER_SOCK")"
    printf '%s\n' "$T12_SOCK_REAL" > "$ROOT/stext_t12_wsock"
  fi

  # --- Case 7 prep (H-07): a non-root-OWNED rootful runtime socket -> HIGH gaining the
  # OWNER, not root (docker.go socket-owner rule). The live docker.sock/podman.sock
  # belong to real daemons, so plant a Unix socket at the FIRST rootful socket path
  # whose parent dir already exists (so root can bind) and where no file (live daemon)
  # is present, then chown it to $U_VIC. The rule keys on the socket inode's OWNER, not
  # the binding process, so root may bind and hand it to $U_VIC. SKIP if none is free.
  T12_OWNSOCK=""
  if command -v python3 >/dev/null 2>&1; then
    for cand in /run/cri-dockerd.sock /run/crio/crio.sock /run/containerd/containerd.sock; do
      d="$(dirname "$cand")"
      [ -d "$d" ] || continue
      [ -e "$cand" ] && continue
      setsid python3 -c "import socket,os,signal,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.bind('$cand'); s.listen(1)
os.chown('$cand', $VIC_UID, $VIC_UID); os.chmod('$cand', 0o666)
open('$MARKERS/t12_ownsock.pid','w').write(str(os.getpid()))
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
time.sleep(86400)" </dev/null >/dev/null 2>&1 &
      sleep 1
      if [ -S "$cand" ] && [ "$(stat -c '%U' "$cand" 2>/dev/null)" = "$U_VIC" ]; then
        T12_OWNSOCK="$cand"; printf '%s\n' "$cand" > "$ROOT/stext_t12_ownsock"
        break
      fi
      rm -f "$cand" 2>/dev/null || true
    done
  fi
fi

# ==== PLANT T-24 ====
if want T-24; then
  # Facility directories (create if absent; track for zero-drift removal).
  [ -d /etc/init.d ]   || { mkdir -p /etc/init.d;   : > "$ROOT/.t24_made_initd"; }
  [ -d /etc/xinetd.d ] || { mkdir -p /etc/xinetd.d; : > "$ROOT/.t24_made_xinetdd"; }
  mkdir -p "$ROOT/t24"; chmod 0755 "$ROOT/t24"

  # --- Case 1: writable /etc/init.d script, no native unit, no rc S-link -> CRITICAL "not at boot"
  cat > /etc/init.d/stext_t24svc <<'EOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          stext_t24svc
# Required-Start:    $local_fs
# Required-Stop:     $local_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: linumerator impact test T-24 svc (no native unit)
### END INIT INFO
case "$1" in
  start) : stext_t24svc start ;;
  stop)  : stext_t24svc stop ;;
esac
exit 0
EOF
  chown root:root /etc/init.d/stext_t24svc; chmod 0777 /etc/init.d/stext_t24svc

  # --- Case 2: NEGATIVE — init.d script shadowed by a NATIVE unit -> LOW (systemd only)
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    cat > /etc/init.d/stext_t24nat <<'EOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          stext_t24nat
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: linumerator impact test T-24 (shadowed by native unit)
### END INIT INFO
exit 0
EOF
    chown root:root /etc/init.d/stext_t24nat; chmod 0777 /etc/init.d/stext_t24nat
    cat > /etc/systemd/system/stext_t24nat.service <<'EOF'
[Unit]
Description=linumerator impact test T-24 native unit (shadows /etc/init.d/stext_t24nat)
[Service]
Type=oneshot
ExecStart=/bin/true
EOF
    chmod 0644 /etc/systemd/system/stext_t24nat.service
  fi

  # --- Case 3: writable (0666) xinetd config, user = root -> reported
  cat > /etc/xinetd.d/stext_t24x <<'EOF'
service stext_t24x
{
    socket_type = stream
    protocol    = tcp
    wait        = no
    user        = root
    server      = /bin/true
}
EOF
  chown root:root /etc/xinetd.d/stext_t24x; chmod 0666 /etc/xinetd.d/stext_t24x

  # --- Case 4: 0644 config but 0777 server binary behind "server =" -> server path reported
  cat > "$ROOT/t24/handler.sh" <<'EOF'
#!/bin/sh
: stext_t24 handler
EOF
  chown root:root "$ROOT/t24/handler.sh"; chmod 0777 "$ROOT/t24/handler.sh"
  cat > /etc/xinetd.d/stext_t24srv <<EOF
service stext_t24srv
{
    socket_type = stream
    protocol    = tcp
    wait        = no
    user        = root
    server      = $ROOT/t24/handler.sh
}
EOF
  chown root:root /etc/xinetd.d/stext_t24srv; chmod 0644 /etc/xinetd.d/stext_t24srv

  # --- Case 5: NEGATIVE — numeric user = VIC_UID whose server binary is owned by the victim -> quiet
  cat > "$ROOT/t24/vichandler.sh" <<'EOF'
#!/bin/sh
: stext_t24 victim-owned handler
EOF
  chown "$U_VIC:$U_VIC" "$ROOT/t24/vichandler.sh"; chmod 0755 "$ROOT/t24/vichandler.sh"
  cat > /etc/xinetd.d/stext_t24num <<EOF
service stext_t24num
{
    socket_type = stream
    protocol    = tcp
    wait        = no
    user        = $VIC_UID
    server      = $ROOT/t24/vichandler.sh
}
EOF
  chown root:root /etc/xinetd.d/stext_t24num; chmod 0644 /etc/xinetd.d/stext_t24num

  # --- Case 6: NEGATIVE — service switched off via xinetd.conf defaults { disabled } with a 0777 server -> quiet
  cat > "$ROOT/t24/offhandler.sh" <<'EOF'
#!/bin/sh
: stext_t24 off handler
EOF
  chown root:root "$ROOT/t24/offhandler.sh"; chmod 0777 "$ROOT/t24/offhandler.sh"
  cat > /etc/xinetd.d/stext_t24off <<EOF
service stext_t24off
{
    socket_type = stream
    protocol    = tcp
    wait        = no
    user        = root
    server      = $ROOT/t24/offhandler.sh
}
EOF
  chown root:root /etc/xinetd.d/stext_t24off; chmod 0644 /etc/xinetd.d/stext_t24off

  backup_file /etc/xinetd.conf t24_xinetd_conf
  # includedir MUST be a top-level directive (NOT inside defaults{}) or xinetd — and
  # the scanner (S-08 fix) — never reads /etc/xinetd.d, leaving T-24c/T-24d quiet (H-05).
  cat > /etc/xinetd.conf <<'EOF'
defaults
{
    disabled = stext_t24off
}
includedir /etc/xinetd.d
EOF
  chown root:root /etc/xinetd.conf; chmod 0644 /etc/xinetd.conf

  # --- Case 7: NEGATIVE — inetd.conf absolute argv[0] decoy (0777) is argv0, not the script -> quiet
  cat > "$ROOT/t24/real.py" <<'EOF'
import sys
EOF
  chown root:root "$ROOT/t24/real.py"; chmod 0644 "$ROOT/t24/real.py"
  printf '#!/bin/sh\n: stext_t24 argv0 decoy\n' > /opt/stext_decoy
  chown root:root /opt/stext_decoy; chmod 0777 /opt/stext_decoy
  backup_file /etc/inetd.conf t24_inetd_conf
  # Leading newline so the appended line can never fuse onto a last line that lacks a
  # trailing newline in a pre-existing /etc/inetd.conf (H-05).
  printf '\nstext_t24in stream tcp nowait root /usr/bin/python3 /opt/stext_decoy %s/t24/real.py\n' "$ROOT" >> /etc/inetd.conf
  # Case 8: NEGATIVE — interpreter server whose script arg is /dev/stdin must never be
  # reported as a writable script (S-01 guard).
  printf 'stext_t24stdin stream tcp nowait root /bin/sh sh /dev/stdin\n' >> /etc/inetd.conf
  chown root:root /etc/inetd.conf; chmod 0644 /etc/inetd.conf

  # SysV generators / xinetd config consumers pick up the planted scripts and units
  # only after a reload; refresh so the scanner sees a consistent generated view (H-05).
  [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload 2>/dev/null || true
fi
# ==== PLANT T-25 ====
if want T-25; then
  mkdir -p "$ROOT/t25"; chmod 0755 "$ROOT/t25"
  : > "$ROOT/t25_pids"

  # Shared launcher: record own PID (preserved across exec) then become the target.
  cat > "$ROOT/t25/launch.sh" <<'EOF'
#!/bin/sh
pidfile="$1"; shift
echo $$ > "$pidfile"
exec "$@"
EOF
  chmod 0755 "$ROOT/t25/launch.sh"

  T25_SLEEP="$(command -v sleep || echo /bin/sleep)"

  # Case 1: writable (0777) root-daemon BINARY (real ELF = copy of sleep) run by root.
  cp -L "$T25_SLEEP" "$ROOT/t25/agentd"
  chown root:root "$ROOT/t25/agentd"; chmod 0777 "$ROOT/t25/agentd"
  setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_1.pid" "$ROOT/t25/agentd" 86400 </dev/null >/dev/null 2>&1 &

  # Case 2: writable (0666) interpreter SCRIPT run by root via env-wrapped python3.
  if command -v python3 >/dev/null 2>&1; then
    printf '#!/usr/bin/env python3\nimport time\nwhile True:\n    time.sleep(3600)\n' > "$ROOT/t25/job.py"
    chown root:root "$ROOT/t25/job.py"; chmod 0666 "$ROOT/t25/job.py"
    setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_2.pid" env PYTHONUNBUFFERED=1 python3 -W ignore "$ROOT/t25/job.py" </dev/null >/dev/null 2>&1 &
  fi

  # Case 3: NEGATIVE — inline-code process (bash -c) with a writable decoy of the
  # same token name ("job.sh") in its cwd. Inline code must never be stat'd as a script.
  mkdir -p "$ROOT/t25/neg3"; chmod 0755 "$ROOT/t25/neg3"
  printf '#!/bin/sh\n: stext_t25 inline decoy\n' > "$ROOT/t25/neg3/job.sh"
  chown root:root "$ROOT/t25/neg3/job.sh"; chmod 0666 "$ROOT/t25/neg3/job.sh"
  ( cd "$ROOT/t25/neg3" && setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_3.pid" bash -c 'while :; do sleep 3600; done' job.sh </dev/null >/dev/null 2>&1 & )

  # Case 4: NEGATIVE — root process whose script lives under /tmp but runs in its OWN
  # mount namespace (PrivateTmp guard). Plant a writable host /tmp decoy; the in-ns
  # script is a different file. SKIP handled in VERIFY if unshare is unavailable.
  rm -f /tmp/stext_t25_ns.sh
  printf '#!/bin/sh\n: stext_t25 host tmp decoy\n' > /tmp/stext_t25_ns.sh
  chmod 0666 /tmp/stext_t25_ns.sh
  if command -v unshare >/dev/null 2>&1; then
    cat > "$ROOT/t25/ns_inner.sh" <<EOF
#!/bin/sh
# Make the whole tree private in this new mount namespace FIRST, so the tmpfs we
# put on /tmp can never propagate back to the host's /tmp (D-02). Bail if either
# step fails rather than run the payload in the host's real /tmp.
mount --make-rprivate / && mount -t tmpfs tmpfs /tmp || exit 1
printf '#!/bin/sh\necho \$\$ > "%s"\nwhile :; do sleep 3600; done\n' "$MARKERS/t25_4.pid" > /tmp/stext_t25_ns.sh
exec sh /tmp/stext_t25_ns.sh
EOF
    chmod 0755 "$ROOT/t25/ns_inner.sh"
    setsid unshare -m sh "$ROOT/t25/ns_inner.sh" </dev/null >/dev/null 2>&1 &
  fi

  # Case 5: NEGATIVE — a 0777 root binary started then unlinked => "(deleted)" exe, skipped.
  cp -L "$T25_SLEEP" "$ROOT/t25/stext_t25_deleted"
  chown root:root "$ROOT/t25/stext_t25_deleted"; chmod 0777 "$ROOT/t25/stext_t25_deleted"
  setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_5.pid" "$ROOT/t25/stext_t25_deleted" 86400 </dev/null >/dev/null 2>&1 &
  sleep 1
  rm -f "$ROOT/t25/stext_t25_deleted"

  # Case 6: non-root process (as $U_VIC) with a writable (0666) script => "-> $U_VIC" HIGH.
  printf '#!/bin/sh\nwhile :; do sleep 3600; done\n' > "$ROOT/t25/vicjob.sh"
  chown root:root "$ROOT/t25/vicjob.sh"; chmod 0666 "$ROOT/t25/vicjob.sh"
  as_user "$U_VIC" "setsid sh '$ROOT/t25/launch.sh' '$MARKERS/t25_6.pid' sh '$ROOT/t25/vicjob.sh' </dev/null >/dev/null 2>&1 &"

  # Case 7: replaceable (0755 root:root) binary in a 0777 NON-STICKY dir -> CRITICAL (H-07).
  mkdir -p "$ROOT/t25/repl7"; chmod 0777 "$ROOT/t25/repl7"
  cp -L "$T25_SLEEP" "$ROOT/t25/repl7/agentd7"
  chown root:root "$ROOT/t25/repl7/agentd7"; chmod 0755 "$ROOT/t25/repl7/agentd7"
  setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_7.pid" "$ROOT/t25/repl7/agentd7" 86400 </dev/null >/dev/null 2>&1 &

  # Case 8: NEGATIVE replaceable binary (0755 root:root) in a 1777 STICKY root-owned
  # dir -> quiet (only a non-root, non-victim owner could replace another's file) (H-07).
  mkdir -p "$ROOT/t25/sticky8"; chmod 1777 "$ROOT/t25/sticky8"
  cp -L "$T25_SLEEP" "$ROOT/t25/sticky8/agentd8"
  chown root:root "$ROOT/t25/sticky8/agentd8"; chmod 0755 "$ROOT/t25/sticky8/agentd8"
  setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_8.pid" "$ROOT/t25/sticky8/agentd8" 86400 </dev/null >/dev/null 2>&1 &

  # S-01 negative: a root bash reading its script from /dev/fd/3. The /dev/fd target
  # is never reported (target-path guard), in root or low-priv scans.
  printf '#!/bin/sh\nwhile :; do sleep 3600; done\n' > "$ROOT/t25/fd3_script.sh"
  chmod 0644 "$ROOT/t25/fd3_script.sh"
  cat > "$ROOT/t25/fd3_launch.sh" <<EOF
#!/bin/sh
echo \$\$ > "$MARKERS/t25_s01.pid"
exec 3< "$ROOT/t25/fd3_script.sh"
exec bash /dev/fd/3
EOF
  chmod 0755 "$ROOT/t25/fd3_launch.sh"
  setsid sh "$ROOT/t25/fd3_launch.sh" </dev/null >/dev/null 2>&1 &

  # S-02 negative: a root python3 with ATTACHED inline code (-c...) plus a 0666 data-file
  # argument. The trailing writable file is a data arg, never an interpreter script.
  if command -v python3 >/dev/null 2>&1; then
    printf 'stext_t25 data log line\n' > "$ROOT/t25/data.log"
    chown root:root "$ROOT/t25/data.log"; chmod 0666 "$ROOT/t25/data.log"
    setsid sh "$ROOT/t25/launch.sh" "$MARKERS/t25_s02.pid" python3 "-cimport time; time.sleep(86400)" "$ROOT/t25/data.log" </dev/null >/dev/null 2>&1 &
  fi

  # Let every helper write its pidfile, then record PIDs for revert.
  sleep 2
  for _pf in t25_1 t25_2 t25_3 t25_4 t25_5 t25_6 t25_7 t25_8 t25_s01 t25_s02; do
    [ -f "$MARKERS/$_pf.pid" ] && cat "$MARKERS/$_pf.pid" >> "$ROOT/t25_pids"
  done
fi

# ==== PLANT T-26 ====
if want T-26; then
  T26_DIR="$ROOT/t26"
  T26_TMUXDIR="$T26_DIR/tmux-0"
  T26_SOCK="$T26_TMUXDIR/default"
  T26_SOCK_NOACL="$T26_TMUXDIR/noacl"
  T26_SOCK_RO="$T26_TMUXDIR/roacl"
  T26_AGENT_DIR="$ROOT/t26_agent"
  T26_AGENT_SOCK=""
  T26_TMUX_VER=""
  T26_TMUX_GE33=0
  T26_TMUX_OK=0
  T26_NOACL_OK=0
  T26_RO_OK=0
  T26_AGENT_OK=0
  T26_SSH_AGENT_PID=""

  mkdir -p "$T26_DIR" "$T26_TMUXDIR"
  chmod 0777 "$T26_DIR" "$T26_TMUXDIR"

  if command -v tmux >/dev/null 2>&1; then
    T26_TMUX_VER="$(tmux -V 2>/dev/null || true)"
    if printf '%s' "$T26_TMUX_VER" | grep -q 'master'; then
      T26_TMUX_GE33=1
    else
      _vn="$(printf '%s' "$T26_TMUX_VER" | grep -oE '[0-9]+\.[0-9]+' | head -n1)"
      if [ -n "$_vn" ]; then
        _maj="${_vn%%.*}"; _min="${_vn##*.}"
        if [ "$_maj" -gt 3 ] || { [ "$_maj" -eq 3 ] && [ "$_min" -ge 3 ]; }; then
          T26_TMUX_GE33=1
        fi
      fi
    fi

    tmux -S "$T26_SOCK" new-session -d -s stext_t26 'sleep 600' 2>/dev/null || true
    sleep 1
    chmod 0777 "$T26_SOCK" 2>/dev/null || true
    if [ "$T26_TMUX_GE33" -eq 1 ]; then
      tmux -S "$T26_SOCK" server-access -aw "$U_LOW" 2>/dev/null || true
    fi
    if tmux -S "$T26_SOCK" list-sessions >/dev/null 2>&1; then
      T26_TMUX_OK=1
    fi

    if [ "$T26_TMUX_OK" -eq 1 ] && [ "$T26_TMUX_GE33" -eq 1 ]; then
      tmux -S "$T26_SOCK_NOACL" new-session -d -s stext_t26_noacl 'sleep 600' 2>/dev/null || true
      sleep 1
      chmod 0777 "$T26_SOCK_NOACL" 2>/dev/null || true
      if tmux -S "$T26_SOCK_NOACL" list-sessions >/dev/null 2>&1; then
        T26_NOACL_OK=1
      fi

      # T-26d fixture: a >=3.3 socket with a READ-ONLY (-r) grant to $U_LOW -> MEDIUM.
      tmux -S "$T26_SOCK_RO" new-session -d -s stext_t26_ro 'sleep 600' 2>/dev/null || true
      sleep 1
      chmod 0777 "$T26_SOCK_RO" 2>/dev/null || true
      tmux -S "$T26_SOCK_RO" server-access -a -r "$U_LOW" 2>/dev/null || true
      if tmux -S "$T26_SOCK_RO" list-sessions >/dev/null 2>&1; then
        T26_RO_OK=1
      fi
    fi
  fi

  if command -v ssh-agent >/dev/null 2>&1; then
    mkdir -p "$T26_AGENT_DIR"; chmod 0777 "$T26_AGENT_DIR"
    chown "$U_VIC:$U_VIC" "$T26_AGENT_DIR" 2>/dev/null || true
    T26_AGENT_SOCK="$T26_AGENT_DIR/stext_t26_agent.sock"
    _ao="$(as_user "$U_VIC" "ssh-agent -a '$T26_AGENT_SOCK'" 2>/dev/null || true)"
    T26_SSH_AGENT_PID="$(printf '%s' "$_ao" | sed -n 's/.*SSH_AGENT_PID=\([0-9][0-9]*\).*/\1/p' | head -n1)"
    if [ -S "$T26_AGENT_SOCK" ]; then
      chmod 0777 "$T26_AGENT_SOCK" 2>/dev/null || true
      T26_AGENT_OK=1
      [ -n "$T26_SSH_AGENT_PID" ] && printf '%s\n' "$T26_SSH_AGENT_PID" > "$ROOT/.t26_agent_pid"
    fi
  fi
fi
# ==== PLANT T-27 ====
if want T-27; then
  T27_PG_RUNNING=0
  T27_REDIS_RUNNING=0
  T27_MYSQL_RUNNING=0
  { pgrep -x postgres >/dev/null 2>&1 || pgrep -x postmaster >/dev/null 2>&1; } && T27_PG_RUNNING=1
  { pgrep -x redis-server >/dev/null 2>&1 || pgrep -x valkey-server >/dev/null 2>&1; } && T27_REDIS_RUNNING=1
  { pgrep -x mysqld >/dev/null 2>&1 || pgrep -x mariadbd >/dev/null 2>&1; } && T27_MYSQL_RUNNING=1

  [ -d /etc/postgresql ] || { mkdir -p /etc/postgresql; touch "$ROOT/.t27_made_pgdir"; }
  mkdir -p /etc/postgresql/stext_t27/main /etc/postgresql/stext_t27/neg
  cat > /etc/postgresql/stext_t27/main/pg_hba.conf <<'EOF'
# stext_t27 PostgreSQL fixture (reachable passwordless superuser trust)
host all all 127.0.0.1/32 trust
EOF
  chmod 0644 /etc/postgresql/stext_t27/main/pg_hba.conf

  cat > /etc/postgresql/stext_t27/neg/pg_hba.conf <<'EOF'
# stext_t27 PostgreSQL negative control (no trust method present)
local all all peer
host all all 127.0.0.1/32 scram-sha-256
EOF
  chmod 0644 /etc/postgresql/stext_t27/neg/pg_hba.conf

  [ -d /etc/redis ] || { mkdir -p /etc/redis; touch "$ROOT/.t27_made_redisdir"; }
  backup_file /etc/redis/redis.conf t27_redis
  cat > /etc/redis/redis.conf <<'EOF'
# stext_t27 Redis fixture (no requirepass, no ACL password -> default user open)
port 6379
bind 127.0.0.1
save ""
EOF
  chmod 0644 /etc/redis/redis.conf

  [ -d /etc/my.cnf.d ] || { mkdir -p /etc/my.cnf.d; touch "$ROOT/.t27_made_mycnfd"; }
  backup_file /etc/my.cnf.d/stext_t27.cnf t27_mysql
  cat > /etc/my.cnf.d/stext_t27.cnf <<'EOF'
# stext_t27 MySQL/MariaDB fixture
[mysqld]
skip-grant-tables
EOF
  chmod 0644 /etc/my.cnf.d/stext_t27.cnf
  # The scanner reads /etc/my.cnf (then /etc/mysql/my.cnf) and follows !include /
  # !includedir; /etc/my.cnf.d is NOT scanned unless included. Plant a minimal
  # /etc/my.cnf that includes it (backup first; restore removes it when it was
  # absent — it is absent on both VMs at baseline) (coordinator note).
  backup_file /etc/my.cnf t27_mycnf
  cat > /etc/my.cnf <<'EOF'
# stext_t27 root my.cnf fixture
!includedir /etc/my.cnf.d
EOF
  chmod 0644 /etc/my.cnf
fi

# =============================================================================
# PHASE 2 — Scan as root (after all plants)
# =============================================================================
hd "PHASE 2 — Scanning as root and as $U_LOW"
SCAN_ROOT="$(run_scan root root)"
say "root scan log: $SCAN_ROOT"
# Low-privilege scan pass (H-06): some checks must behave identically to the root scan
# (world-readable configs, writable targets), and some legitimately differ (tmux ACL
# L-01, hidepid). Phase 3b asserts the intended low-priv behaviour.
SCAN_LOW="$(run_scan "$U_LOW" low)"
say "low-priv scan log: $SCAN_LOW"

# =============================================================================
# PHASE 3 — Verify SCAN detections + benign IMPACT proofs
# =============================================================================
hd "PHASE 3 — Verifying SCAN + IMPACT"

# ==== VERIFY T-08 ====
if want T-08; then
  if [ "$T08X_READY" -ne 1 ]; then
    record_result T-08 "T-08x1 writable RUNPATH" SKIP SKIP "gcc or readelf unavailable"
    record_result T-08 "T-08x2 neg both tags"    SKIP SKIP "gcc or readelf unavailable"
    record_result T-08 "T-08x3 symlink origin"   SKIP SKIP "gcc or readelf unavailable"
    record_result T-08 "T-08x4 neg safe RUNPATH" SKIP SKIP "gcc or readelf unavailable"
  else
    if [ "$T08X_C1" -eq 1 ]; then
      s=FAIL; i=FAIL; n=""
      # EXPECT: depends on the systemctlservices ELF RPATH/RUNPATH finding and the
      # S-05 fix (zero-NEEDED suppression). agentd has a real NEEDED, so it is reported.
      if scan_has "$SCAN_ROOT" T-08 "$ROOT/t08/lib is writable" && \
         scan_has "$SCAN_ROOT" T-08 "RPATH/RUNPATH of $ROOT/t08/bin/agentd"; then
        s=PASS
      else n="scan missing writable RUNPATH dir finding"; fi
      # IMPACT: $U_LOW replaces the real libstext08.so with a constructor-only .so; root
      # runs agentd directly; ld.so loads the planted lib from the 0777 RUNPATH dir and
      # its constructor executes as uid 0 (H-04).
      rm -f "$ROOT/t08/lib/libstext08.so" "$ROOT/t08/lib/libstext08.so.c" "$MARKERS/t08x1"
      if build_marker_so "$ROOT/t08/lib/libstext08.so" "$MARKERS/t08x1" "libstext08.so" 0 "$U_LOW" && \
         [ "$(stat -c '%u' "$ROOT/t08/lib/libstext08.so" 2>/dev/null)" = "$LOW_UID" ]; then
        ( "$ROOT/t08/bin/agentd" ) >/dev/null 2>&1 || true
        if verify_marker_uid "$MARKERS/t08x1" 0; then
          i=PASS; n="${n:+$n; }$U_LOW planted libstext08.so in the 0777 RUNPATH dir; ld.so loaded it and ran its constructor as uid 0${T08X_CFG:+; $T08X_CFG}"
        else
          i=FAIL; n="${n:+$n; }RUNPATH-dir constructor did not run as uid 0"
        fi
      else
        n="${n:+$n; }$U_LOW could not build .so in RUNPATH dir"
      fi
      record_result T-08 "T-08x1 writable RUNPATH" "$s" "$i" "$n"
    else
      record_result T-08 "T-08x1 writable RUNPATH" SKIP SKIP "gcc build failed or libstext08 NEEDED/RPATH tag absent"
    fi

    if [ "$T08X_C2" -eq 1 ]; then
      s=FAIL; i=FAIL; n=""
      if scan_lacks "$SCAN_ROOT" T-08 "$ROOT/t08/rp_evil"; then
        s=PASS
      else n="scan wrongly reported 0777 DT_RPATH dir masked by DT_RUNPATH"; fi
      if as_user "$U_LOW" "test -w '$ROOT/t08/rp_evil'" && ! as_user "$U_LOW" "test -w '$ROOT/t08/rp_safe'"; then
        i=PASS; n="${n:+$n; }0777 RPATH dir is low-writable but loader uses the 0755 RUNPATH dir; correctly suppressed"
      else
        n="${n:+$n; }rp_evil/rp_safe writability precondition not met"
      fi
      record_result T-08 "T-08x2 neg both tags" "$s" "$i" "$n"
    else
      record_result T-08 "T-08x2 neg both tags" SKIP SKIP "${T08X_C2_NOTE:-cannot emit both DT_RPATH+DT_RUNPATH tags}"
    fi

    if [ "$T08X_C3" -eq 1 ]; then
      s=FAIL; i=FAIL; n=""
      # Own lib dir ($ROOT/t08/sym/lib) so this finding is not deduped against x1 (H-10).
      if scan_has "$SCAN_ROOT" T-08 "RPATH/RUNPATH of /usr/local/bin/stext_t08agentd" && \
         scan_has "$SCAN_ROOT" T-08 "$ROOT/t08/sym/lib is writable" && \
         scan_lacks "$SCAN_ROOT" T-08 "/usr/local/lib"; then
        s=PASS
      else n="scan did not resolve \$ORIGIN from symlink target real path"; fi
      # IMPACT: run via the symlink; ld.so takes $ORIGIN from the real target dir, so the
      # planted lib in the target-origin RUNPATH dir loads and runs as uid 0 (H-04).
      rm -f "$ROOT/t08/sym/lib/libstext08.so" "$ROOT/t08/sym/lib/libstext08.so.c" "$MARKERS/t08x3"
      real="$(readlink -f /usr/local/bin/stext_t08agentd 2>/dev/null || true)"
      if [ "$real" = "$ROOT/t08/sym/real/agentd" ] && \
         build_marker_so "$ROOT/t08/sym/lib/libstext08.so" "$MARKERS/t08x3" "libstext08.so" 0 "$U_LOW" && \
         [ "$(stat -c '%u' "$ROOT/t08/sym/lib/libstext08.so" 2>/dev/null)" = "$LOW_UID" ]; then
        ( /usr/local/bin/stext_t08agentd ) >/dev/null 2>&1 || true
        if verify_marker_uid "$MARKERS/t08x3" 0; then
          i=PASS; n="${n:+$n; }\$ORIGIN=$ROOT/t08/sym/real; $U_LOW planted the lib in the target-origin RUNPATH dir and its constructor ran as uid 0${T08X_CFG:+; $T08X_CFG}"
        else
          i=FAIL; n="${n:+$n; }symlink-origin RUNPATH constructor did not run as uid 0"
        fi
      else
        n="${n:+$n; }symlink real-path origin check failed (real='$real')"
      fi
      record_result T-08 "T-08x3 symlink origin" "$s" "$i" "$n"
    else
      record_result T-08 "T-08x3 symlink origin" SKIP SKIP "gcc build failed or libstext08 NEEDED/RPATH tag absent"
    fi

    if [ "$T08X_C4" -eq 1 ]; then
      s=FAIL; i=FAIL; n=""
      if scan_lacks "$SCAN_ROOT" T-08 "$ROOT/t08/safelib"; then
        s=PASS
      else n="scan wrongly reported safe 0755 RUNPATH dir"; fi
      if ! as_user "$U_LOW" "touch '$ROOT/t08/safelib/.stext_probe'" 2>/dev/null; then
        i=PASS; n="${n:+$n; }$U_LOW cannot write safe 0755 RUNPATH dir; correctly suppressed"
      else
        rm -f "$ROOT/t08/safelib/.stext_probe"
        n="${n:+$n; }$U_LOW unexpectedly wrote safe RUNPATH dir"
      fi
      record_result T-08 "T-08x4 neg safe RUNPATH" "$s" "$i" "$n"
    else
      record_result T-08 "T-08x4 neg safe RUNPATH" SKIP SKIP "gcc build failed or RPATH/RUNPATH tag absent"
    fi
  fi
fi
# ==== VERIFY T-12 ====
if want T-12; then
  T12_DOCKER=""; command -v docker >/dev/null 2>&1 && T12_DOCKER="$(command -v docker)"
  T12_PODMAN=""; command -v podman >/dev/null 2>&1 && T12_PODMAN="$(command -v podman)"
  T12_DOCKER_SOCK=""
  for sp in /var/run/docker.sock /run/docker.sock; do
    if [ -S "$sp" ]; then T12_DOCKER_SOCK="$sp"; break; fi
  done

  # Pick a runtime that actually has busybox available for the container cases.
  T12_RT=""
  if [ -n "$T12_DOCKER" ] && docker info >/dev/null 2>&1 && docker image inspect busybox >/dev/null 2>&1; then
    T12_RT=docker
  elif [ -n "$T12_PODMAN" ] && podman image inspect docker.io/library/busybox >/dev/null 2>&1; then
    T12_RT=podman
  fi

  # Stage a copy of the scanner for the container cases so it can be mounted :ro,Z.
  # On SELinux hosts (podman/CentOS) a host-mounted binary under a non-container label
  # may not exec in a confined container; :Z relabels it to container_file_t. Relabel
  # the STAGED COPY only, never $BIN itself. :Z is accepted by Docker 18.09 (AppArmor)
  # and Podman alike (D-03). $BUILDDIR is under /opt (usr_t), where staging is safe.
  T12_LINCONT="$BUILDDIR/lin_cont"
  if [ -n "$T12_RT" ] && cp -f "$BIN" "$T12_LINCONT" 2>/dev/null; then
    chmod 0755 "$T12_LINCONT"
  else
    T12_LINCONT="$BIN"
  fi

  # --- T-12 local helpers (t12_ prefix; no collision with harness helpers) ----
  t12_section_present() { grep -q '^\[+\] T-12' "$1" 2>/dev/null; }

  # Run the scanner INSIDE a container with $BIN bind-mounted read-only, capture
  # its stdout to $1; extra run args follow. SELinux (CentOS) may deny exec of a
  # host-mounted binary in a confined container -> empty output -> case SKIPs.
  t12_run_in_container() {
    local log="$1"; shift
    if [ "$T12_RT" = docker ]; then
      docker run --rm -e NO_COLOR=1 "$@" -v "$T12_LINCONT:/lin:ro,Z" busybox /lin >"$log" 2>/dev/null
    elif [ "$T12_RT" = podman ]; then
      podman run --rm -e NO_COLOR=1 "$@" -v "$T12_LINCONT:/lin:ro,Z" docker.io/library/busybox /lin >"$log" 2>/dev/null
    fi
  }

  # 0 if NO common host-disk node is visible inside the container config ($@ args).
  t12_no_hostdisk_in() {
    if [ "$T12_RT" = docker ]; then
      docker run --rm "$@" busybox sh -c 'for d in sda vda xvda nvme0n1 dm-0; do [ -b /dev/$d ] && exit 1; done; exit 0'
    else
      podman run --rm "$@" docker.io/library/busybox sh -c 'for d in sda vda xvda nvme0n1 dm-0; do [ -b /dev/$d ] && exit 1; done; exit 0'
    fi
  }

  # 0 if a tiny 512B read of /dev/$1 succeeds inside a privileged container.
  t12_priv_dd_ok() {
    local d="$1"
    if [ "$T12_RT" = docker ]; then
      docker run --rm --privileged busybox sh -c "[ -b /dev/$d ] && dd if=/dev/$d bs=512 count=1 >/dev/null 2>&1"
    else
      podman run --rm --privileged docker.io/library/busybox sh -c "[ -b /dev/$d ] && dd if=/dev/$d bs=512 count=1 >/dev/null 2>&1"
    fi
  }

  # 0 if the /dev/$1 node is ABSENT inside an unprivileged container.
  t12_unpriv_dev_absent() {
    local d="$1"
    if [ "$T12_RT" = docker ]; then
      ! docker run --rm busybox sh -c "[ -b /dev/$d ]" >/dev/null 2>&1
    else
      ! podman run --rm docker.io/library/busybox sh -c "[ -b /dev/$d ]" >/dev/null 2>&1
    fi
  }

  # Re-run the host scanner as root (for the podman two-state host cases).
  t12_rescan() {
    local out="$1"
    ( cd "$LOGDIR" && NO_COLOR=1 "$BIN" >"$out" 2>/dev/null )
    rm -f "$LOGDIR"/linumerator-report-*.log 2>/dev/null || true
  }

  T12_DGMODE="$(cat "$ROOT/stext_t12_dgmode" 2>/dev/null || echo skip)"
  T12_DMEMBER="$(cat "$ROOT/stext_t12_dgroup_member" 2>/dev/null || echo '')"

  # --- Case 1: docker-group member -> root (GATED on reachable daemon) --------
  if [ "$T12_DGMODE" = reach ]; then
    s=FAIL; i=SKIP; n=""
    if [ "$T12_DMEMBER" = added ] || [ "$T12_DMEMBER" = preexisting ]; then
      scan_has "$SCAN_ROOT" T-12 "account $U_MEM is in the docker group" && s=PASS || n="scan missing docker-group member"
      if [ -n "$T12_DOCKER" ] && as_user "$U_MEM" "docker info" >/dev/null 2>&1; then
        if docker image inspect busybox >/dev/null 2>&1; then
          out="$(as_user "$U_MEM" "docker run --rm -v '$CANARY_ROOT:/c:ro' busybox cat /c" 2>/dev/null | tr -d '[:space:]')"
          if [ "$out" = "$CANARY_ROOT_VAL" ]; then i=PASS; n="${n:+$n; }read root-only canary via docker run (uid 0 inside)"; else i=FAIL; n="${n:+$n; }bind-mount read failed (got '$out')"; fi
        else
          i=SKIP; n="${n:+$n; }daemon reachable but no busybox image for bind-mount proof"
        fi
      else
        i=SKIP; n="${n:+$n; }docker daemon not reachable as $U_MEM"
      fi
    else
      n="could not add $U_MEM to docker group"
    fi
    record_result T-12 "T-12 docker group->root" "$s" "$i" "$n"
  elif [ "$T12_DGMODE" = neg ]; then
    record_result T-12 "T-12 docker group->root" SKIP SKIP "docker daemon not live; see neg-gating case"
  else
    record_result T-12 "T-12 docker group->root" SKIP SKIP "no group-writable rootful docker.sock to gate on"
  fi

  # --- Case 2: docker-group NEGATIVE gating -----------------------------------
  if [ "$T12_DGMODE" = neg ]; then
    s=FAIL; i=PASS; n=""
    if [ "$T12_DMEMBER" = added ] || [ "$T12_DMEMBER" = preexisting ]; then
      scan_lacks "$SCAN_ROOT" T-12 "account $U_MEM is in the docker group" && s=PASS || n="member reported though daemon unreachable (no socket, not enabled)"
      record_result T-12 "T-12 group neg-gating" "$s" "$i" "no live socket and no enabled docker unit -> member correctly not reported"
    else
      record_result T-12 "T-12 group neg-gating" SKIP SKIP "could not add $U_MEM to docker group to exercise the negative"
    fi
  elif [ -n "$T12_DOCKER" ] && [ -n "$T12_DOCKER_SOCK" ]; then
    record_result T-12 "T-12 group neg-gating" SKIP SKIP "docker daemon live; cannot build no-socket/no-unit state without risky teardown"
  elif [ -n "$T12_DOCKER" ]; then
    record_result T-12 "T-12 group neg-gating" SKIP SKIP "docker enabled to auto-start; membership legitimately reaches daemon"
  else
    record_result T-12 "T-12 group neg-gating" SKIP SKIP "docker not installed"
  fi

  # --- Case 3: world-writable docker.sock -> CRITICAL (isolated chmod, H-01) ---
  # save mode -> chmod 0666 -> rescan into its OWN log -> prove -> restore the mode
  # immediately, so Phase 2 / Case 1 / Case 5 never see a loosened socket.
  wsk=""; [ -s "$ROOT/stext_t12_wsock" ] && wsk="$(cat "$ROOT/stext_t12_wsock")"
  if [ -n "$wsk" ] && [ -S "$wsk" ]; then
    s=FAIL; i=SKIP; n=""
    save_mode "$wsk"
    if chmod 0666 "$wsk" 2>/dev/null; then
      w3="$LOGDIR/stext_t12_wsock.txt"; t12_rescan "$w3"
      scan_has "$w3" T-12 "docker\.sock is writable" && s=PASS || n="scan missing writable docker.sock"
      if [ -n "$T12_DOCKER" ] && docker image inspect busybox >/dev/null 2>&1 \
         && as_user "$U_LOW" "docker -H unix://$wsk info" >/dev/null 2>&1; then
        out="$(as_user "$U_LOW" "docker -H unix://$wsk run --rm -v '$CANARY_ROOT:/c:ro' busybox cat /c" 2>/dev/null | tr -d '[:space:]')"
        if [ "$out" = "$CANARY_ROOT_VAL" ]; then i=PASS; n="${n:+$n; }non-member $U_LOW read root canary via 0666 socket"; else i=FAIL; n="${n:+$n; }writable-socket read failed (got '$out')"; fi
      else
        i=SKIP; n="${n:+$n; }$U_LOW could not reach daemon via writable socket (no busybox/CLI)"
      fi
      restore_mode "$wsk"   # restore the stock 0660 immediately
    else
      s=SKIP; n="could not chmod 0666 the docker.sock"
    fi
    record_result T-12 "T-12 world-writable sock" "$s" "$i" "$n"
  else
    record_result T-12 "T-12 world-writable sock" SKIP SKIP "no docker.sock to loosen"
  fi

  # --- Case 7: non-root-owned rootful runtime socket -> HIGH gaining owner (H-07)
  if [ -n "${T12_OWNSOCK:-}" ] || [ -s "$ROOT/stext_t12_ownsock" ]; then
    osock="${T12_OWNSOCK:-$(cat "$ROOT/stext_t12_ownsock" 2>/dev/null)}"
    if [ -S "$osock" ]; then
      s=FAIL; i=PASS; n=""
      # EXPECT: docker.go socket-owner rule — a socket owned by a non-root UID belongs
      # to a rootless daemon and escalates to that OWNER (HIGH), never root. Keyed on
      # the socket path carrying the owner:group, plus the gains-owner actor line.
      if scan_has "$SCAN_ROOT" T-12 "$osock .*$U_VIC:$U_VIC" \
         && scan_has "$SCAN_ROOT" T-12 "-> $U_VIC"; then
        s=PASS
      else n="scan did not report $osock as writable gaining owner $U_VIC"; fi
      [ "$(stat -c '%U' "$osock" 2>/dev/null)" = "$U_VIC" ] || { i=FAIL; n="${n:+$n; }socket not owned by $U_VIC"; }
      record_result T-12 "T-12 non-root sock owner" "$s" "$i" "${n:-0666 socket owned by $U_VIC reported HIGH -> $U_VIC (not root)}"
    else
      record_result T-12 "T-12 non-root sock owner" SKIP SKIP "planted owner socket vanished"
    fi
  else
    record_result T-12 "T-12 non-root sock owner" SKIP SKIP "no free rootful socket path to plant a non-root-owned socket"
  fi

  # --- Case 4: privileged container escape MATRIX (scanner runs inside) -------
  if [ -n "$T12_RT" ]; then
    # 4a: default / unprivileged -> scanner quiet; no host-disk node present
    deflog="$LOGDIR/stext_t12_cont_default.txt"
    t12_run_in_container "$deflog"
    if t12_section_present "$deflog"; then
      s=FAIL; i=SKIP; n=""
      scan_lacks "$deflog" T-12 "privileged .* container" && s=PASS || n="default container wrongly flagged as privileged"
      t12_no_hostdisk_in && i=PASS || { i=FAIL; n="${n:+$n; }host-disk node present in unprivileged container"; }
      record_result T-12 "T-12 priv escape: default" "$s" "$i" "${n:-unprivileged container: no escape finding, no host-disk node}"
    else
      record_result T-12 "T-12 priv escape: default" SKIP SKIP "scanner did not run inside $T12_RT container (exec denied / no output)"
    fi

    # 4b: --cap-add SYS_ADMIN (seccomp still on) -> quiet
    caplog="$LOGDIR/stext_t12_cont_capadd.txt"
    t12_run_in_container "$caplog" --cap-add SYS_ADMIN
    if t12_section_present "$caplog"; then
      s=FAIL; i=SKIP; n=""
      scan_lacks "$caplog" T-12 "privileged .* container" && s=PASS || n="cap-add SYS_ADMIN under default seccomp/LSM wrongly flagged"
      t12_no_hostdisk_in --cap-add SYS_ADMIN && i=PASS || { i=FAIL; n="${n:+$n; }host-disk node present under cap-add"; }
      record_result T-12 "T-12 priv escape: cap-add" "$s" "$i" "${n:-CAP_SYS_ADMIN + default seccomp+LSM: mount blocked, no host disk}"
    else
      record_result T-12 "T-12 priv escape: cap-add" SKIP SKIP "scanner did not run inside $T12_RT container"
    fi

    # 4c: --cap-add SYS_ADMIN --security-opt seccomp=unconfined (LSM confines) -> quiet
    caplog2="$LOGDIR/stext_t12_cont_capadd_seccomp.txt"
    t12_run_in_container "$caplog2" --cap-add SYS_ADMIN --security-opt seccomp=unconfined
    if t12_section_present "$caplog2"; then
      s=FAIL; i=SKIP; n=""
      scan_lacks "$caplog2" T-12 "privileged .* container" && s=PASS || n="cap-add + seccomp=unconfined wrongly flagged (LSM should still confine)"
      t12_no_hostdisk_in --cap-add SYS_ADMIN --security-opt seccomp=unconfined && i=PASS || { i=FAIL; n="${n:+$n; }host-disk node present with seccomp off"; }
      record_result T-12 "T-12 priv escape: cap-add+seccomp" "$s" "$i" "${n:-seccomp off but docker-default/container_t LSM still confines -> quiet}"
    else
      record_result T-12 "T-12 priv escape: cap-add+seccomp" SKIP SKIP "scanner did not run inside $T12_RT container"
    fi

    # 4d: --privileged -> CRITICAL naming a host disk; IMPACT: dd a host-disk block
    privlog="$LOGDIR/stext_t12_cont_privileged.txt"
    t12_run_in_container "$privlog" --privileged
    if t12_section_present "$privlog"; then
      s=FAIL; i=SKIP; n=""
      if scan_has "$privlog" T-12 "running inside a privileged .* container" && scan_has "$privlog" T-12 "host disk /dev/"; then
        s=PASS
      else
        n="privileged container escape not reported"
      fi
      pdisk="$(grep -oE 'host disk /dev/[A-Za-z0-9-]+' "$privlog" 2>/dev/null | head -n1 | sed 's#.*/dev/##')"
      if [ -n "$pdisk" ]; then
        if t12_priv_dd_ok "$pdisk" && t12_unpriv_dev_absent "$pdisk"; then
          i=PASS; n="${n:+$n; }dd read 512B from /dev/$pdisk inside privileged; node absent unprivileged"
        else
          i=FAIL; n="${n:+$n; }escape primitive unconfirmed for /dev/$pdisk"
        fi
      else
        i=SKIP; n="${n:+$n; }no host disk named in scanner output to probe"
      fi
      record_result T-12 "T-12 priv escape: privileged" "$s" "$i" "$n"
    else
      record_result T-12 "T-12 priv escape: privileged" SKIP SKIP "scanner did not run inside $T12_RT container"
    fi
  else
    record_result T-12 "T-12 priv escape: default" SKIP SKIP "no runtime+busybox image for container escape matrix"
    record_result T-12 "T-12 priv escape: cap-add" SKIP SKIP "no runtime+busybox image for container escape matrix"
    record_result T-12 "T-12 priv escape: cap-add+seccomp" SKIP SKIP "no runtime+busybox image for container escape matrix"
    record_result T-12 "T-12 priv escape: privileged" SKIP SKIP "no runtime+busybox image for container escape matrix"
  fi

  # --- Case 5: bind-mounted host runtime socket inside a container ------------
  if [ "$T12_RT" = docker ] && [ -n "$T12_DOCKER_SOCK" ]; then
    mslog="$LOGDIR/stext_t12_cont_mountsock.txt"
    docker run --rm -e NO_COLOR=1 -v "$T12_DOCKER_SOCK:/var/run/docker.sock" -v "$T12_LINCONT:/lin:ro,Z" busybox /lin >"$mslog" 2>/dev/null
    if t12_section_present "$mslog"; then
      s=FAIL; i=SKIP; n=""
      # Stock 0660 root:docker socket bind-mounted in: the scanner must report the
      # container->host escape ("mounted inside this") and MUST NOT fall back to a
      # plain "is writable by" group finding (S-03 fix); require the escape line (H-01).
      if scan_has "$mslog" T-12 "host Docker socket is mounted inside this" \
         && scan_lacks "$mslog" T-12 "is writable by"; then
        s=PASS
      else
        n="bind-mounted host socket not reported as the container->host escape (or masked by a writable-by finding)"
      fi
      if docker run --rm -v "$T12_DOCKER_SOCK:/var/run/docker.sock" busybox sh -c '[ -S /var/run/docker.sock ] && [ -w /var/run/docker.sock ]' >/dev/null 2>&1; then
        i=PASS; n="${n:+$n; }host docker.sock is a writable socket inside the container (container-root -> host-root)"
      else
        i=FAIL; n="${n:+$n; }mounted socket not writable inside container"
      fi
      record_result T-12 "T-12 bind-mounted host sock" "$s" "$i" "$n"
    else
      record_result T-12 "T-12 bind-mounted host sock" SKIP SKIP "scanner did not run inside docker container (exec denied / no output)"
    fi
  else
    record_result T-12 "T-12 bind-mounted host sock" SKIP SKIP "no docker runtime+socket+busybox for bind-mount case"
  fi

  # --- Case 6: rootful Podman socket reachability (two host states) ----------
  if [ -n "$T12_PODMAN" ] && [ -d /run/systemd/system ]; then
    T12_POD_WAS_ACTIVE=0
    systemctl is-active --quiet podman.socket 2>/dev/null && T12_POD_WAS_ACTIVE=1
    if [ "$T12_POD_WAS_ACTIVE" -eq 0 ]; then
      # Record what exists BEFORE socket activation creates it: stopping the unit
      # leaves the socket file (and /run/podman) behind, so revert must remove only
      # what this run created (a pre-existing stale socket, as on CentOS, is kept).
      [ -e /run/podman/podman.sock ] || : > "$ROOT/stext_t12_podman_newsock"
      [ -d /run/podman ] || : > "$ROOT/stext_t12_podman_newdir"
      systemctl start podman.socket >/dev/null 2>&1 && : > "$ROOT/stext_t12_podman_socket"
    fi
    psock=""
    for sp in /run/podman/podman.sock /var/run/podman/podman.sock; do
      [ -S "$sp" ] && { psock="$sp"; break; }
    done
    if [ -n "$psock" ]; then
      pdir="$(dirname "$psock")"
      save_mode "$pdir"
      save_mode "$psock"
      printf '%s\n' "$pdir" > "$ROOT/stext_t12_podman_dir"
      chmod 0700 "$pdir" 2>/dev/null || true
      chmod 0666 "$psock" 2>/dev/null || true

      # 6a: stock 0700 /run/podman blocks traversal -> UNREACHABLE -> quiet
      qa="$LOGDIR/stext_t12_podman_0700.txt"; t12_rescan "$qa"
      s=FAIL; i=PASS; n=""
      scan_lacks "$qa" T-12 "podman\.sock is writable" && s=PASS || n="0666 podman.sock under 0700 dir wrongly reported (should be unreachable)"
      record_result T-12 "T-12 podman sock unreachable" "$s" "$i" "${n:-0700 /run/podman blocks non-root traversal -> quiet}"

      # 6b: loosen dir to 0755 -> REACHABLE -> CRITICAL
      chmod 0755 "$pdir" 2>/dev/null || true
      qb="$LOGDIR/stext_t12_podman_0755.txt"; t12_rescan "$qb"
      s=FAIL; i=SKIP; n=""
      scan_has "$qb" T-12 "podman\.sock is writable" && s=PASS || n="0755 dir + 0666 podman.sock not reported writable"
      if as_user "$U_LOW" "test -w '$psock'" >/dev/null 2>&1; then
        i=PASS; n="${n:+$n; }$U_LOW can write rootful podman.sock (0755 dir + 0666 sock)"
      else
        i=FAIL; n="${n:+$n; }$U_LOW still cannot reach podman.sock"
      fi
      record_result T-12 "T-12 podman sock reachable" "$s" "$i" "$n"

      # Immediate restore of BOTH the socket and the dir mode, so neither is left
      # loosened. On CentOS a stale /run/podman/podman.sock pre-exists at 0660 while
      # podman.socket is inactive; we never delete it, only restore its mode (D-04).
      restore_mode "$psock"
      restore_mode "$pdir"
    else
      record_result T-12 "T-12 podman sock unreachable" SKIP SKIP "podman.socket produced no socket"
      record_result T-12 "T-12 podman sock reachable" SKIP SKIP "podman.socket produced no socket"
    fi
  else
    record_result T-12 "T-12 podman sock unreachable" SKIP SKIP "podman or systemd unavailable"
    record_result T-12 "T-12 podman sock reachable" SKIP SKIP "podman or systemd unavailable"
  fi
fi

# ==== VERIFY T-24 ====
if want T-24; then
  if pgrep -x xinetd >/dev/null 2>&1; then XIN_RUN=1; xin_note="xinetd running"; else XIN_RUN=0; xin_note="inert/LOW (no xinetd running)"; fi
  # Assert the severity/inert wording that matches the live xinetd state (H-05):
  # LOW + "inert while no xinetd is running" when stopped, CRITICAL when running.
  t24_sev_ok() {  # t24_sev_ok <file>
    if [ "$XIN_RUN" -eq 1 ]; then
      scan_has "$1" T-24 "severity: CRITICAL"
    else
      scan_has "$1" T-24 "inert while no xinetd is running"
    fi
  }

  # T-24a: writable /etc/init.d script, no native unit, no rc S-link -> CRITICAL "not at boot"
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-24 "/etc/init\.d/stext_t24svc is writable" && \
     scan_has "$SCAN_ROOT" T-24 "runs as root when the service is started.*not at boot"; then
    s=PASS
  else n="scan missing CRITICAL writable init.d (not at boot)"; fi
  as_user "$U_LOW" "printf '# STEXT_T24_SVC_MARK\n' >> /etc/init.d/stext_t24svc" 2>/dev/null || true
  if grep -q 'STEXT_T24_SVC_MARK' /etc/init.d/stext_t24svc 2>/dev/null; then
    i=PASS; n="${n:+$n; }low user appended to root init script (benign; service not started)"
  else n="${n:+$n; }low user could not write init script"; fi
  record_result T-24 "T-24a writable init.d" "$s" "$i" "$n"

  # T-24b: NEGATIVE — init.d shadowed by native unit -> LOW (systemd only)
  if [ "$HAS_SYSTEMD" -eq 1 ]; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-24 "native unit /etc/systemd/system/stext_t24nat\.service takes precedence"; then
      s=PASS
    else n="scan missing LOW native-unit-precedence finding"; fi
    as_user "$U_LOW" "printf '# STEXT_T24_NAT_MARK\n' >> /etc/init.d/stext_t24nat" 2>/dev/null || true
    if grep -q 'STEXT_T24_NAT_MARK' /etc/init.d/stext_t24nat 2>/dev/null; then
      i=PASS; n="${n:+$n; }write benign; native unit shadows script -> runs only via direct /etc/init.d call (LOW)"
    else n="${n:+$n; }low user could not write shadowed init script"; fi
    record_result T-24 "T-24b neg native-unit LOW" "$s" "$i" "$n"
  else
    record_result T-24 "T-24b neg native-unit LOW" "SKIP" "SKIP" "no systemd (/run/systemd/system absent)"
  fi

  # T-24c: writable (0666) xinetd config, user = root -> reported (needs includedir)
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-24 "/etc/xinetd\.d/stext_t24x is writable" && t24_sev_ok "$SCAN_ROOT"; then
    s=PASS
  else n="scan missing writable xinetd config or wrong inert/CRITICAL severity ($xin_note)"; fi
  as_user "$U_LOW" "printf '# STEXT_T24_X_MARK\n' >> /etc/xinetd.d/stext_t24x" 2>/dev/null || true
  if grep -q 'STEXT_T24_X_MARK' /etc/xinetd.d/stext_t24x 2>/dev/null; then
    i=PASS; n="${n:+$n; }low user wrote 0666 xinetd config (benign; $xin_note)"
  else n="${n:+$n; }low user could not write xinetd config"; fi
  record_result T-24 "T-24c writable xinetd cfg" "$s" "$i" "$n"

  # T-24d: 0644 config, 0777 server binary behind "server =" -> server path reported
  s=FAIL; i=FAIL; n=""
  if scan_has "$SCAN_ROOT" T-24 "handler\.sh is writable by any user" && \
     scan_has "$SCAN_ROOT" T-24 "executed by xinetd service stext_t24srv" && \
     t24_sev_ok "$SCAN_ROOT"; then
    s=PASS
  else n="scan missing writable server binary behind 0644 config or wrong inert/CRITICAL severity ($xin_note)"; fi
  as_user "$U_LOW" "printf '# STEXT_T24_SRV_MARK\n' >> '$ROOT/t24/handler.sh'" 2>/dev/null || true
  if grep -q 'STEXT_T24_SRV_MARK' "$ROOT/t24/handler.sh" 2>/dev/null; then
    i=PASS; n="${n:+$n; }low user wrote 0777 server script (config itself 0644; $xin_note)"
  else n="${n:+$n; }low user could not write server script"; fi
  record_result T-24 "T-24d writable server bin" "$s" "$i" "$n"

  # T-24e: NEGATIVE — numeric user = VIC_UID owning its own server binary -> quiet
  s=FAIL; i=FAIL; n=""
  if scan_lacks "$SCAN_ROOT" T-24 "vichandler" && scan_lacks "$SCAN_ROOT" T-24 "stext_t24num"; then
    s=PASS
  else n="scan wrongly flagged victim-owned numeric-user server"; fi
  if [ "$(stat -c '%U' "$ROOT/t24/vichandler.sh" 2>/dev/null)" = "$U_VIC" ]; then
    i=PASS; n="${n:+$n; }user = $VIC_UID resolves to $U_VIC, who owns its server binary -> correctly quiet"
  else i=FAIL; n="${n:+$n; }vichandler.sh not owned by $U_VIC"; fi
  record_result T-24 "T-24e neg numeric user" "$s" "$i" "$n"

  # T-24f: NEGATIVE — service off via xinetd.conf defaults { disabled }, 0777 server -> quiet
  s=FAIL; i=FAIL; n=""
  if scan_lacks "$SCAN_ROOT" T-24 "offhandler" && scan_lacks "$SCAN_ROOT" T-24 "stext_t24off"; then
    s=PASS
  else n="scan wrongly flagged defaults-disabled service"; fi
  if [ "$(stat -c '%a' "$ROOT/t24/offhandler.sh" 2>/dev/null)" = "777" ]; then
    i=PASS; n="${n:+$n; }0777 server disabled via xinetd.conf defaults { disabled } -> correctly quiet"
  else i=FAIL; n="${n:+$n; }offhandler.sh not 0777 as planted"; fi
  record_result T-24 "T-24f neg defaults disabled" "$s" "$i" "$n"

  # T-24g: NEGATIVE — inetd.conf absolute argv[0] decoy is argv0, not the script -> quiet
  s=FAIL; i=FAIL; n=""
  if scan_lacks "$SCAN_ROOT" T-24 "stext_decoy"; then s=PASS; else n="scan wrongly flagged argv[0] decoy"; fi
  if [ "$(stat -c '%a' /opt/stext_decoy 2>/dev/null)" = "777" ]; then
    i=PASS; n="${n:+$n; }0777 /opt/stext_decoy is argv[0] (dropped), not the server's script arg -> correctly quiet"
  else i=FAIL; n="${n:+$n; }/opt/stext_decoy not 0777 as planted"; fi
  record_result T-24 "T-24g neg argv0 decoy" "$s" "$i" "$n"

  # T-24h: NEGATIVE — inetd interpreter server whose script arg is /dev/stdin must
  # never be treated as a writable script.
  # EXPECT: depends on the S-01 /dev/* /proc/* target-path guard.
  s=FAIL; i=PASS; n="/dev/stdin is not a real script target -> correctly quiet"
  if scan_lacks "$SCAN_ROOT" T-24 "/dev/stdin"; then s=PASS; else n="scan wrongly flagged the /dev/stdin inetd server arg"; fi
  record_result T-24 "T-24h neg /dev/stdin arg" "$s" "$i" "$n"
fi
# ==== VERIFY T-25 ====
if want T-25; then
  T25_1_BIN="$ROOT/t25/agentd"
  T25_2_SCRIPT="$ROOT/t25/job.py"
  T25_3_DECOY="$ROOT/t25/neg3/job.sh"
  T25_4_DECOY="/tmp/stext_t25_ns.sh"
  T25_6_SCRIPT="$ROOT/t25/vicjob.sh"

  # --- Case 1: writable root-daemon binary -> root ---------------------------
  p1="$(cat "$MARKERS/t25_1.pid" 2>/dev/null || true)"
  if [ -n "$p1" ] && kill -0 "$p1" 2>/dev/null; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-25 "t25/agentd is writable by" && \
       scan_has "$SCAN_ROOT" T-25 "executable of running process agentd.*running as root"; then
      s=PASS
    else n="scan missing writable root agentd binary"; fi
    if as_user "$U_LOW" "test -w '$T25_1_BIN'"; then
      i=PASS; n="${n:+$n; }low user can write the running root binary (in-place overwrite ETXTBSY until it is stopped/restarted)"
    else n="${n:+$n; }low user cannot write root binary"; fi
    record_result T-25 "T-25.1 writable root bin" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.1 writable root bin" "SKIP" "SKIP" "root daemon process not running"
  fi

  # --- Case 2: writable interpreter script run by root -> root ---------------
  if command -v python3 >/dev/null 2>&1; then
    p2="$(cat "$MARKERS/t25_2.pid" 2>/dev/null || true)"
    if [ -n "$p2" ] && kill -0 "$p2" 2>/dev/null; then
      s=FAIL; i=FAIL; n=""
      if scan_has "$SCAN_ROOT" T-25 "t25/job\.py is writable by" && \
         scan_has "$SCAN_ROOT" T-25 "interpreter script of running process .*running as root"; then
        s=PASS
      else n="scan missing writable root interpreter script"; fi
      if as_user "$U_LOW" "printf '# stext_t25 low append\n' >> '$T25_2_SCRIPT'" 2>/dev/null && \
         grep -q 'stext_t25 low append' "$T25_2_SCRIPT"; then
        i=PASS; n="${n:+$n; }low user appended to 0666 root script (runs as root on next invocation)"
      else n="${n:+$n; }low user could not append to script"; fi
      record_result T-25 "T-25.2 writable root script" "$s" "$i" "$n"
    else
      record_result T-25 "T-25.2 writable root script" "SKIP" "SKIP" "python3 job process not running"
    fi
  else
    record_result T-25 "T-25.2 writable root script" "SKIP" "SKIP" "python3 unavailable"
  fi

  # --- Case 3: NEGATIVE inline-code decoy ------------------------------------
  s=FAIL; i=PASS; n=""
  if scan_lacks "$SCAN_ROOT" T-25 "neg3/job\.sh"; then s=PASS; n="inline bash -c decoy not treated as script"; else n="scan wrongly flagged inline-code decoy"; fi
  if as_user "$U_LOW" "test -w '$T25_3_DECOY'"; then
    n="${n}; decoy is writable (0666) yet correctly ignored"
  else i=FAIL; n="${n}; decoy unexpectedly not writable (weak negative)"; fi
  record_result T-25 "T-25.3 neg inline-code" "$s" "$i" "$n"

  # --- Case 4: NEGATIVE PrivateTmp / separate mount namespace ----------------
  if command -v unshare >/dev/null 2>&1; then
    p4="$(cat "$MARKERS/t25_4.pid" 2>/dev/null || true)"
    if [ -n "$p4" ] && kill -0 "$p4" 2>/dev/null; then
      s=FAIL; i=FAIL; n=""
      scan_lacks "$SCAN_ROOT" T-25 "stext_t25_ns\.sh" && s=PASS || n="scan wrongly reported host /tmp decoy of other-mount-ns process"
      own_ns="$(readlink /proc/self/ns/mnt 2>/dev/null || true)"
      proc_ns="$(readlink "/proc/$p4/ns/mnt" 2>/dev/null || true)"
      if [ -n "$proc_ns" ] && [ "$own_ns" != "$proc_ns" ] && as_user "$U_LOW" "test -w '$T25_4_DECOY'"; then
        i=PASS; n="${n:+$n; }process in separate mount ns; writable host decoy is not its file, correctly suppressed"
      else n="${n:+$n; }could not confirm separate mount ns / writable host decoy"; fi
      record_result T-25 "T-25.4 neg PrivateTmp ns" "$s" "$i" "$n"
    else
      record_result T-25 "T-25.4 neg PrivateTmp ns" "SKIP" "SKIP" "mount-ns process not running"
    fi
  else
    record_result T-25 "T-25.4 neg PrivateTmp ns" "SKIP" "SKIP" "unshare unavailable"
  fi

  # --- Case 5: NEGATIVE (deleted) exe ----------------------------------------
  p5="$(cat "$MARKERS/t25_5.pid" 2>/dev/null || true)"
  if [ -n "$p5" ] && kill -0 "$p5" 2>/dev/null; then
    s=FAIL; i=FAIL; n=""
    scan_lacks "$SCAN_ROOT" T-25 "stext_t25_deleted" && s=PASS || n="scan wrongly reported unlinked (deleted) exe"
    link="$(readlink "/proc/$p5/exe" 2>/dev/null || true)"
    case "$link" in
      *" (deleted)") i=PASS; n="${n:+$n; }exe link marked (deleted); correctly skipped" ;;
      *) n="${n:+$n; }exe link not marked deleted: ${link:-<none>}" ;;
    esac
    record_result T-25 "T-25.5 neg deleted exe" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.5 neg deleted exe" "SKIP" "SKIP" "deleted-exe process not running"
  fi

  # --- Case 6: non-root process writable script -> that user (HIGH) ----------
  p6="$(cat "$MARKERS/t25_6.pid" 2>/dev/null || true)"
  if [ -n "$p6" ] && kill -0 "$p6" 2>/dev/null; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-25 "t25/vicjob\.sh is writable by" && \
       scan_has "$SCAN_ROOT" T-25 "interpreter script of running process .*running as $U_VIC" && \
       scan_has "$SCAN_ROOT" T-25 "-> $U_VIC"; then
      s=PASS
    else n="scan missing writable script -> $U_VIC (HIGH)"; fi
    if as_user "$U_LOW" "printf '# stext_t25 low append\n' >> '$T25_6_SCRIPT'" 2>/dev/null && \
       grep -q 'stext_t25 low append' "$T25_6_SCRIPT"; then
      i=PASS; n="${n:+$n; }low user appended to 0666 script (runs as $U_VIC, not root)"
    else n="${n:+$n; }low user could not append to script"; fi
    record_result T-25 "T-25.6 non-root -> $U_VIC" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.6 non-root -> $U_VIC" "SKIP" "SKIP" "non-root process not running"
  fi

  # --- Case 7: replaceable binary in a 0777 NON-STICKY dir -> CRITICAL (H-07) --
  p7="$(cat "$MARKERS/t25_7.pid" 2>/dev/null || true)"
  if [ -n "$p7" ] && kill -0 "$p7" 2>/dev/null; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-25 "repl7/agentd7 sits in directory $ROOT/t25/repl7"; then s=PASS; else n="scan missing replaceable root bin in 0777 dir"; fi
    if as_user "$U_LOW" "test -w '$ROOT/t25/repl7'"; then
      i=PASS; n="${n:+$n; }low user can rename/replace the running root binary via its 0777 dir"
    else n="${n:+$n; }low user cannot write the 0777 dir"; fi
    record_result T-25 "T-25.7 replaceable 0777 dir" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.7 replaceable 0777 dir" "SKIP" "SKIP" "replaceable-dir process not running"
  fi

  # --- Case 8: NEGATIVE replaceable binary in a 1777 STICKY root dir -> quiet --
  p8="$(cat "$MARKERS/t25_8.pid" 2>/dev/null || true)"
  if [ -n "$p8" ] && kill -0 "$p8" 2>/dev/null; then
    s=FAIL; i=PASS; n=""
    if scan_lacks "$SCAN_ROOT" T-25 "sticky8"; then s=PASS; else n="scan wrongly flagged a binary in a 1777 root-owned sticky dir"; fi
    if ! as_user "$U_LOW" "mv '$ROOT/t25/sticky8/agentd8' '$ROOT/t25/sticky8/x'" >/dev/null 2>&1; then
      n="${n:-sticky bit blocks $U_LOW from replacing the root binary -> correctly quiet}"
    else
      as_user "$U_LOW" "mv '$ROOT/t25/sticky8/x' '$ROOT/t25/sticky8/agentd8'" >/dev/null 2>&1 || true
      i=FAIL; n="${n:+$n; }low user unexpectedly renamed a file in the sticky dir"
    fi
    record_result T-25 "T-25.8 neg 1777 sticky dir" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.8 neg 1777 sticky dir" "SKIP" "SKIP" "sticky-dir process not running"
  fi
fi

# ==== VERIFY T-26 ====
if want T-26; then
  if [ "$T26_TMUX_OK" -eq 1 ]; then
    s=FAIL; i=FAIL; n=""
    # CRITICAL — a >=3.3 (W) grant to $U_LOW, or a <3.3 connectable 0777 socket — and
    # NOT the LOW "unconfirmed" line (H-03).
    if scan_has "$SCAN_ROOT" T-26 "tmux-0/default is a live tmux session socket" && \
       scan_has "$SCAN_ROOT" T-26 "severity: CRITICAL" && \
       scan_lacks "$SCAN_ROOT" T-26 "unconfirmed"; then
      s=PASS
    else n="scan missing CRITICAL connectable root tmux socket (or reported unconfirmed)"; fi
    # IMPACT: $U_LOW drives ROOT's tmux server to run a command as uid 0 via run-shell
    # (the command runs on the root-owned server); the marker must be written as uid 0
    # (H-03). The tmux client runs as $U_LOW, never as root against a foreign socket.
    rm -f "$MARKERS/t26_uid"
    as_user "$U_LOW" "tmux -S '$T26_SOCK' run-shell \"id -u > '$MARKERS/t26_uid'\"" >/dev/null 2>&1 || true
    sleep 1
    if verify_marker_uid "$MARKERS/t26_uid" 0; then
      i=PASS; n="${n:+$n; }$U_LOW ran a command as uid 0 on root's tmux server ($T26_TMUX_VER)"
    else
      n="${n:+$n; }run-shell did not execute as uid 0 (marker='$(cat "$MARKERS/t26_uid" 2>/dev/null)')"
    fi
    record_result T-26 "T-26a root tmux socket" "$s" "$i" "$n"
  else
    record_result T-26 "T-26a root tmux socket" "SKIP" "SKIP" "tmux not installed or server failed to start"
  fi

  if [ "$T26_AGENT_OK" -eq 1 ]; then
    s=FAIL; i=SKIP; n=""
    if scan_lacks "$SCAN_ROOT" T-26 "stext_t26_agent"; then s=PASS; else n="scan wrongly reported the ssh-agent socket"; fi
    if command -v ssh-add >/dev/null 2>&1; then
      _o="$(as_user "$U_LOW" "SSH_AUTH_SOCK='$T26_AGENT_SOCK' ssh-add -l 2>&1" || true)"
      if printf '%s' "$_o" | grep -qiE 'error connecting|communication|refused|permission denied'; then
        i=PASS; n="${n:+$n; }ssh-agent refused cross-uid client (SO_PEERCRED); correctly suppressed"
      elif printf '%s' "$_o" | grep -qiE 'no identities|has no'; then
        i=FAIL; n="${n:+$n; }cross-uid client reached the ssh-agent (unexpected)"
      else
        i=SKIP; n="${n:+$n; }ssh-add result inconclusive: $_o"
      fi
    else
      n="${n:+$n; }negative control; ssh-agent refuses other uids (T-26 doc); ssh-add unavailable to confirm"
    fi
    record_result T-26 "T-26b neg ssh-agent" "$s" "$i" "$n"
  else
    record_result T-26 "T-26b neg ssh-agent" "SKIP" "SKIP" "ssh-agent unavailable"
  fi

  if [ "$T26_NOACL_OK" -eq 1 ]; then
    s=FAIL; i=FAIL; n=""
    if scan_lacks "$SCAN_ROOT" T-26 "tmux-0/noacl"; then s=PASS; else n="scan wrongly reported ungranted >=3.3 socket"; fi
    # tmux 3.3a prints "access not allowed" but still EXITS 0 on an ACL refusal, so
    # key on the output (session name listed or not), never on the exit status.
    _o="$(as_user "$U_LOW" "tmux -S '$T26_SOCK_NOACL' list-sessions" 2>&1 || true)"
    if printf '%s' "$_o" | grep -q 'stext_t26_noacl'; then
      i=FAIL; n="${n:+$n; }ungranted $U_LOW unexpectedly listed sessions"
    elif printf '%s' "$_o" | grep -qi 'access not allowed'; then
      i=PASS; n="${n:+$n; }tmux >=3.3 ACL refused ungranted $U_LOW (access not allowed); correctly suppressed"
    else
      i=SKIP; n="${n:+$n; }ungranted client result inconclusive: $_o"
    fi
    record_result T-26 "T-26c neg >=3.3 no ACL" "$s" "$i" "$n"
  else
    record_result T-26 "T-26c neg >=3.3 no ACL" "SKIP" "SKIP" "tmux < 3.3 or unavailable (socket-only takeover applies)"
  fi

  # T-26d: a >=3.3 READ-ONLY (-r) grant -> MEDIUM (watch only), never CRITICAL (H-03).
  if [ "$T26_RO_OK" -eq 1 ]; then
    s=FAIL; i=FAIL; n=""
    if scan_has "$SCAN_ROOT" T-26 "tmux-0/roacl is a live tmux session socket" && \
       scan_has "$SCAN_ROOT" T-26 "read-only" && \
       scan_has "$SCAN_ROOT" T-26 "severity: MEDIUM"; then
      s=PASS
    else n="scan missing MEDIUM read-only tmux grant"; fi
    # IMPACT: a read-only client lists sessions but run-shell is refused ("client is
    # read-only"), so no command runs as root — the marker must NOT be created.
    rm -f "$MARKERS/t26_ro_uid"
    # The grant is recognised when the server answers "client is read-only" (3.3a
    # refuses even list-sessions to a read-only client) or lists the session (later
    # releases); an ungranted client would get "access not allowed" instead.
    ro_ok=0
    _o="$(as_user "$U_LOW" "tmux -S '$T26_SOCK_RO' list-sessions" 2>&1 || true)"
    printf '%s' "$_o" | grep -qiE 'stext_t26_ro|client is read-only' && ro_ok=1
    as_user "$U_LOW" "tmux -S '$T26_SOCK_RO' run-shell \"id -u > '$MARKERS/t26_ro_uid'\"" >/dev/null 2>&1 || true
    sleep 1
    if [ "$ro_ok" -eq 1 ] && ! verify_marker_uid "$MARKERS/t26_ro_uid" 0; then
      i=PASS; n="${n:+$n; }read-only grant recognised by the server but run-shell was refused (no root command ran)"
    else
      i=FAIL; n="${n:+$n; }read-only ACL behaviour unexpected (ls='$_o', marker='$(cat "$MARKERS/t26_ro_uid" 2>/dev/null)')"
    fi
    rm -f "$MARKERS/t26_ro_uid"
    record_result T-26 "T-26d read-only grant" "$s" "$i" "$n"
  else
    record_result T-26 "T-26d read-only grant" "SKIP" "SKIP" "tmux < 3.3 or unavailable (no server-access ACL)"
  fi
fi
# ==== VERIFY T-27 ====
if want T-27; then
  # H-02: a running DB daemon (detected host-wide) does not read our fixture paths, so
  # probing it would be meaningless and yield false IMPACT=FAIL. When a daemon runs we
  # SKIP the IMPACT with a reason; when none runs we assert the LOW/inert severity.
  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-27 "stext_t27/main/pg_hba\.conf has a reachable passwordless trust"; then
    if [ "$T27_PG_RUNNING" -eq 1 ]; then
      s=PASS; n="a PostgreSQL server is running; not probing it with a fixture it does not load (H-02)"
    elif scan_has "$SCAN_ROOT" T-27 "inert while no PostgreSQL server is running"; then
      s=PASS; n="config-only; no live PostgreSQL -> LOW/inert"
    else
      n="pg_hba trust reported but not LOW/inert while no PostgreSQL runs"
    fi
  else n="scan missing pg_hba trust rule"; fi
  record_result T-27 "T-27a pg_hba trust" "$s" "$i" "$n"

  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-27 "/etc/redis/redis\.conf leaves the default user enabled with no password"; then
    if [ "$T27_REDIS_RUNNING" -eq 1 ]; then
      s=PASS; n="a redis/valkey server is running; not probing it with a fixture it does not load (H-02)"
    elif scan_has "$SCAN_ROOT" T-27 "inert while no redis-server/valkey-server is running"; then
      s=PASS; n="config-only; no live redis-server/valkey-server -> LOW/inert"
    else
      n="redis nopass reported but not LOW/inert while no redis/valkey runs"
    fi
  else n="scan missing redis nopass default user"; fi
  record_result T-27 "T-27b redis nopass" "$s" "$i" "$n"

  s=FAIL; i=SKIP; n=""
  if scan_has "$SCAN_ROOT" T-27 "stext_t27\.cnf enables skip-grant-tables"; then
    if [ "$T27_MYSQL_RUNNING" -eq 1 ]; then
      s=PASS; n="a mysqld/mariadbd server is running; not probing it with a fixture it does not load (H-02)"
    elif scan_has "$SCAN_ROOT" T-27 "inert while no mysqld/mariadbd is running"; then
      s=PASS; n="config-only; no live mysqld/mariadbd -> LOW/inert"
    else
      n="skip-grant-tables reported but not LOW/inert while no mysqld/mariadbd runs"
    fi
  else n="scan missing mysql skip-grant-tables (is /etc/my.cnf !includedir present?)"; fi
  record_result T-27 "T-27c mysql skip-grant" "$s" "$i" "$n"

  s=FAIL; i=SKIP; n="negative control; scram/peer pg_hba carries no passwordless trust"
  # Key the negative strictly on the neg fixture PATH. A bare "scram-sha-256" match
  # collides with T-27a's own abuse line ("replace 'trust' with 'scram-sha-256'"),
  # which lives in the same T-27 section (H-09).
  if scan_lacks "$SCAN_ROOT" T-27 "stext_t27/neg"; then
    s=PASS
  else
    n="scan wrongly flagged the non-trust neg pg_hba fixture"
  fi
  record_result T-27 "T-27d neg no-trust pg_hba" "$s" "$i" "$n"
fi

# =============================================================================
# PHASE 3b — Low-privilege ($U_LOW) scan assertions (H-06)
# =============================================================================
hd "PHASE 3b — Low-priv scan assertions"

if want T-25; then
  # S-01: a root process's /dev/fd/* interpreter target is never reported — this was a
  # low-priv-only FP, so assert quiet in BOTH scans.
  # EXPECT: depends on the S-01 /dev/fd//proc target-path guard.
  if [ -f "$MARKERS/t25_s01.pid" ] && kill -0 "$(cat "$MARKERS/t25_s01.pid" 2>/dev/null)" 2>/dev/null; then
    s=FAIL; i=PASS; n="root bash /dev/fd/3: /dev/fd target never reported (S-01)"
    if scan_lacks "$SCAN_ROOT" T-25 "/dev/fd/" && scan_lacks "$SCAN_LOW" T-25 "/dev/fd/"; then s=PASS; else n="scan flagged a /dev/fd interpreter target (root or low)"; fi
    record_result T-25 "T-25.S01 neg /dev/fd" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.S01 neg /dev/fd" "SKIP" "SKIP" "bash /dev/fd/3 process not running"
  fi

  # S-02: python3 -c<attached> + a 0666 data-file arg; the data file is never a script.
  # EXPECT: depends on the S-02 attached/clustered inline-flag fix.
  if [ -f "$MARKERS/t25_s02.pid" ] && kill -0 "$(cat "$MARKERS/t25_s02.pid" 2>/dev/null)" 2>/dev/null; then
    s=FAIL; i=PASS; n="python3 -c inline + data.log: data arg never a script (S-02)"
    if scan_lacks "$SCAN_ROOT" T-25 "t25/data\.log" && scan_lacks "$SCAN_LOW" T-25 "t25/data\.log"; then s=PASS; else n="scan flagged the python -c data-file arg (root or low)"; fi
    record_result T-25 "T-25.S02 neg -c data arg" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.S02 neg -c data arg" "SKIP" "SKIP" "python3 -c data-arg process not running"
  fi

  # T-25.1 low-priv parity: a writable root daemon binary is reported in SCAN_LOW too
  # (low-priv sees the root exe via argv[0], and the launcher execs it by absolute path).
  p1="$(cat "$MARKERS/t25_1.pid" 2>/dev/null || true)"
  if [ -n "$p1" ] && kill -0 "$p1" 2>/dev/null; then
    s=FAIL; i=SKIP; n="writable root bin reported in SCAN_LOW too (L-05 parity)"
    if scan_has "$SCAN_LOW" T-25 "t25/agentd is writable by"; then s=PASS; else n="low-priv scan missed the writable root agentd binary"; fi
    record_result T-25 "T-25.1 writable root bin (low)" "$s" "$i" "$n"
  else
    record_result T-25 "T-25.1 writable root bin (low)" "SKIP" "SKIP" "root daemon process not running"
  fi
fi

if want T-27; then
  # The planted DB configs are world-readable (0644), so the low-priv scan reports the
  # same three findings as root.
  s=FAIL; i=SKIP; n="world-readable DB configs match in SCAN_LOW"
  if scan_has "$SCAN_LOW" T-27 "stext_t27/main/pg_hba\.conf has a reachable passwordless trust" && \
     scan_has "$SCAN_LOW" T-27 "/etc/redis/redis\.conf leaves the default user enabled" && \
     scan_has "$SCAN_LOW" T-27 "stext_t27\.cnf enables skip-grant-tables"; then
    s=PASS
  else n="low-priv scan missed one of the world-readable T-27 configs"; fi
  record_result T-27 "T-27 low-priv configs" "$s" "$i" "$n"
fi

if want T-26 && [ "${T26_TMUX_OK:-0}" -eq 1 ] && [ "${T26_TMUX_GE33:-0}" -eq 1 ]; then
  # L-01: on tmux >= 3.3 a non-root scan cannot read the server ACL (runuser refuses),
  # so the (W)-granted root socket degrades to LOW/unconfirmed in SCAN_LOW. This is the
  # documented low-priv difference, asserted here rather than treated as a bug.
  s=FAIL; i=SKIP; n="tmux >=3.3 low-priv: ACL unreadable -> LOW unconfirmed (L-01)"
  if scan_has "$SCAN_LOW" T-26 "tmux-0/default is a live tmux session socket" && \
     scan_has "$SCAN_LOW" T-26 "unconfirmed"; then
    s=PASS
  else n="low-priv tmux socket not reported LOW/unconfirmed as documented"; fi
  record_result T-26 "T-26 low-priv unconfirmed" "$s" "$i" "$n"
fi

# =============================================================================
# MATRIX
# =============================================================================
hd "IMPACT VERIFICATION MATRIX"
printf '%-5s  %-30s  %-6s  %-6s  %s\n' "ID" "CASE" "SCAN" "IMPACT" "NOTE"
printf '%-5s  %-30s  %-6s  %-6s  %s\n' "-----" "------------------------------" "------" "------" "----"

s_pass=0; s_fail=0; s_skip=0
i_pass=0; i_fail=0; i_skip=0
mismatches=0

for idx in "${!RES_IDS[@]}"; do
  rid="${RES_IDS[$idx]}"
  rcase="${RES_CASES[$idx]}"
  rs="${RES_SCANS[$idx]}"
  ri="${RES_IMPACTS[$idx]}"
  rn="${RES_NOTES[$idx]}"
  printf '%-5s  %-30s  %-6s  %-6s  %s\n' "$rid" "$rcase" "$rs" "$ri" "$rn"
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

# =============================================================================
# REVERT — self-contained; each section undoes its own system-level state,
# then we remove the accounts and the workspace, and check for zero drift.
# =============================================================================
if [ "$NO_REVERT" -eq 1 ]; then
  say ""
  say "NOTE: --no-revert given; planted state remains under $ROOT and on the system."
  say "      Re-run without --no-revert, or revert manually, before trusting this VM again."
else
  hd "AUTO-REVERT"

# ==== REVERT T-08 ====
if want T-08; then
  rm -f /etc/systemd/system/stext_t08*.service
  rm -f /usr/local/bin/stext_t08*
  rm -rf "$ROOT/t08"
  [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload 2>/dev/null || true
fi
# ==== REVERT T-12 ====
if want T-12; then
  T12_DOCKER=""; command -v docker >/dev/null 2>&1 && T12_DOCKER="$(command -v docker)"
  T12_PODMAN=""; command -v podman >/dev/null 2>&1 && T12_PODMAN="$(command -v podman)"

  # docker group membership we added (never touch pre-existing membership)
  if [ -f "$ROOT/stext_t12_dgroup_member" ] && [ "$(cat "$ROOT/stext_t12_dgroup_member" 2>/dev/null)" = added ]; then
    gpasswd -d "$U_MEM" docker >/dev/null 2>&1 || true
  fi
  if [ -f "$ROOT/stext_t12_made_docker_group" ]; then
    groupdel docker >/dev/null 2>&1 || true
  fi

  # world-writable docker.sock mode
  if [ -s "$ROOT/stext_t12_wsock" ]; then
    restore_mode "$(cat "$ROOT/stext_t12_wsock")"
  fi

  # /run/podman dir mode + stop the podman.socket we started
  if [ -s "$ROOT/stext_t12_podman_dir" ]; then
    restore_mode "$(cat "$ROOT/stext_t12_podman_dir")"
  fi
  if [ -f "$ROOT/stext_t12_podman_socket" ] && [ -n "$T12_PODMAN" ]; then
    systemctl stop podman.socket >/dev/null 2>&1 || true
  fi
  if [ -f "$ROOT/stext_t12_podman_newsock" ] && [ -S /run/podman/podman.sock ]; then
    rm -f /run/podman/podman.sock
  fi
  if [ -f "$ROOT/stext_t12_podman_newdir" ] && [ -d /run/podman ]; then
    rmdir /run/podman 2>/dev/null || true
  fi

  # images we pulled (+ any leftover container from that image; all runs used --rm).
  # Only touched when WE pulled the image, so a pre-existing busybox is left intact.
  if [ -f "$ROOT/stext_t12_docker_pulled" ] && [ -n "$T12_DOCKER" ]; then
    ids="$(docker ps -aq --filter ancestor=busybox 2>/dev/null)"
    [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1 || true
    docker rmi -f busybox >/dev/null 2>&1 || true
  fi
  if [ -f "$ROOT/stext_t12_podman_pulled" ] && [ -n "$T12_PODMAN" ]; then
    ids="$(podman ps -aq --filter ancestor=docker.io/library/busybox 2>/dev/null)"
    [ -n "$ids" ] && podman rm -f $ids >/dev/null 2>&1 || true
    podman rmi -f docker.io/library/busybox >/dev/null 2>&1 || true
  fi

  # Tear down the planted non-root-owned runtime socket and its listener (H-07).
  if [ -f "$MARKERS/t12_ownsock.pid" ]; then
    kill "$(cat "$MARKERS/t12_ownsock.pid" 2>/dev/null)" 2>/dev/null || true
  fi
  if [ -s "$ROOT/stext_t12_ownsock" ]; then
    osk="$(cat "$ROOT/stext_t12_ownsock" 2>/dev/null)"
    [ -n "$osk" ] && pkill -f "python3 -c.*$osk" 2>/dev/null || true
    rm -f "$osk" 2>/dev/null || true
  fi
  rm -f "$MARKERS/t12_ownsock.pid"

  rm -f "$ROOT"/stext_t12_* 2>/dev/null || true
  rm -f "$LOGDIR"/stext_t12_*.txt 2>/dev/null || true
fi
# ==== REVERT T-24 ====
if want T-24; then
  rm -f /etc/init.d/stext_t24svc /etc/init.d/stext_t24nat
  rm -f /etc/systemd/system/stext_t24nat.service
  rm -f /etc/xinetd.d/stext_t24x /etc/xinetd.d/stext_t24srv \
        /etc/xinetd.d/stext_t24num /etc/xinetd.d/stext_t24off
  rm -f /opt/stext_decoy
  rm -rf "$ROOT/t24"
  restore_file /etc/xinetd.conf t24_xinetd_conf
  restore_file /etc/inetd.conf t24_inetd_conf
  [ -e "$ROOT/.t24_made_xinetdd" ] && rmdir /etc/xinetd.d 2>/dev/null || true
  [ -e "$ROOT/.t24_made_initd" ]   && rmdir /etc/init.d   2>/dev/null || true
  [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload 2>/dev/null || true
fi
# ==== REVERT T-25 ====
if want T-25; then
  # Kill planted helpers by recorded PID (process-group kill: setsid made each a
  # session leader, so this also reaps their sleep children — zero orphans).
  if [ -f "$ROOT/t25_pids" ]; then
    while read -r _pid; do
      [ -n "$_pid" ] || continue
      kill -- -"$_pid" 2>/dev/null || kill "$_pid" 2>/dev/null || true
    done < "$ROOT/t25_pids"
    sleep 1
    while read -r _pid; do
      [ -n "$_pid" ] || continue
      kill -9 -- -"$_pid" 2>/dev/null || kill -9 "$_pid" 2>/dev/null || true
    done < "$ROOT/t25_pids"
  fi
  # Backstop: kill any survivor by its unique planted path.
  pkill -f "$ROOT/t25/agentd" 2>/dev/null || true
  pkill -f "$ROOT/t25/job.py" 2>/dev/null || true
  pkill -f "$ROOT/t25/stext_t25_deleted" 2>/dev/null || true
  pkill -f "$ROOT/t25/vicjob.sh" 2>/dev/null || true
  pkill -f "$ROOT/t25/ns_inner.sh" 2>/dev/null || true
  pkill -f "stext_t25_ns.sh" 2>/dev/null || true
  pkill -f "$ROOT/t25/repl7/agentd7" 2>/dev/null || true
  pkill -f "$ROOT/t25/sticky8/agentd8" 2>/dev/null || true
  pkill -f "$ROOT/t25/fd3_script.sh" 2>/dev/null || true
  pkill -f "$ROOT/t25/data.log" 2>/dev/null || true
  sleep 1
  rm -f /tmp/stext_t25_ns.sh
  rm -f "$MARKERS/t25_1.pid" "$MARKERS/t25_2.pid" "$MARKERS/t25_3.pid" \
        "$MARKERS/t25_4.pid" "$MARKERS/t25_5.pid" "$MARKERS/t25_6.pid" \
        "$MARKERS/t25_7.pid" "$MARKERS/t25_8.pid" "$MARKERS/t25_s01.pid" "$MARKERS/t25_s02.pid"
  rm -f "$ROOT/t25_pids"
  rm -rf "$ROOT/t25"
fi
# ==== REVERT T-26 ====
if want T-26; then
  if command -v tmux >/dev/null 2>&1; then
    [ -S "${T26_SOCK:-}" ] && tmux -S "$T26_SOCK" kill-server 2>/dev/null || true
    [ -S "${T26_SOCK_NOACL:-}" ] && tmux -S "$T26_SOCK_NOACL" kill-server 2>/dev/null || true
    [ -S "${T26_SOCK_RO:-}" ] && tmux -S "$T26_SOCK_RO" kill-server 2>/dev/null || true
  fi
  if [ -n "${T26_SSH_AGENT_PID:-}" ]; then
    kill "$T26_SSH_AGENT_PID" 2>/dev/null || true
  elif [ -f "$ROOT/.t26_agent_pid" ]; then
    kill "$(cat "$ROOT/.t26_agent_pid" 2>/dev/null)" 2>/dev/null || true
  fi
  pkill -u "$U_VIC" -f 'ssh-agent -a .*stext_t26_agent' 2>/dev/null || true
  rm -rf "${T26_DIR:-$ROOT/t26}" "${T26_AGENT_DIR:-$ROOT/t26_agent}"
  rm -f "$ROOT/.t26_agent_pid"
fi
# ==== REVERT T-27 ====
if want T-27; then
  rm -rf /etc/postgresql/stext_t27
  [ -f "$ROOT/.t27_made_pgdir" ] && rmdir /etc/postgresql 2>/dev/null || true
  restore_file /etc/redis/redis.conf t27_redis
  [ -f "$ROOT/.t27_made_redisdir" ] && rmdir /etc/redis 2>/dev/null || true
  restore_file /etc/my.cnf.d/stext_t27.cnf t27_mysql
  restore_file /etc/my.cnf t27_mycnf
  [ -f "$ROOT/.t27_made_mycnfd" ] && rmdir /etc/my.cnf.d 2>/dev/null || true
  rm -f "$ROOT/.t27_made_pgdir" "$ROOT/.t27_made_redisdir" "$ROOT/.t27_made_mycnfd"
fi

  # Restore any saved modes/vals recorded by the sections.
  if [ -f "$ORIG/modes" ]; then
    while read -r p _; do [ -n "$p" ] && restore_mode "$p"; done < "$ORIG/modes"
  fi
  if [ -f "$ORIG/vals" ]; then
    while read -r p _; do [ -n "$p" ] && restore_val "$p"; done < "$ORIG/vals"
  fi

  # The scanner's `sudo -n` probe leaves /run/sudo/ts/<user> timestamp files for every
  # scan identity (root + SCAN_LOW users); remove them so no drift is left behind.
  for u in "$U_LOW" "$U_VIC" "$U_MEM"; do
    rm -f "/run/sudo/ts/$u" "/var/run/sudo/ts/$u" "/var/lib/sudo/ts/$u" 2>/dev/null || true
  done

  # Remove test accounts and their homes.
  for u in "$U_LOW" "$U_VIC" "$U_MEM"; do
    pkill -KILL -u "$u" 2>/dev/null || true
    userdel -r "$u" 2>/dev/null || true
  done
  [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload 2>/dev/null || true

  # Restore the account databases and their '-' backups byte-for-byte, so useradd/
  # userdel leave no residue in /etc/{passwd,group,shadow,gshadow,subuid,subgid}{,-} (D-04).
  for f in passwd group shadow gshadow subuid subgid; do
    restore_file "/etc/$f" "etc_${f}"
    restore_file "/etc/${f}-" "etc_${f}_dash"
  done

  # Post-revert drift check across every system file the harness touches (D-04).
  # Runs while $ROOT/.orig still holds the baseline, before the workspace is removed.
  drift_check

  # Remove the workspace last.
  rm -rf "$ROOT"

  if [ -e "$ROOT" ]; then
    say "WARNING: $ROOT still present after revert — inspect for drift."
  else
    say "Revert complete: workspace and test accounts removed."
  fi
fi

if [ "$s_fail" -eq 0 ] && [ "$i_fail" -eq 0 ]; then
  say "RESULT: ALL EXECUTED CHECKS PASSED"
  exit 0
else
  say "RESULT: FAILURES OR IMPACT MISMATCHES DETECTED"
  exit 1
fi
