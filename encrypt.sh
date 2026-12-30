#!/usr/bin/env bash
#======================================================================
# encrypt.sh - in-place file / folder encryption for Linux and macOS
#              version 2.0 (parallel)
#
#   Encrypt :  ./encrypt.sh   <file or folder>
#   Decrypt :  ./encrypt.sh --decrypt <file or folder>
#   Check   :  ./encrypt.sh --self-test        (no user files are touched)
#
# Needs only tools that ship with Linux / macOS: bash (3.2+), openssl
# (OpenSSL 1.1.1+/3.x or LibreSSL 3.1+), find, head, tail, tee, wc, tr,
# touch, mktemp, stat, chmod, mv, cmp, dd, cksum, awk.
#
# WHAT CHANGED IN 2.0
#   * Parallel workers: one persistent worker per CPU (SHENC_JOBS=n to
#     override, max 32, one core left free on machines with > 4 CPUs).
#   * Stronger KDF: PBKDF2-HMAC-SHA512, 2,000,000 iterations per run
#     (SHENC002).  Systems whose openssl cannot do SHA512 PBKDF2 use
#     PBKDF2-HMAC-SHA256, 3,000,000 iterations (SHENC003).  Old SHENC001
#     files (PBKDF2-SHA256, 600k) are still decrypted.
#   * Password policy: 2..20+ characters, any characters, no capital /
#     number / symbol rules.  PW_MAX=1024 is only a sanity limit; set it
#     to 20 if a hard 20-character maximum is wanted.  A tip, never a
#     rule, is shown below 12 characters.
#   * SafeCheck(): ONE function for tty / target / safe-directory / typed
#     word-key / password checks.  It calls PasswordCheck().
#   * PasswordCheck(): asks for the password for both modes.  When
#     decrypting it verifies the password against real file headers first;
#     only a match gives SafeCheck the green signal and starts decryption.
#   * Live progress: 0-100 %, elapsed time, ETA, files/s.
#   * Hidden files and hidden folders are processed (find does this).
#
# SECURITY DESIGN
#   key derivation : PBKDF2-HMAC-SHA512, 2,000,000 iterations, random salt
#   cipher         : AES-256-CBC (openssl enc), unique key+IV per file
#   integrity      : HMAC-SHA256, encrypt-then-MAC, verified BEFORE any
#                    decrypted byte is written
#   secrets        : never on a command line (only env vars of a single
#                    child process, shell builtins and pipes)
#   in place       : result is written to a temp file in the same folder
#                    and renamed over the original -> no backup copy, and
#                    a crash never leaves a half-written file
#
# FILE FORMAT (ASCII header, openssl output, ASCII tag)
#   [0..7]    "SHENC001" old / "SHENC002" SHA512 / "SHENC003" SHA256
#   [8..15]   PBKDF2 iterations, 8 lowercase hex digits
#   [16..31]  PBKDF2 salt, 16 hex digits (8 random bytes, one per run)
#   [32..63]  password check value, 32 hex digits
#   [64]      newline                          (header = 65 bytes)
#   [65..]    "Salted__" + 8-byte salt + AES-256-CBC ciphertext
#   last 64   HMAC-SHA256 hex of everything before it
#
# Windows (encrypt.vbs) files use a different format; they are NOT
# interchangeable with files made by this script.
#======================================================================

LC_ALL=C
export LC_ALL
set -o pipefail
umask 077

VERSION="2.0"
MAGIC1="SHENC001"
MAGIC2="SHENC002"
MAGIC3="SHENC003"
VBSMAGIC="VBSENC01"
WORD_KEY="ENCRYPT"
ITER2=2000000         # new SHA512 password KDF iterations
ITER2B=3000000        # new SHA256 fallback iterations
FILE_ITER1=1000       # per-file stage for SHENC001 files
FILE_ITER2=2048       # per-file stage, input is already a 256-bit secret
HDR_LEN=65
TAG_LEN=64
MIN_ENC=$(( HDR_LEN + 16 + 16 + TAG_LEN ))
PW_MIN=2
PW_MAX=1024
PW_TRIES=3
VERIFY_SCAN=200000
VERIFY_KDF=16
CTX_MAX=16
MAX_JOBS=32
BIG_FILE=16777216     # track in-flight bytes for files at least this large

EX_OK=0; EX_CANCEL=1; EX_PATH=2; EX_SELFTEST=3; EX_FAILED=4; EX_BADPW=5; EX_DEPS=6

OPENSSL=''; OPENSSL_VER=''
NEW_PRF=sha256; NEW_MAGIC=$MAGIC3; NEW_ITER=$ITER2B
WORK=''; PARENT_WORK=''; CURRENT_TMP=''; READING=0; WTMP=''
RESULT=''; ERRMSG=''; SECRET=''
PC_PW=''; SC_ROOT=''; SC_ISFILE=0; SC_EMPTY=0
PC_SAW_BAD=0; PC_TOO_MANY=0; RUN_SALT=''
TARGET=''; MODE=encrypt; ISFILE=0; SELF=''; QUIET=0
WPIDS=(); JOBS=1
ABORTED=0; WORKER_FAIL=0; TOTAL_ELAPSED=0
RUN_START=0; NEXT_PCT=10; LABEL=''
N_TOTAL=0; N_OK=0; N_ALREADY=0; N_HARD=0; N_VBS=0; N_TEMP=0; N_UNPROC=0; N_LINKS=0
N_BADPW=0; N_CORRUPT=0; N_FAILED=0; N_NOTENC=0; N_SELF=0; N_OTHER=0
TOTAL_BYTES=0; PROC_SIZE=0; WJ=''; DONE_FILES=0; DONE_BYTES=0

# context cache (parallel indexed arrays; bash 3.2 has no associative arrays)
CTX_N=0; CTX_HIT=0
CTX_ID=(); CTX_ENC=(); CTX_MIPAD=(); CTX_MOPAD=(); CTX_CHECK=()
CTX_MD=(); CTX_VER=()
C_ENC=''; C_MIPAD=''; C_MOPAD=''; C_CHECK=''; C_SALT=''; C_ITER=''
C_MD=''; C_VER=''; C_MAGIC=''; C_FILE_ITER=''; C_HDR=''

if [ -t 1 ]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
else
  RED=''; GRN=''; YEL=''; RST=''
fi

say()  { printf '%s\n' "$*"; }
warn() { printf '%s%s%s\n' "$YEL" "$*" "$RST"; }
bad()  { printf '%s%s%s\n' "$RED" "$*" "$RST"; }
ok()   { printf '%s%s%s\n' "$GRN" "$*" "$RST"; }
die()  { bad "$1"; exit "${2:-1}"; }

cleanup() {
  local p i alive w
  if [ -n "$CURRENT_TMP" ]; then rm -f -- "$CURRENT_TMP"; fi
  if [ -n "${tmp:-}" ]; then rm -f -- "$tmp"; fi
  if [ -n "$WORK$PARENT_WORK" ]; then
    for p in "${WPIDS[@]}"; do kill -TERM "$p" 2>/dev/null; done
    i=0
    while [ "$i" -lt 20 ]; do
      alive=0
      for p in "${WPIDS[@]}"; do
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then alive=1; fi
      done
      [ "$alive" = 0 ] && break
      sleep 0.1
      i=$(( i + 1 ))
    done
    for p in "${WPIDS[@]}"; do kill -KILL "$p" 2>/dev/null; done
    for w in "$WORK" "$PARENT_WORK"; do
      case $w in ''|/) ;; *) rm -rf -- "$w" ;; esac
    done
  fi
  if [ "$READING" = 1 ]; then stty echo </dev/tty 2>/dev/null; fi
}

on_signal() {
  trap - INT TERM HUP
  printf '\n'
  bad "Interrupted. The file being processed was left unchanged; finished files are intact."
  local p
  for p in "${WPIDS[@]}"; do kill -TERM "$p" 2>/dev/null; done
  exit 130
}
trap cleanup EXIT
trap on_signal INT TERM HUP

usage() {
  cat <<'EOF'
Usage:
  encrypt.sh <file-or-folder>              encrypt in place (type ENCRYPT, then the password twice)
  encrypt.sh --decrypt <file-or-folder>    decrypt in place (the password is verified first)
  encrypt.sh --self-test                   check that this system can run the tool; touches no files
  encrypt.sh --help | --version

Put names that contain spaces in quotes. Use "--" before a name that starts with "-".
Password: at least 2 characters, any characters, no capital/digit/symbol rules.
No backup copy is made. If you lose the password the data cannot be recovered.
Progress is shown as a percentage with elapsed time and ETA (not file names).
A file that fails never stops the others; failures are listed at the end with
their location and a possible cause. Hidden files and hidden folders are included.
Environment: SHENC_JOBS=n forces n parallel workers (default: one per CPU,
one core left free on machines with more than 4 CPUs, max 32).
EOF
}

#---------------------------------------------------------------------
# portable helpers (GNU / BSD / BusyBox differences)
#---------------------------------------------------------------------
if stat -c '%a' / >/dev/null 2>&1; then STAT_FLAVOR=gnu; else STAT_FLAVOR=bsd; fi

# "<hard-link-count> <octal-mode> <uid>:<gid> <size>" with ONE stat call
file_meta() {
  if [ "$STAT_FLAVOR" = gnu ]; then stat -c '%h %a %u:%g %s' "$1"; else stat -f '%l %Lp %u:%g %z' "$1"; fi
}

file_size() {
  if [ "$STAT_FLAVOR" = gnu ]; then stat -c '%s' "$1" 2>/dev/null; else stat -f '%z' "$1" 2>/dev/null; fi
}

is_hex() { case $1 in ''|*[!0-9a-f]*) return 1 ;; esac; return 0; }

# printable version of a path; slow path only for control characters
disp() {
  local s=$1
  case $s in
    *[[:cntrl:]]*) s=$(printf '%s' "$s" | tr '[:cntrl:]' '?') ;;
  esac
  printf '%s' "${s:0:2048}"
}

# absolute PHYSICAL path (final symlink of a file is NOT followed)
abspath() {
  local p=$1 d b
  if [ -d "$p" ]; then ( cd -P -- "$p" 2>/dev/null && pwd -P ); return; fi
  case $p in
    */*) d=${p%/*}; b=${p##*/}; [ -n "$d" ] || d=/ ;;
    *)   d=.; b=$p ;;
  esac
  d=$( cd -P -- "$d" 2>/dev/null && pwd -P ) || return 1
  if [ "$d" = / ]; then printf '/%s\n' "$b"; else printf '%s/%s\n' "$d" "$b"; fi
}

fmt_time() {
  local t=$1
  if [ "$t" -lt 0 ]; then t=0; fi
  if [ "$t" -ge 3600 ]; then
    printf '%d:%02d:%02d' $(( t / 3600 )) $(( (t % 3600) / 60 )) $(( t % 60 ))
  else
    printf '%02d:%02d' $(( t / 60 )) $(( t % 60 ))
  fi
}

human_bytes() {
  local b=$1
  if [ "$b" -ge 1073741824 ]; then printf '%d GiB' $(( b / 1073741824 ))
  elif [ "$b" -ge 1048576 ]; then printf '%d MiB' $(( b / 1048576 ))
  elif [ "$b" -ge 1024 ]; then printf '%d KiB' $(( b / 1024 ))
  else printf '%d B' "$b"
  fi
}

read_secret() {
  READING=1
  SECRET=''
  IFS= read -r -s -p "$1" SECRET </dev/tty
  READING=0
  printf '\n' >&2
}
#---------------------------------------------------------------------
# crypto building blocks
#---------------------------------------------------------------------

# pad_fmt <key-hex-64> <pad-byte-as-number>: printf format for a 64-byte block
pad_fmt() {
  local key=$1 pad=$2 i out='' b
  for (( i = 0; i < 64; i += 2 )); do
    printf -v b '\\x%02x' $(( 16#${key:i:2} ^ pad ))
    out+=$b
  done
  for (( i = 0; i < 32; i++ )); do
    printf -v b '\\x%02x' "$pad"
    out+=$b
  done
  printf '%s' "$out"
}

# hmac_stdin <ipad-fmt> <opad-fmt>: message on stdin -> lowercase hex HMAC-SHA256.
# The key never appears in argv.
hmac_stdin() {
  local out
  out=$( { printf "$2"; { printf "$1"; cat; } | "$OPENSSL" dgst -sha256 -binary; } | "$OPENSSL" dgst -sha256 ) || return 1
  printf '%s' "${out##* }"
}

parse_key() {
  local line
  while IFS= read -r line; do
    case $line in
      key=*) printf '%s' "${line#key=}" | tr 'A-F' 'a-f'; return 0 ;;
    esac
  done
  return 1
}

# known-answer tests for the v1/SHA256 path + HMAC + AES + rand
kat_base() {
  local out k ip op h rt
  out=$(SHENC_T=password "$OPENSSL" enc -aes-256-cbc -pbkdf2 -iter 1000 -md sha256 -S 0001020304050607 -P -pass env:SHENC_T 2>/dev/null) || return 1
  k=$(printf '%s\n' "$out" | parse_key) || return 1
  [ "$k" = f8b177bdec64144719f02b69ee888b2660d125f514100f8861d09a32ed96f3f0 ] || return 1
  k=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  ip=$(pad_fmt "$k" 54); op=$(pad_fmt "$k" 92)
  h=$(printf '%s' 'hello world' | hmac_stdin "$ip" "$op") || return 1
  [ "$h" = 411b9a51e8565e1fc79643b2a6c4672f4a3c3e573c33d0995a08748cb6128e8e ] || return 1
  k=36363636363636365c5c5c5c5c5c5c5c00000000000000000a0a0a0a0a0a0a0a
  ip=$(pad_fmt "$k" 54); op=$(pad_fmt "$k" 92)
  h=$(printf '%s' 'hello world' | hmac_stdin "$ip" "$op") || return 1
  [ "$h" = 21b6abea542307319c3c87acb3754eac615d6415092e3e18c7a8b77723239d4a ] || return 1
  rt=$(printf 'round trip' | SHENC_T=x "$OPENSSL" enc -aes-256-cbc -pbkdf2 -iter "$FILE_ITER1" -md sha256 -salt -pass env:SHENC_T 2>/dev/null \
       | SHENC_T=x "$OPENSSL" enc -d -aes-256-cbc -pbkdf2 -iter "$FILE_ITER1" -md sha256 -pass env:SHENC_T 2>/dev/null) || return 1
  [ "$rt" = 'round trip' ] || return 1
  h=$("$OPENSSL" rand -hex 8 2>/dev/null) || return 1
  [ "${#h}" -eq 16 ] || return 1
  return 0
}

# known-answer tests for the upgraded SHA512 path
kat_sha512() {
  local out k rt
  out=$(SHENC_T=password "$OPENSSL" enc -aes-256-cbc -pbkdf2 -iter 1000 -md sha512 -S 0001020304050607 -P -pass env:SHENC_T 2>/dev/null) || return 1
  k=$(printf '%s\n' "$out" | parse_key) || return 1
  [ "$k" = 13ce96908ff837c56ff8e6bd7d23eaeb6407ac77f9a6a5ce883a79e7ca095297 ] || return 1
  rt=$(printf 'round trip' | SHENC_T=x "$OPENSSL" enc -aes-256-cbc -pbkdf2 -iter 1000 -md sha512 -salt -pass env:SHENC_T 2>/dev/null \
       | SHENC_T=x "$OPENSSL" enc -d -aes-256-cbc -pbkdf2 -iter 1000 -md sha512 -pass env:SHENC_T 2>/dev/null) || return 1
  [ "$rt" = 'round trip' ] || return 1
  return 0
}
# openssl discovery: prefer a build whose PBKDF2 accepts -md sha512
find_openssl() {
  local c p fallback=''
  for c in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl \
           /opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/bin/openssl; do
    p=$(command -v "$c" 2>/dev/null) || continue
    OPENSSL=$p
    kat_base || continue
    if kat_sha512; then
      OPENSSL_VER=$("$OPENSSL" version 2>/dev/null)
      NEW_PRF=sha512; NEW_MAGIC=$MAGIC2; NEW_ITER=$ITER2
      return 0
    fi
    if [ -z "$fallback" ]; then fallback=$p; fi
  done
  if [ -n "$fallback" ]; then
    OPENSSL=$fallback
    OPENSSL_VER=$("$OPENSSL" version 2>/dev/null)
    NEW_PRF=sha256; NEW_MAGIC=$MAGIC3; NEW_ITER=$ITER2B
    return 0
  fi
  OPENSSL=''
  return 1
}

ctx_clear() { CTX_N=0; CTX_ID=(); CTX_ENC=(); CTX_MIPAD=(); CTX_MOPAD=(); CTX_CHECK=(); CTX_MD=(); CTX_VER=(); }

# ctx_use <password> <salt-hex16> <iterations> <prf> <ver>
# ver 1 = old SHENC001 labels; ver 2 = new labels.  C_* are set for the caller.
ctx_use() {
  local pw=$1 salt=$2 iter=$3 prf=$4 ver=$5 id i out k1 ip op enc mac chk mip mop hit=0
  id="$ver|$prf|$pw|$salt|$iter"
  CTX_HIT=0
  i=0
  while [ "$i" -lt "$CTX_N" ]; do
    if [ "${CTX_ID[$i]}" = "$id" ]; then
      C_ENC=${CTX_ENC[$i]}; C_MIPAD=${CTX_MIPAD[$i]}; C_MOPAD=${CTX_MOPAD[$i]}; C_CHECK=${CTX_CHECK[$i]}
      C_MD=${CTX_MD[$i]}; hit=1; CTX_HIT=1
      break
    fi
    i=$(( i + 1 ))
  done
  if [ "$hit" = 0 ]; then
    out=$(SHENC_PW="$pw" "$OPENSSL" enc -aes-256-cbc -pbkdf2 -iter "$iter" -md "$prf" -S "$salt" -P -pass env:SHENC_PW 2>/dev/null) || return 1
    k1=$(printf '%s\n' "$out" | parse_key) || return 1
    [ "${#k1}" -eq 64 ] || return 1
    ip=$(pad_fmt "$k1" 54); op=$(pad_fmt "$k1" 92)
    if [ "$ver" = 1 ]; then
      enc=$(printf '%s' 'shenc-enc-v1'   | hmac_stdin "$ip" "$op") || return 1
      mac=$(printf '%s' 'shenc-mac-v1'   | hmac_stdin "$ip" "$op") || return 1
      chk=$(printf '%s' 'shenc-check-v1' | hmac_stdin "$ip" "$op") || return 1
    else
      enc=$(printf '%s' 'shenc2-enc-v1'   | hmac_stdin "$ip" "$op") || return 1
      mac=$(printf '%s' 'shenc2-mac-v1'   | hmac_stdin "$ip" "$op") || return 1
      chk=$(printf '%s' 'shenc2-check-v1' | hmac_stdin "$ip" "$op") || return 1
    fi
    chk=${chk:0:32}
    mip=$(pad_fmt "$mac" 54); mop=$(pad_fmt "$mac" 92)
    if [ "$CTX_N" -ge "$CTX_MAX" ]; then ctx_clear; fi
    CTX_ID[$CTX_N]=$id; CTX_ENC[$CTX_N]=$enc; CTX_MIPAD[$CTX_N]=$mip; CTX_MOPAD[$CTX_N]=$mop
    CTX_CHECK[$CTX_N]=$chk; CTX_MD[$CTX_N]=$prf; CTX_VER[$CTX_N]=$ver
    CTX_N=$(( CTX_N + 1 ))
    C_ENC=$enc; C_MIPAD=$mip; C_MOPAD=$mop; C_CHECK=$chk; C_MD=$prf
  fi
  C_SALT=$salt; C_ITER=$iter; C_VER=$ver
  if [ "$ver" = 1 ]; then
    C_MAGIC=$MAGIC1; C_FILE_ITER=$FILE_ITER1
  else
    C_FILE_ITER=$FILE_ITER2
    if [ "$prf" = sha512 ]; then C_MAGIC=$MAGIC2; else C_MAGIC=$MAGIC3; fi
  fi
  C_HDR="$C_MAGIC$(printf '%08x' "$iter")$salt$C_CHECK"
  return 0
}

# copy time stamps / owner / mode of the original, then atomically replace it
finish_replace() {   # $1 tmp  $2 original  $3 mode  $4 owner
  local cur
  touch -r "$2" "$1" 2>/dev/null
  if [ "$(id -u)" = 0 ]; then chown "$4" "$1" 2>/dev/null; fi
  if ! chmod "$3" "$1" 2>/dev/null; then
    cur=$(file_meta "$1"); cur=${cur#* }; cur=${cur%% *}
    [ "$cur" = "$3" ] || return 1
  fi
  mv -f -- "$1" "$2" || return 1
  return 0
}

# parse_header <file> [fast]
# 0 = valid SHENC header (PH_VER PH_PRF PH_ITER PH_SALT PH_CHK set)
# 2 = starts with SHENC but the header is damaged
# 1 = not a SHENC file
parse_header() {
  local f=$1 mode=$2
  PH_RAW=''; PH_VER=''; PH_PRF=''; PH_ITERHEX=''; PH_SALT=''; PH_CHK=''; PH_ITER=0
  if [ "$mode" = fast ]; then
    IFS= read -r -n "$HDR_LEN" PH_RAW < "$f" 2>/dev/null
  else
    PH_RAW=$( { head -c "$HDR_LEN" < "$f" | tr -d '\000'; } 2>/dev/null )
  fi
  if [ "${#PH_RAW}" -lt 8 ]; then return 1; fi
  case ${PH_RAW:0:8} in
    "$MAGIC1") PH_VER=1; PH_PRF=sha256 ;;
    "$MAGIC2") PH_VER=2; PH_PRF=sha512 ;;
    "$MAGIC3") PH_VER=2; PH_PRF=sha256 ;;
    *) return 1 ;;
  esac
  [ "${#PH_RAW}" -eq 64 ] || return 2
  PH_ITERHEX=${PH_RAW:8:8}
  PH_SALT=${PH_RAW:16:16}
  PH_CHK=${PH_RAW:32:32}
  if ! is_hex "$PH_ITERHEX" || ! is_hex "$PH_SALT" || ! is_hex "$PH_CHK"; then return 2; fi
  PH_ITER=$(( 16#$PH_ITERHEX ))
  if [ "$PH_ITER" -lt 100000 ] || [ "$PH_ITER" -gt 50000000 ]; then return 2; fi
  return 0
}
#---------------------------------------------------------------------
# safety: refuse system locations and anything that contains this script
#---------------------------------------------------------------------
is_protected() {
  local p=$1 x
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do p=${p%/}; done
  for x in / /bin /boot /cores /dev /etc /home /lib /lib32 /lib64 /libx32 /media /mnt /opt /proc /root /run /sbin /srv /sys /tmp /usr /var \
           /Users /Volumes /System /Library /Applications /private /private/tmp /private/var /private/etc \
           "${HOME:-/nonexistent-home}" "${HOME:-/nonexistent-home}/Library"; do
    if [ "$p" = "$x" ]; then return 0; fi
  done
  for x in /bin /boot /dev /etc /lib /lib32 /lib64 /libx32 /proc /run /sbin /sys /usr /System /Library /Applications \
           /private/etc /private/var/db; do
    case $p in "$x"/*) return 0 ;; esac
  done
  return 1
}

count_nul() {
  local n
  n=$(tr -cd '\000' < "$1" | wc -c)
  n=$(( n + 0 ))
  printf '%s\n' "$n"
}

# split the scanned paths round-robin into one list per worker
scan_lists() {
  local j fd n f src="$WORK/all" links="$WORK/links"
  rm -f -- "$src" "$links" "$WORK/find.err" "$WORK"/list.* "$WORK"/prog.* "$WORK"/stat.* "$WORK"/count.* 2>/dev/null
  : > "$WORK/find.err"
  if [ "$SC_ISFILE" = 1 ]; then
    printf '%s\0' "$SC_ROOT" > "$src" || return 1
    : > "$links"
  else
    find "$SC_ROOT" -type f -print0 > "$src" 2> "$WORK/find.err"
    find "$SC_ROOT" -type l -print0 > "$links" 2>/dev/null
  fi
  N_TOTAL=$(count_nul "$src")
  case $N_TOTAL in ''|*[!0-9]*) N_TOTAL=0 ;; esac
  N_LINKS=$(count_nul "$links")
  case $N_LINKS in ''|*[!0-9]*) N_LINKS=0 ;; esac
  # total plaintext bytes (used for byte-accurate progress on huge files)
  if [ "$SC_ISFILE" = 1 ]; then
    TOTAL_BYTES=$(file_size "$SC_ROOT" 2>/dev/null)
  elif [ "$N_TOTAL" -gt 0 ]; then
    if [ "$STAT_FLAVOR" = gnu ]; then
      TOTAL_BYTES=$(xargs -0 stat -c '%s' < "$src" 2>/dev/null | awk '{s+=$1} END{printf "%.0f\n", s}')
    else
      TOTAL_BYTES=$(xargs -0 stat -f '%z' < "$src" 2>/dev/null | awk '{s+=$1} END{printf "%.0f\n", s}')
    fi
  else
    TOTAL_BYTES=0
  fi
  case $TOTAL_BYTES in ''|*[!0-9]*) TOTAL_BYTES=0 ;; esac
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    eval "exec $(( 10 + j ))>\"\$WORK/list.$j\"" || return 1
    j=$(( j + 1 ))
  done
  n=0
  while IFS= read -r -d '' f; do
    fd=$(( 10 + n ))
    printf '%s\0' "$f" >&$fd || return 1
    n=$(( (n + 1) % JOBS ))
  done < "$src"
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    eval "exec $(( 10 + j ))>&-"
    j=$(( j + 1 ))
  done
  return 0
}

#---------------------------------------------------------------------
# per-file operations.  $RESULT gets a status, $ERRMSG a human reason.
# A failure here never stops the run: the worker records it and goes on.
#---------------------------------------------------------------------
encrypt_file() {   # uses the context set by ctx_use
  local f=$1 dir tmp tag rc size nl mode owner m
  RESULT=''; ERRMSG=''; PROC_SIZE=0
  if [ ! -r "$f" ]; then ERRMSG='file is not readable (permission denied)'; return 1; fi
  case $f in "$SELF") RESULT=self; return 0 ;; esac
  case ${f##*/} in .shenc-tmp.????????) RESULT=temp; return 0 ;; esac
  meta=$(file_meta "$f") || { ERRMSG='cannot read file attributes'; return 1; }
  set -- $meta
  nl=$1; mode=$2; owner=$3; size=$4
  case $size in ''|*[!0-9]*) ERRMSG='cannot read file attributes'; return 1 ;; esac
  case $mode in ''|*[!0-7]*) ERRMSG='cannot read file attributes'; return 1 ;; esac
  PROC_SIZE=$size
  if [ "$nl" -gt 1 ] 2>/dev/null; then RESULT=hardlink; return 0; fi
  m=''
  IFS= read -r -n 8 m < "$f" 2>/dev/null
  case $m in
    "$VBSMAGIC") RESULT=vbs; return 0 ;;
    "$MAGIC1"|"$MAGIC2"|"$MAGIC3")
      if [ "$size" -lt "$MIN_ENC" ]; then
        RESULT=corrupt; ERRMSG='starts like an encrypted file but is too short (truncated?)'; return 0
      fi
      parse_header "$f" fast
      if [ $? -eq 0 ]; then RESULT=already; return 0; fi
      RESULT=corrupt; ERRMSG='encrypted-file header is damaged'; return 0 ;;
  esac
  dir=${f%/*}; [ -n "$dir" ] || dir=/
  tmp=$(mktemp "$dir/.shenc-tmp.XXXXXXXX" 2>/dev/null) || { ERRMSG='cannot create a temp file in this folder (write permission or disk full?)'; return 1; }
  if [ -n "$WORK" ] && [ -n "$WJ" ] && [ "$size" -ge "$BIG_FILE" ]; then
    printf '%s\0' "$tmp" > "$WORK/cur.$WJ" 2>/dev/null
  fi
  WTMP=$tmp; CURRENT_TMP=$tmp
  tag=$( { printf '%s\n' "$C_HDR"
           { SHENC_FK=$C_ENC "$OPENSSL" enc -aes-256-cbc -pbkdf2 -iter "$C_FILE_ITER" -md "$C_MD" -salt -pass env:SHENC_FK < "$f"; } 2>/dev/null
         } | tee "$tmp" | hmac_stdin "$C_MIPAD" "$C_MOPAD" ) 2>/dev/null
  rc=$?
  if [ "$rc" -ne 0 ] || [ "${#tag}" -ne "$TAG_LEN" ] || ! is_hex "$tag"; then
    ERRMSG='encryption failed (unreadable file, disk full or I/O error)'
    rm -f -- "$tmp"; WTMP=''; CURRENT_TMP=''; return 1
  fi
  if ! printf '%s' "$tag" >> "$tmp"; then
    ERRMSG='cannot write to the temp file (disk full?)'
    rm -f -- "$tmp"; WTMP=''; CURRENT_TMP=''; return 1
  fi
  if ! finish_replace "$tmp" "$f" "$mode" "$owner"; then
    ERRMSG='cannot replace the original file (immutable flag or permissions?)'
    rm -f -- "$tmp"; WTMP=''; CURRENT_TMP=''; return 1
  fi
  WTMP=''; CURRENT_TMP=''
  RESULT=ok
  return 0
}

decrypt_file() {   # $1 path  $2 password
  local f=$1 pw=$2 size nl mode owner m dir tmp body calc stored rc meta
  RESULT=''; ERRMSG=''; PROC_SIZE=0
  if [ ! -r "$f" ]; then ERRMSG='file is not readable (permission denied)'; return 1; fi
  case $f in "$SELF") RESULT=self; return 0 ;; esac
  case ${f##*/} in .shenc-tmp.????????) RESULT=temp; return 0 ;; esac
  meta=$(file_meta "$f") || { ERRMSG='cannot read file attributes'; return 1; }
  set -- $meta
  nl=$1; mode=$2; owner=$3; size=$4
  case $size in ''|*[!0-9]*) ERRMSG='cannot read file attributes'; return 1 ;; esac
  case $mode in ''|*[!0-7]*) ERRMSG='cannot read file attributes'; return 1 ;; esac
  PROC_SIZE=$size
  if [ "$nl" -gt 1 ] 2>/dev/null; then RESULT=hardlink; return 0; fi
  m=''
  IFS= read -r -n 8 m < "$f" 2>/dev/null
  case $m in "$VBSMAGIC") RESULT=vbs; return 0 ;; esac
  case $m in
    "$MAGIC1"|"$MAGIC2"|"$MAGIC3")
      if [ "$size" -lt "$MIN_ENC" ]; then
        RESULT=corrupt; ERRMSG='starts like an encrypted file but is too short (truncated?)'; return 0
      fi
      parse_header "$f" fast
      rc=$?
      if [ "$rc" -ne 0 ]; then RESULT=corrupt; ERRMSG='encrypted-file header is damaged'; return 0; fi ;;
    *) RESULT=notenc; return 0 ;;
  esac
  if ! ctx_use "$pw" "$PH_SALT" "$PH_ITER" "$PH_PRF" "$PH_VER"; then
    ERRMSG='key derivation failed (openssl error)'; return 1
  fi
  if [ "$PH_CHK" != "$C_CHECK" ]; then RESULT=badpw; return 0; fi
  body=$(( size - TAG_LEN ))
  calc=$( { head -c "$body" < "$f"; } 2>/dev/null | hmac_stdin "$C_MIPAD" "$C_MOPAD" )
  rc=$?
  stored=$( { tail -c "$TAG_LEN" < "$f"; } 2>/dev/null )
  if [ "$rc" -ne 0 ] || [ "$calc" != "$stored" ]; then
    RESULT=corrupt; ERRMSG='integrity check failed (file is damaged or was modified)'; return 0
  fi
  dir=${f%/*}; [ -n "$dir" ] || dir=/
  tmp=$(mktemp "$dir/.shenc-tmp.XXXXXXXX" 2>/dev/null) || { ERRMSG='cannot create a temp file in this folder (write permission or disk full?)'; return 1; }
  if [ -n "$WORK" ] && [ -n "$WJ" ] && [ "$size" -ge "$BIG_FILE" ]; then
    printf '%s\0' "$tmp" > "$WORK/cur.$WJ" 2>/dev/null
  fi
  WTMP=$tmp; CURRENT_TMP=$tmp
  { head -c "$body" < "$f" | tail -c +$(( HDR_LEN + 1 )) \
      | SHENC_FK="$C_ENC" "$OPENSSL" enc -d -aes-256-cbc -pbkdf2 -iter "$C_FILE_ITER" -md "$C_MD" -pass env:SHENC_FK > "$tmp"; } 2>/dev/null
  rc=$?
  if [ "$rc" -ne 0 ]; then
    ERRMSG='decryption failed (bad padding, disk full or I/O error)'
    rm -f -- "$tmp"; WTMP=''; CURRENT_TMP=''; return 1
  fi
  if ! finish_replace "$tmp" "$f" "$mode" "$owner"; then
    ERRMSG='cannot replace the original file (immutable flag or permissions?)'
    rm -f -- "$tmp"; WTMP=''; CURRENT_TMP=''; return 1
  fi
  WTMP=''; CURRENT_TMP=''
  RESULT=ok
  return 0
}
#---------------------------------------------------------------------
# parallel engine: one persistent worker per list, bounded progress
#---------------------------------------------------------------------
worker() {
  local j=$1 f rc prev bytes=0
  local ok=0 already=0 hard=0 vbs=0 notenc=0 badpw=0 corrupt=0 failed=0 selfn=0 tempn=0
  WTMP=''
  trap 'if [ -n "${WTMP:-}" ]; then rm -f -- "$WTMP"; fi; if [ -n "${tmp:-}" ]; then rm -f -- "$tmp"; fi' EXIT
  trap 'if [ -n "${WTMP:-}" ]; then rm -f -- "$WTMP"; fi; if [ -n "${tmp:-}" ]; then rm -f -- "$tmp"; fi; exit 143' TERM INT HUP
  exec 8>>"$WORK/stat.$j" 9>>"$WORK/prog.$j" || return 1
  WJ=$j
  : > "$WORK/cur.$j"
  printf '0\n' > "$WORK/done.$j"
  while IFS= read -r -d '' f; do
    if [ "$MODE" = encrypt ]; then
      encrypt_file "$f"; rc=$?
    else
      decrypt_file "$f" "$PC_PW"; rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
      failed=$(( failed + 1 ))
      printf 'F\t%s\t%s\0' "$f" "${ERRMSG:-unknown error}" >&8
    else
      case $RESULT in
        ok)      ok=$(( ok + 1 )) ;;
        already) already=$(( already + 1 )) ;;
        hardlink) hard=$(( hard + 1 ))
                 printf 'H\t%s\t%s\0' "$f" 'has several hard links; skipped so no plaintext copy is left under another name' >&8 ;;
        vbs)     vbs=$(( vbs + 1 )) ;;
        notenc)  notenc=$(( notenc + 1 )) ;;
        badpw)   badpw=$(( badpw + 1 ))
                 printf 'B\t%s\t%s\0' "$f" 'the password does not match this file (a different password may have been used)' >&8 ;;
        corrupt) corrupt=$(( corrupt + 1 ))
                 printf 'C\t%s\t%s\0' "$f" "${ERRMSG:-damaged or modified}" >&8 ;;
        self)    selfn=$(( selfn + 1 )) ;;
        temp)    tempn=$(( tempn + 1 )) ;;
        *)       failed=$(( failed + 1 ))
                 printf 'F\t%s\t%s\0' "$f" 'unexpected per-file result' >&8 ;;
      esac
    fi
    prev=$PROC_SIZE
    bytes=$(( bytes + prev ))
    printf '%s\n' "$bytes" > "$WORK/done.$j"
    if [ "$prev" -ge "$BIG_FILE" ]; then : > "$WORK/cur.$j"; fi
    printf '.' >&9
  done < "$WORK/list.$j"
  printf '%d %d %d %d %d %d %d %d %d %d\n' "$ok" "$already" "$vbs" "$notenc" "$badpw" "$corrupt" "$failed" "$selfn" "$tempn" "$hard" > "$WORK/count.$j"
  exec 8>&- 9>&-
  return 0
}

progress_bar() {
  local i=0 n=$(( $1 * 20 / 100 )) s=''
  while [ "$i" -lt 20 ]; do
    if [ "$i" -lt "$n" ]; then s="$s#"; else s="$s."; fi
    i=$(( i + 1 ))
  done
  printf '%s' "$s"
}

fmt_eta() { if [ "$1" -lt 0 ]; then printf -- '--:--'; else fmt_time "$1"; fi; }

# bytes completed by each worker + bytes already written by in-flight big files
progress_snapshot() {
  local j b db cf
  DONE_FILES=0; DONE_BYTES=0
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -f "$WORK/prog.$j" ]; then
      b=$(file_size "$WORK/prog.$j")
      case $b in ''|*[!0-9]*) b=0 ;; esac
      DONE_FILES=$(( DONE_FILES + b ))
    fi
    if [ -f "$WORK/done.$j" ]; then
      db=''
      IFS= read -r db < "$WORK/done.$j"
      case $db in ''|*[!0-9]*) db=0 ;; esac
      DONE_BYTES=$(( DONE_BYTES + db ))
    fi
    if [ -f "$WORK/cur.$j" ]; then
      cf=''
      IFS= read -r -d '' cf < "$WORK/cur.$j" 2>/dev/null
      if [ -n "$cf" ]; then
        b=$(file_size "$cf")
        case $b in ''|*[!0-9]*) b=0 ;; esac
        DONE_BYTES=$(( DONE_BYTES + b ))
      fi
    fi
    j=$(( j + 1 ))
  done
  return 0
}

# tty: refreshed once per second on one line.  not a tty: one line per 10 %.
show_progress() {
  local done=$1 doneb=$2 pct elapsed eta total
  [ "$N_TOTAL" -gt 0 ] || return 0
  [ "$QUIET" = 1 ] && return 0
  [ "$done" -gt "$N_TOTAL" ] && done=$N_TOTAL
  total=$TOTAL_BYTES
  if [ "$total" -gt 0 ]; then
    [ "$doneb" -lt 0 ] && doneb=0
    [ "$doneb" -gt "$total" ] && doneb=$total
    if [ "$done" -ge "$N_TOTAL" ]; then
      doneb=$total
      pct=100
    elif [ "$doneb" -le 92233720368547758 ]; then
      pct=$(( doneb * 100 / total ))
    else
      # avoid signed 64-bit overflow for files beyond ~92 PB
      pct=$(awk -v d="$doneb" -v t="$total" 'BEGIN{ p=int(d*100/t); if(p>100)p=100; print p }')
    fi
  else
    pct=$(( done * 100 / N_TOTAL ))
  fi
  [ "$pct" -gt 100 ] && pct=100
  [ "$pct" -lt 0 ] && pct=0
  elapsed=$(( SECONDS - RUN_START ))
  [ "$elapsed" -lt 0 ] && elapsed=0
  if [ "$total" -gt 0 ] && [ "$doneb" -gt 0 ] && [ "$elapsed" -gt 0 ]; then
    if [ "$total" -le $(( 9223372036854775807 / elapsed )) ]; then
      eta=$(( (total - doneb) * elapsed / doneb ))
    else
      eta=$(awk -v t="$total" -v d="$doneb" -v e="$elapsed" 'BEGIN{ v=int((t-d)*e/d); if(v<0)v=0; print v }')
    fi
  elif [ "$done" -gt 0 ] && [ "$elapsed" -gt 0 ]; then
    if [ "$N_TOTAL" -le $(( 9223372036854775807 / elapsed )) ]; then
      eta=$(( (N_TOTAL - done) * elapsed / done ))
    else
      eta=$(awk -v n="$N_TOTAL" -v d="$done" -v e="$elapsed" 'BEGIN{ v=int((n-d)*e/d); if(v<0)v=0; print v }')
    fi
  else
    eta=-1
  fi
  if [ -t 1 ]; then
    printf '\r%s [%s] %3d%%  %d/%d  %s  ETA %s  ' \
      "$LABEL" "$(progress_bar "$pct")" "$pct" "$done" "$N_TOTAL" "$(fmt_time "$elapsed")" "$(fmt_eta "$eta")"
  elif [ "$pct" -ge "$NEXT_PCT" ]; then
    printf '%s: %3d%%  %d/%d  elapsed %s  ETA %s\n' \
      "$LABEL" "$pct" "$done" "$N_TOTAL" "$(fmt_time "$elapsed")" "$(fmt_eta "$eta")"
    NEXT_PCT=$(( (pct / 10 + 1) * 10 ))
  fi
  return 0
}

run_workers() {
  local j p rc alive now last_draw
  RUN_START=$SECONDS
  WPIDS=()
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    : > "$WORK/prog.$j"
    : > "$WORK/stat.$j"
    rm -f -- "$WORK/count.$j" "$WORK/done.$j" "$WORK/cur.$j"
    j=$(( j + 1 ))
  done
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -s "$WORK/list.$j" ]; then
      worker "$j" &
      WPIDS[$j]=$!
    fi
    j=$(( j + 1 ))
  done
  if [ "$QUIET" != 1 ]; then
    NEXT_PCT=10
    last_draw=-1
    while :; do
      alive=0
      j=0
      while [ "$j" -lt "$JOBS" ]; do
        p=${WPIDS[$j]:-}
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then alive=1; fi
        j=$(( j + 1 ))
      done
      progress_snapshot
      [ "$alive" = 1 ] || break
      now=$SECONDS
      if [ "$now" != "$last_draw" ]; then
        show_progress "$DONE_FILES" "$DONE_BYTES"
        last_draw=$now
      fi
      sleep 0.2 2>/dev/null || sleep 1
    done
  fi
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    p=${WPIDS[$j]:-}
    if [ -n "$p" ]; then
      wait "$p"; rc=$?
      [ "$rc" -ne 0 ] && WORKER_FAIL=1
    fi
    j=$(( j + 1 ))
  done
  TOTAL_ELAPSED=$(( SECONDS - RUN_START ))
  WPIDS=()
  progress_snapshot
  show_progress "$DONE_FILES" "$DONE_BYTES"
  if [ "$QUIET" != 1 ] && [ -t 1 ]; then printf '\n'; fi
  return 0
}

summarize() {
  local j a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 b done
  N_OK=0; N_ALREADY=0; N_HARD=0; N_VBS=0; N_NOTENC=0; N_BADPW=0; N_CORRUPT=0; N_FAILED=0; N_SELF=0; N_TEMP=0
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -f "$WORK/count.$j" ]; then
      a1=0; a2=0; a3=0; a4=0; a5=0; a6=0; a7=0; a8=0; a9=0; a10=0
      read a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 < "$WORK/count.$j"
      N_OK=$(( N_OK + ${a1:-0} ))
      N_ALREADY=$(( N_ALREADY + ${a2:-0} ))
      N_VBS=$(( N_VBS + ${a3:-0} ))
      N_NOTENC=$(( N_NOTENC + ${a4:-0} ))
      N_BADPW=$(( N_BADPW + ${a5:-0} ))
      N_CORRUPT=$(( N_CORRUPT + ${a6:-0} ))
      N_FAILED=$(( N_FAILED + ${a7:-0} ))
      N_SELF=$(( N_SELF + ${a8:-0} ))
      N_TEMP=$(( N_TEMP + ${a9:-0} ))
      N_HARD=$(( N_HARD + ${a10:-0} ))
    fi
    j=$(( j + 1 ))
  done
  done=0
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -f "$WORK/prog.$j" ]; then
      b=$(file_size "$WORK/prog.$j")
      case $b in ''|*[!0-9]*) b=0 ;; esac
      done=$(( done + b ))
    fi
    j=$(( j + 1 ))
  done
  N_UNPROC=$(( N_TOTAL - done ))
  [ "$N_UNPROC" -lt 0 ] && N_UNPROC=0
  return 0
}

# print every recorded failure (path + cause) after the run
print_group() {   # code  title  colour(red|yellow)
  local code=$1 title=$2 colour=$3 j=0 rec rest path msg shown=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -f "$WORK/stat.$j" ]; then
      while IFS= read -r -d '' rec; do
        case $rec in
          "$code"$'\t'*)
            rest=${rec#*$'\t'}
            case $rest in
              *$'\t'*) msg=${rest##*$'\t'}; path=${rest%$'\t'*} ;;
              *)       path=$rest; msg='' ;;
            esac
            if [ "$shown" = 0 ]; then
              say ""
              if [ "$colour" = red ]; then bad "$title"; else warn "$title"; fi
              shown=1
            fi
            say "  $(disp "$path")"
            if [ -n "$msg" ]; then say "      cause: $msg"; fi
            ;;
        esac
      done < "$WORK/stat.$j"
    fi
    j=$(( j + 1 ))
  done
}

print_summary() {
  local line skipped
  [ "$QUIET" = 1 ] && return 0
  skipped=$(( N_ALREADY + N_VBS + N_NOTENC + N_SELF + N_TEMP + N_HARD ))
  say ""
  say "------------------------------------------------------------"
  say "Finished in $(fmt_time "$TOTAL_ELAPSED")."
  if [ "$MODE" = encrypt ]; then
    say "  files encrypted        : $N_OK"
  else
    say "  files decrypted        : $N_OK"
  fi
  say "  skipped (total)        : $skipped"
  [ "$N_ALREADY" -gt 0 ] && say "      already encrypted  : $N_ALREADY"
  [ "$N_HARD" -gt 0 ]    && say "      several hard links : $N_HARD (left unchanged)"
  [ "$N_VBS" -gt 0 ]     && say "      Windows VBSENC01   : $N_VBS (this script cannot read that format)"
  [ "$N_NOTENC" -gt 0 ]  && say "      not encrypted      : $N_NOTENC"
  [ "$N_TEMP" -gt 0 ]    && say "      leftover .shenc-tmp: $N_TEMP"
  [ "$N_SELF" -gt 0 ]    && say "      this script itself : $N_SELF"
  say "  wrong password         : $N_BADPW"
  say "  corrupt / modified     : $N_CORRUPT"
  say "  failed (I/O, perms)    : $N_FAILED"
  if [ "$N_UNPROC" -gt 0 ]; then warn "  not processed (a worker stopped): $N_UNPROC"; fi
  if [ "$TOTAL_BYTES" -gt 0 ]; then
    say "  data processed         : $(human_bytes "$TOTAL_BYTES")"
    if [ "$TOTAL_ELAPSED" -gt 0 ] && [ $(( TOTAL_BYTES / TOTAL_ELAPSED )) -gt 0 ]; then
      say "  throughput             : $(human_bytes $(( TOTAL_BYTES / TOTAL_ELAPSED )))/s"
    fi
  fi
  if [ "$TOTAL_ELAPSED" -gt 0 ]; then say "  speed                  : $(( N_OK / TOTAL_ELAPSED )) files/s"; fi
  print_group F "FAILED - these files were left unchanged:" red
  print_group C "CORRUPT or MODIFIED - left unchanged (integrity check failed):" red
  print_group B "WRONG PASSWORD - these files were left unchanged:" yellow
  print_group H "SKIPPED - hard-linked files left unchanged:" yellow
  if [ -s "$WORK/find.err" ]; then
    say ""
    warn "Some folders could not be read (their files were NOT processed):"
    while IFS= read -r line; do warn "  $line"; done < "$WORK/find.err"
  fi
  return 0
}

summary_exit_code() {
  local rc=$EX_OK
  if [ "$N_FAILED" -gt 0 ] || [ "$N_CORRUPT" -gt 0 ] || [ "$N_UNPROC" -gt 0 ] || [ "$WORKER_FAIL" = 1 ]; then
    rc=$EX_FAILED
  fi
  if [ "$rc" -eq 0 ] && [ "$N_OK" -eq 0 ] && [ "$N_BADPW" -gt 0 ]; then rc=$EX_BADPW; fi
  return "$rc"
}
#---------------------------------------------------------------------
# password handling
#   PasswordCheck asks for the password for both modes.
#   On decrypt it proves the password against real file headers first;
#   only a match sends SafeCheck the green light.
#---------------------------------------------------------------------
pc_has_headers() {
  local j=0 f m seen=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -f "$WORK/list.$j" ]; then
      while IFS= read -r -d '' f; do
        m=''
        IFS= read -r -n 8 m < "$f" 2>/dev/null
        case $m in
          "$MAGIC1"|"$MAGIC2"|"$MAGIC3") return 0 ;;
        esac
        seen=$(( seen + 1 ))
        [ "$seen" -ge "$VERIFY_SCAN" ] && return 1
      done < "$WORK/list.$j"
    fi
    j=$(( j + 1 ))
  done
  return 1
}

pc_verify() {   # $1 password -> 0 match, 1 no match, 3 KDF error, 4 only damaged headers
  local pw=$1 j f rc new=0 seen=0 valid=0
  PC_SAW_BAD=0; PC_TOO_MANY=0
  j=0
  while [ "$j" -lt "$JOBS" ]; do
    if [ -f "$WORK/list.$j" ]; then
      while IFS= read -r -d '' f; do
        parse_header "$f" fast
        rc=$?
        if [ "$rc" -ne 0 ]; then
          case ${PH_RAW:0:8} in
            "$MAGIC1"|"$MAGIC2"|"$MAGIC3") PC_SAW_BAD=1 ;;
          esac
        fi
        if [ "$rc" -eq 0 ]; then
          valid=1
          if ! ctx_use "$pw" "$PH_SALT" "$PH_ITER" "$PH_PRF" "$PH_VER"; then return 3; fi
          if [ "$CTX_HIT" = 0 ]; then
            new=$(( new + 1 ))
            if [ "$new" -gt "$VERIFY_KDF" ]; then PC_TOO_MANY=1; return 1; fi
          fi
          if [ "$PH_CHK" = "$C_CHECK" ]; then return 0; fi
          seen=$(( seen + 1 ))
          if [ "$seen" -ge "$VERIFY_SCAN" ]; then PC_TOO_MANY=1; return 1; fi
        fi
      done < "$WORK/list.$j"
    fi
    j=$(( j + 1 ))
  done
  if [ "$valid" -eq 0 ] && [ "$PC_SAW_BAD" = 1 ]; then return 4; fi
  return 1
}

PasswordCheck() {
  local tries=0 p1 p2 rc
  if [ "$MODE" = encrypt ]; then
    while [ "$tries" -lt "$PW_TRIES" ]; do
      tries=$(( tries + 1 ))
      read_secret "Choose a password (2-20+ characters, any characters): "
      p1=$SECRET; SECRET=''
      if [ "${#p1}" -lt "$PW_MIN" ]; then
        bad "Too short: use at least $PW_MIN characters. Try again."
        p1=''; continue
      fi
      if [ "${#p1}" -gt "$PW_MAX" ]; then
        bad "Too long (over $PW_MAX bytes is not accepted). Try again."
        p1=''; continue
      fi
      read_secret "Re-enter the password: "
      p2=$SECRET; SECRET=''
      if [ "$p1" != "$p2" ]; then
        bad "The passwords do not match. Try again."
        p1=''; p2=''; continue
      fi
      PC_PW=$p1; p1=''; p2=''
      if [ "${#PC_PW}" -lt 12 ]; then
        warn "Tip: 12+ characters is much stronger. Your password is accepted."
      fi
      ok "Password accepted."
      return 0
    done
    bad "No password was set. Nothing was changed."
    return $EX_CANCEL
  fi

  if ! pc_has_headers; then
    say "No encrypted files (SHENC format) were found here. Nothing to decrypt."
    say "(Windows VBSENC01 files cannot be decrypted by this script.)"
    SC_EMPTY=1
    return 0
  fi
  while [ "$tries" -lt "$PW_TRIES" ]; do
    tries=$(( tries + 1 ))
    read_secret "Enter password: "
    p1=$SECRET; SECRET=''
    if [ -z "$p1" ]; then bad "Empty password. Try again."; continue; fi
    if [ "${#p1}" -gt "$PW_MAX" ]; then bad "Too long (over $PW_MAX bytes is not accepted)."; p1=''; continue; fi
    say "Checking the password against the encrypted files..."
    pc_verify "$p1"; rc=$?
    case $rc in
      0) PC_PW=$p1; p1=''; ok "Password verified against the encrypted files."; return 0 ;;
      3) p1=''; bad "Key derivation failed (openssl error). Nothing was changed."; return $EX_DEPS ;;
      4) PC_PW=$p1; p1=''
         warn "The encrypted files found here have damaged headers, so the password cannot be checked."
         warn "Continuing: those files will be reported at the end and left unchanged."
         return 0 ;;
      *)
        p1=''
        if [ "$PC_TOO_MANY" = 1 ]; then
          bad "Wrong password (no match in the files checked)."
        else
          bad "Wrong password (it does not match the encrypted files)."
        fi
        ;;
    esac
  done
  bad "Too many wrong attempts. Nothing was changed."
  return $EX_BADPW
}

#---------------------------------------------------------------------
# SafeCheck: the single gate for tty, target, safe location, word key
# and password.  It calls PasswordCheck for the green light.
#---------------------------------------------------------------------
SafeCheck() {
  local ans rc
  SC_EMPTY=0; SC_ISFILE=0; N_TOTAL=0; N_LINKS=0
  ( : </dev/tty ) 2>/dev/null || { bad "This tool needs an interactive terminal (it asks for the password there)."; return $EX_CANCEL; }
  if [ -z "$TARGET" ]; then usage; return $EX_CANCEL; fi

  if [ -L "$TARGET" ]; then
    bad "Target is a symbolic link; give the real path: $TARGET"; return $EX_PATH
  fi
  if [ -f "$TARGET" ]; then
    SC_ISFILE=1
    if [ ! -r "$TARGET" ]; then bad "Refusing: file is not readable: $TARGET"; return $EX_PATH; fi
  elif [ ! -d "$TARGET" ]; then
    bad "Not found: $TARGET"; return $EX_PATH
  fi
  SC_ROOT=$(abspath "$TARGET") || { bad "Cannot resolve path: $TARGET"; return $EX_PATH; }
  if [ "$MODE" = encrypt ]; then
    if [ "$SC_ROOT" = "$SELF" ]; then
      bad "Refusing: the target is the running script itself: $SC_ROOT"; return $EX_PATH
    fi
    case $SELF in
      "$SC_ROOT"/*) bad "Refusing: this folder contains the running script, so encrypting it would hide the tool itself: $SC_ROOT"; return $EX_PATH ;;
    esac
  fi
  if is_protected "$SC_ROOT"; then
    bad "Refusing: protected system location: $SC_ROOT"; return $EX_PATH
  fi
  if [ "$SC_ISFILE" = 0 ] && { [ ! -r "$SC_ROOT" ] || [ ! -x "$SC_ROOT" ]; }; then
    bad "Refusing: folder is not readable/searchable: $SC_ROOT"; return $EX_PATH
  fi

  WORK=$(mktemp -d "${TMPDIR:-/tmp}/shenc.XXXXXXXX") || { bad "Cannot create a work folder in ${TMPDIR:-/tmp}"; return $EX_DEPS; }
  say "Scanning..."
  if ! scan_lists; then bad "Cannot prepare the file list (work folder error)."; return $EX_DEPS; fi
  say ""
  say "Target : $(disp "$SC_ROOT")"
  say "Files  : $N_TOTAL"
  say "Workers: $JOBS"
  if [ "$N_LINKS" -gt 0 ]; then warn "Symlinks (not followed, NOT processed): $N_LINKS"; fi
  if [ -s "$WORK/find.err" ]; then warn "Some folders could not be read (see the end of the run)."; fi
  if [ "$N_TOTAL" -eq 0 ]; then say "Nothing to do."; SC_EMPTY=1; return 0; fi

  say ""
  say "Checking the crypto engine on temporary data (openssl: $OPENSSL_VER)..."
  if ! self_test; then
    bad "Self-test FAILED. Nothing was changed."
    return $EX_SELFTEST
  fi
  say "Self-test passed."

  if [ "$MODE" = encrypt ]; then
    say "Action : ENCRYPT in place (AES-256 + HMAC-SHA256, $JOBS parallel workers)."
    warn "WARNING: no backup copy is made. If you lose the password the data cannot be recovered."
    ans=''
    IFS= read -r -p "Type $WORD_KEY to continue: " ans </dev/tty
    if [ "$ans" != "$WORD_KEY" ]; then say "Cancelled. Nothing was changed."; return $EX_CANCEL; fi
    say ""
    PasswordCheck; rc=$?
    [ "$rc" -eq 0 ] || return "$rc"
    say "Deriving the key (PBKDF2-$NEW_PRF, $NEW_ITER iterations)..."
    RUN_SALT=$("$OPENSSL" rand -hex 8) || { bad "openssl rand failed."; return $EX_DEPS; }
    if ! ctx_use "$PC_PW" "$RUN_SALT" "$NEW_ITER" "$NEW_PRF" 2; then
      bad "Key derivation failed (openssl error). Nothing was changed."; return $EX_DEPS
    fi
    ok "Keys ready. Starting encryption."
  else
    say "Action : DECRYPT in place (the password is verified before anything is changed)."
    say ""
    PasswordCheck; rc=$?
    [ "$rc" -eq 0 ] || return "$rc"
    [ "$SC_EMPTY" = 1 ] && return 0
    ok "Starting decryption."
  fi
  return 0
}
#---------------------------------------------------------------------
# dependencies and worker count
#---------------------------------------------------------------------
check_deps() {
  local f
  for f in find head tail tee wc tr touch mktemp stat chmod mv cmp dd cksum id cat cp rm sleep mkdir awk xargs; do
    if ! command -v "$f" >/dev/null 2>&1; then
      bad "Required tool not found: $f"
      return 1
    fi
  done
  return 0
}

compute_jobs() {
  local c=${SHENC_JOBS:-}
  case $c in
    '') ;;
    *[!0-9]*) bad "SHENC_JOBS must be a whole number (1-$MAX_JOBS)."; exit $EX_CANCEL ;;
    *)  [ "$c" -lt 1 ] && c=1
        [ "$c" -gt "$MAX_JOBS" ] && c=$MAX_JOBS
        JOBS=$c; return 0 ;;
  esac
  c=$(getconf _NPROCESSORS_ONLN 2>/dev/null)
  case $c in ''|*[!0-9]*) c=$(sysctl -n hw.ncpu 2>/dev/null) ;; esac
  case $c in ''|*[!0-9]*) c=$(nproc 2>/dev/null) ;; esac
  case $c in ''|*[!0-9]*) c=1 ;; esac
  if [ "$c" -gt 4 ]; then c=$(( c - 1 )); fi
  [ "$c" -lt 1 ] && c=1
  [ "$c" -gt "$MAX_JOBS" ] && c=$MAX_JOBS
  JOBS=$c
  return 0
}

#---------------------------------------------------------------------
# self-test: known-answer tests + real round trips + a small parallel run
#---------------------------------------------------------------------
self_test() {
  local d f ref n why='' bad=0 pwA='self-test password A' pwB='self-test password B' salt
  local pd pn name pf keepJ keepM keepS keepP keepQ before after
  local keepW keepR keepF keepN keepL keepT
  keepW=$WORK; keepR=$SC_ROOT; keepF=$SC_ISFILE; keepN=$N_TOTAL; keepL=$N_LINKS; keepT=$TOTAL_BYTES
  d=$(mktemp -d "${TMPDIR:-/tmp}/shenc-selftest.XXXXXXXX") || { bad "self-test: cannot create a temporary folder"; return 1; }
  salt=$("$OPENSSL" rand -hex 8) || { rm -rf "$d"; bad "self-test: openssl rand failed"; return 1; }
  ctx_clear
  for n in 0 1 15 16 17 100 1000 65535 65536 100001; do
    f="$d/t$n.bin"; ref="$d/t$n.ref"
    if [ "$n" -eq 0 ]; then
      : > "$f"
    else
      "$OPENSSL" rand -out "$f" "$n" || { why="cannot create test data (size $n)"; bad=1; break; }
    fi
    cp "$f" "$ref" || { why="cannot copy test data (size $n)"; bad=1; break; }
    if ! ctx_use "$pwA" "$salt" "$NEW_ITER" "$NEW_PRF" 2; then
      why='key derivation'; bad=1; break
    fi
    encrypt_file "$f"
    if [ "$RESULT" != ok ]; then why="encrypt size $n ($ERRMSG)"; bad=1; break; fi
    if [ "$(( $(file_size "$f") ))" -ne "$(( HDR_LEN + 16 + (n / 16 + 1) * 16 + TAG_LEN ))" ]; then
      why="encrypted size is wrong for size $n"; bad=1; break
    fi
    if [ "$n" -gt 0 ] && cmp -s "$f" "$ref"; then why="file was not changed (size $n)"; bad=1; break; fi
    encrypt_file "$f"
    if [ "$RESULT" != already ]; then why="double-encrypt guard failed (size $n)"; bad=1; break; fi
    before=$(cksum < "$f")
    decrypt_file "$f" "$pwB"
    if [ "$RESULT" != badpw ]; then why="wrong-password detection failed (size $n)"; bad=1; break; fi
    after=$(cksum < "$f")
    if [ "$before" != "$after" ]; then why="file changed after a wrong password (size $n)"; bad=1; break; fi
    decrypt_file "$f" "$pwA"
    if [ "$RESULT" != ok ]; then why="decrypt size $n ($ERRMSG)"; bad=1; break; fi
    if ! cmp -s "$f" "$ref"; then why="round trip mismatch (size $n)"; bad=1; break; fi
  done
  if [ "$bad" -eq 0 ]; then
    f="$d/tamper.bin"
    "$OPENSSL" rand -out "$f" 5000 || { why='cannot create tamper test data'; bad=1; }
    if [ "$bad" -eq 0 ]; then
      ctx_use "$pwA" "$salt" "$NEW_ITER" "$NEW_PRF" 2
      encrypt_file "$f"
      if [ "$RESULT" != ok ]; then
        why="tamper test could not encrypt ($ERRMSG)"; bad=1
      else
        printf '\377' | dd of="$f" bs=1 seek=300 conv=notrunc 2>/dev/null
        before=$(cksum < "$f")
        decrypt_file "$f" "$pwA"
        after=$(cksum < "$f")
        if [ "$RESULT" != corrupt ] || [ "$before" != "$after" ]; then why='tamper detection failed'; bad=1; fi
      fi
    fi
  fi

  # real parallel engine: hidden names, spaces, 4 workers, encrypt + decrypt
  if [ "$bad" -eq 0 ]; then
    pd="$d/par"
    mkdir -p "$pd/data" || { why='cannot create the parallel test folder'; bad=1; }
  fi
  if [ "$bad" -eq 0 ]; then
    pn=0
    while [ "$pn" -lt 24 ]; do
      case $pn in
        0) name='.hidden-zero' ;;
        1) name='name with spaces.bin' ;;
        *) name="f$pn.bin" ;;
      esac
      pf="$pd/data/$name"
      if [ "$pn" -eq 0 ]; then
        : > "$pf"
      else
        "$OPENSSL" rand -out "$pf" "$(( pn * 13 ))" || { why='cannot create parallel test data'; bad=1; break; }
      fi
      cp "$pf" "$pd/ref$pn.bin" || { why='cannot copy parallel test data'; bad=1; break; }
      pn=$(( pn + 1 ))
    done
  fi
  if [ "$bad" -eq 0 ]; then
    keepJ=$JOBS; keepM=$MODE; keepS=$SELF; keepP=$PC_PW; keepQ=$QUIET
    JOBS=4; SELF="$d/not-the-script"; PC_PW=$pwA; QUIET=1; MODE=encrypt
    PARENT_WORK=$keepW
    WORK="$pd/work"; mkdir "$WORK" || bad=1
    SC_ROOT="$pd/data"; SC_ISFILE=0
    if [ "$bad" -eq 0 ]; then
      if ! scan_lists; then why='parallel scan failed'; bad=1; fi
    fi
    if [ "$bad" -eq 0 ]; then
      ctx_use "$pwA" "$salt" "$NEW_ITER" "$NEW_PRF" 2 || { why='parallel key derivation'; bad=1; }
    fi
    if [ "$bad" -eq 0 ]; then
      run_workers
      summarize
      if [ "$N_OK" -ne 24 ] || [ "$N_FAILED" -ne 0 ]; then
        why="parallel encrypt (ok=$N_OK failed=$N_FAILED)"; bad=1
      fi
    fi
    if [ "$bad" -eq 0 ]; then
      MODE=decrypt; PC_PW=$pwA
      run_workers
      summarize
      if [ "$N_OK" -ne 24 ] || [ "$N_FAILED" -ne 0 ]; then
        why="parallel decrypt (ok=$N_OK failed=$N_FAILED)"; bad=1
      fi
    fi
    if [ "$bad" -eq 0 ]; then
      pn=0
      while [ "$pn" -lt 24 ]; do
        case $pn in
          0) name='.hidden-zero' ;;
          1) name='name with spaces.bin' ;;
          *) name="f$pn.bin" ;;
        esac
        if ! cmp -s "$pd/data/$name" "$pd/ref$pn.bin"; then why="parallel round trip ($name)"; bad=1; break; fi
        pn=$(( pn + 1 ))
      done
    fi
    WORK=$keepW; PARENT_WORK=''; JOBS=$keepJ; MODE=$keepM; SELF=$keepS; PC_PW=$keepP; QUIET=$keepQ
    SC_ROOT=$keepR; SC_ISFILE=$keepF; N_TOTAL=$keepN; N_LINKS=$keepL; TOTAL_BYTES=$keepT
  fi

  rm -rf "$d"
  ctx_clear
  PC_PW=''; SECRET=''; WTMP=''; CURRENT_TMP=''
  if [ "$bad" -ne 0 ]; then bad "Self-test failed: $why"; return 1; fi
  return 0
}
#---------------------------------------------------------------------
# main
#---------------------------------------------------------------------
main() {
  local SELFTEST_ONLY=0 rc
  while [ $# -gt 0 ]; do
    case $1 in
      --decrypt|-d) MODE=decrypt ;;
      --self-test)  SELFTEST_ONLY=1 ;;
      --help|-h)    usage; exit 0 ;;
      --version)    say "encrypt.sh $VERSION"; exit 0 ;;
      --)           shift; break ;;
      -*)           bad "Unknown option: $1"; usage; exit $EX_CANCEL ;;
      *)            if [ -n "$TARGET" ]; then
                      bad "Too many arguments. Put names that contain spaces in quotes."
                      usage; exit $EX_CANCEL
                    fi
                    TARGET=$1 ;;
    esac
    shift
  done
  if [ $# -gt 0 ]; then
    if [ -n "$TARGET" ] || [ $# -gt 1 ]; then bad "Too many arguments."; usage; exit $EX_CANCEL; fi
    TARGET=$1
  fi

  check_deps || exit $EX_DEPS
  if ! find_openssl; then
    die "No usable crypto toolchain found. Needs an openssl (OpenSSL 1.1.1+/3.x or LibreSSL 3.1+)
that passes the built-in tests (PBKDF2-HMAC-SHA256/SHA512, HMAC-SHA256, AES-256-CBC).
On macOS: brew install openssl@3     On Linux: install your distribution's openssl package." $EX_DEPS
  fi
  compute_jobs
  SELF=$(abspath "${BASH_SOURCE[0]}") || SELF=''

  if [ "$SELFTEST_ONLY" = 1 ]; then
    say "openssl : $OPENSSL"
    say "version : $OPENSSL_VER"
    say "PBKDF2  : $NEW_PRF, $NEW_ITER iterations"
    say "bash    : $BASH_VERSION   stat: $STAT_FLAVOR   workers: $JOBS"
    say "Running the self-test on temporary files under ${TMPDIR:-/tmp}..."
    if self_test; then
      ok "Self-test passed. This system can run encrypt.sh."
      exit $EX_OK
    fi
    exit $EX_SELFTEST
  fi

  if [ -z "$TARGET" ]; then usage; exit $EX_CANCEL; fi
  SafeCheck; rc=$?
  [ "$rc" -eq 0 ] || exit "$rc"
  [ "$SC_EMPTY" = 1 ] && exit $EX_OK
  [ "$N_TOTAL" -gt 0 ] || exit $EX_OK

  if [ "$MODE" = encrypt ]; then LABEL="Encrypting"; else LABEL="Decrypting"; fi
  run_workers
  summarize
  print_summary
  summary_exit_code
  exit $?
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
