#!/usr/bin/env bash
#
# ssh-harden.sh - Safe, idempotent OpenSSH server hardening for Debian 12
#
# Version : 1.0.0
# Target  : Debian 12 (bookworm), openssh-server (OpenSSH 9.2p1), systemd, ssh.service
#
# What it does
#   * Writes ONE managed drop-in: /etc/ssh/sshd_config.d/00-ssh-hardening.conf
#   * Leaves /etc/ssh/sshd_config untouched unless --fix-precedence is given
#     (then it prepends exactly one Include line, after taking a backup)
#   * Validates with `sshd -t`, verifies the effective configuration with
#     `sshd -T` (global, and per connection context with -C)
#   * Arms an automatic rollback timer (systemd-run) BEFORE reloading
#   * Reloads ssh.service, then checks service health
#   * Keeps the change only after the operator runs `--confirm ID` from a NEW
#     SSH session and sshd has logged a successful publickey login for the
#     administrator since the reload
#
# What it never does
#   Modify firewall rules, the SSH port, user passwords, host keys,
#   authorized_keys files, PAM, or any service other than ssh.service.
#
# Run `ssh-harden.sh --help` for usage and exit codes.

set -Eeuo pipefail
umask 077
export LC_ALL=C
PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
export PATH

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
readonly SCRIPT_NAME='ssh-harden'
readonly SCRIPT_VERSION='1.0.0'
readonly SSHD_BIN='/usr/sbin/sshd'
readonly SSH_DIR='/etc/ssh'
readonly MAIN_CONFIG='/etc/ssh/sshd_config'
readonly DROPIN_DIR='/etc/ssh/sshd_config.d'
readonly DROPIN_NAME='00-ssh-hardening.conf'
readonly DROPIN_PATH="${DROPIN_DIR}/${DROPIN_NAME}"
readonly BACKUP_ROOT='/var/backups/ssh-hardening'
readonly LOG_FILE='/var/log/ssh-hardening.log'
readonly LOCK_FILE='/run/ssh-hardening.lock'
readonly SERVICE='ssh.service'
readonly SOCKET_UNIT='ssh.socket'
readonly TIMER_PREFIX='ssh-hardening-rollback'
readonly MAX_INCLUDE_DEPTH=16
readonly ID_RE='^[0-9]{8}T[0-9]{6}Z-[0-9]+$'
readonly USER_RE='^[a-z_][a-z0-9_.-]{0,31}$'
readonly CTX_RE='^(user|host|addr|laddr|lport|rdomain)=[A-Za-z0-9._:@%-]+(,(user|host|addr|laddr|lport|rdomain)=[A-Za-z0-9._:@%-]+)*$'

# Exit codes
readonly E_OK=0          # success / nothing to do
readonly E_GENERAL=1     # unexpected internal error
readonly E_USAGE=2       # invalid command-line usage
readonly E_PRIV=3        # not running as root
readonly E_OS=4          # not Debian 12
readonly E_SSH=5         # OpenSSH/service/prerequisite problem
readonly E_PREFLIGHT=6   # lockout-safety pre-flight check failed
readonly E_CONFLICT=7    # precedence or Match-block conflict
readonly E_VALIDATE=8    # sshd -t rejected the configuration (reverted)
readonly E_VERIFY=9      # sshd -T effective values not compliant (reverted)
readonly E_HEALTH=10     # reload or post-reload health check failed (rolled back)
readonly E_DECLINED=11   # operator did not confirm prerequisites
readonly E_ROLLBACK=12   # rollback failed
readonly E_LOCK=13       # another instance holds the lock
readonly E_CONFIRM=14    # confirmation failed / change was rolled back

# Required effective settings. Canonical sshd_config(5) keyword spelling.
# NOTE: the requested "KeyboardInteractiveAuthentication" is spelled
# "KbdInteractiveAuthentication" in sshd_config(5); `sshd -T` reports it as
# "kbdinteractiveauthentication".
readonly -a DIRECTIVES=(
  'PermitRootLogin no'
  'PasswordAuthentication no'
  'PubkeyAuthentication yes'
  'PermitEmptyPasswords no'
  'KbdInteractiveAuthentication no'
  'MaxAuthTries 3'
  'LoginGraceTime 30'
  'X11Forwarding no'
  'AllowTcpForwarding no'
  'AllowAgentForwarding no'
  'HostbasedAuthentication no'
  'LogLevel VERBOSE'
)
declare -A REQUIRED=()
declare -a KEY_ORDER=()
for _d in "${DIRECTIVES[@]}"; do
  _k=${_d%% *}
  REQUIRED[${_k,,}]=${_d#* }
  KEY_ORDER+=("${_k,,}")
done
unset _d _k

# --------------------------------------------------------------------------
# Options (defaults)
# --------------------------------------------------------------------------
MODE='apply'
DRY_RUN=0
ADMIN_USER=''
NON_INTERACTIVE=0
CONFIRM_CONSOLE=0
CONFIRM_KEYAUTH=0
FIX_PRECEDENCE=0
ALLOW_MATCH_OVERRIDES=0
AUTO_ROLLBACK=1
CONFIRM_TIMEOUT=300
TARGET_ID=''
AUTO_INVOKED=0
CONFIRM_NO_EVIDENCE=0
declare -a EXTRA_CONTEXTS=()

# --------------------------------------------------------------------------
# Runtime state
# --------------------------------------------------------------------------
LOG_TO_FILE=0
LOCK_FD=''
WORK_DIR=''
declare -a TMP_FILES=()
CHANGES_PENDING=0
TIMER_ARMED=0
BACKUP_DIR=''
BACKUP_ID=''
SELF_PATH=''
ADMIN_UID=''
ADMIN_HOME=''
RELOAD_EPOCH=''
STAGED_DROPIN=''
STAGED_MAIN=''
DROPIN_CHANGE=0
MAIN_CHANGE=0
PLAN_BLOCKER=0
PLAN_BLOCKER_MSG=''
MATCH_NONCOMPLIANT=0
DROPIN_SEEN_GLOBAL=0
DROPIN_SEEN_MATCH=0
declare -A FIRST_VAL=() FIRST_SRC=() VIRTUAL=()
declare -a MATCH_BLOCKS=() MATCH_FINDINGS=() PARSE_NOTES=() PRECEDENCE_CONFLICTS=()
declare -a CONTEXTS=() ADVISORY_CONTEXTS=() MANUAL_REVIEW=()

# --------------------------------------------------------------------------
# Logging (never logs key material, passwords, or file contents)
# --------------------------------------------------------------------------
_sanitize() { printf '%s' "$*" | tr -d '\000-\010\013-\037\177'; }

log() {
  local level=$1 msg ts
  shift
  msg=$(_sanitize "$*")
  ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
  printf '%s [%-5s] %s\n' "$ts" "$level" "$msg" >&2
  if (( LOG_TO_FILE )); then
    printf '%s [%-5s] %s\n' "$ts" "$level" "$msg" >>"$LOG_FILE" 2>/dev/null || true
    logger -t "$SCRIPT_NAME" -- "[${level}] ${msg}" 2>/dev/null || true
  fi
}
info() { log INFO "$@"; }
warn() { log WARN "$@"; }
err()  { log ERROR "$@"; }
die()  { local code=$1; shift; err "$@"; exit "$code"; }

log_file_lines() { # $1=level $2=prefix $3=file
  local l
  [[ -f $3 ]] || return 0
  while IFS= read -r l || [[ -n $l ]]; do log "$1" "$2$l"; done <"$3"
}

init_log_file() {
  if [[ -L $LOG_FILE ]]; then
    warn "Refusing to write to symlinked log file ${LOG_FILE}; logging to stderr only."
    return 0
  fi
  if [[ ! -e $LOG_FILE ]]; then
    install -m 0600 -o root -g root /dev/null "$LOG_FILE"
  fi
  LOG_TO_FILE=1
}

# --------------------------------------------------------------------------
# Traps
# --------------------------------------------------------------------------
on_error() {
  local rc=$? line=$1
  err "Unexpected failure (status ${rc}) at line ${line}: ${BASH_COMMAND}"
  exit "$E_GENERAL"
}

on_exit() {
  local rc=$? f
  set +e
  if (( CHANGES_PENDING )) && [[ -n $BACKUP_DIR ]]; then
    err "Exiting with unreloaded changes on disk; restoring pre-change files (ssh.service was NOT reloaded)."
    if restore_files "$BACKUP_DIR"; then
      info "Pre-change configuration files restored from ${BACKUP_DIR}."
    else
      err "Automatic file restore FAILED. Restore manually from ${BACKUP_DIR} before any ssh reload."
    fi
    if (( TIMER_ARMED )); then disarm_timer "$BACKUP_ID"; fi
    CHANGES_PENDING=0
  fi
  for f in "${TMP_FILES[@]}"; do
    if [[ -n $f && -e $f ]]; then rm -f -- "$f"; fi
  done
  if [[ -n $WORK_DIR && -d $WORK_DIR ]]; then rm -rf -- "$WORK_DIR"; fi
  exit "$rc"
}

on_signal() {
  warn "Received signal $1."
  if (( TIMER_ARMED )) && (( ! CHANGES_PENDING )); then
    warn "The automatic rollback timer ${TIMER_PREFIX}-${BACKUP_ID}.timer REMAINS ARMED."
    warn "Confirm from a NEW session with: sudo ${SELF_PATH:-ssh-harden.sh} --confirm ${BACKUP_ID}"
  fi
  exit 130
}

trap 'on_error $LINENO' ERR
trap on_exit EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
trap 'on_signal HUP' HUP

# --------------------------------------------------------------------------
# Usage
# --------------------------------------------------------------------------
usage() {
  cat <<EOF
${SCRIPT_NAME} ${SCRIPT_VERSION} - OpenSSH server hardening for Debian 12

Usage:
  sudo ${SCRIPT_NAME}.sh [apply options]          Apply hardening (default mode)
  sudo ${SCRIPT_NAME}.sh --dry-run [options]       Show the plan; change nothing
  sudo ${SCRIPT_NAME}.sh --verify [options]        Check effective config only
  sudo ${SCRIPT_NAME}.sh --confirm ID              Keep change (run from a NEW session)
  sudo ${SCRIPT_NAME}.sh --rollback [ID]           Restore backup ID (default: latest)
  sudo ${SCRIPT_NAME}.sh --list-backups            List backups and their status

Apply options:
  --admin-user NAME              Administrator to protect (default: \$SUDO_USER)
  --test-context SPEC            Extra sshd -T -C context, e.g.
                                 user=alice,host=ws1,addr=192.0.2.10 (repeatable;
                                 user, host and addr are required)
  --confirm-timeout SECONDS      Auto-rollback delay, 60-3600 (default 300)
  --no-auto-rollback             Do not arm the rollback timer (NOT recommended)
  --fix-precedence               Prepend one Include line to sshd_config if
                                 another directive would override the drop-in
  --allow-match-overrides        Proceed even if Match blocks override managed
                                 settings (they are reported, not modified)
  --non-interactive              No prompts; requires both attestations below
  --confirm-recovery-console     Attest: out-of-band console access is available
  --confirm-key-auth-tested      Attest: key login was tested in a new session

Confirm options:
  --confirm-without-log-evidence Confirm even if sshd logged no publickey login
                                 for the administrator since the reload

Exit codes:
  0 ok | 1 internal | 2 usage | 3 not root | 4 not Debian 12 | 5 OpenSSH/service
  6 lockout pre-flight | 7 precedence/Match conflict | 8 sshd -t failed
  9 sshd -T not compliant | 10 reload/health failed | 11 not confirmed
  12 rollback failed | 13 locked | 14 confirmation failed / rolled back
EOF
}

usage_die() { err "$1"; echo "Run with --help for usage." >&2; exit "$E_USAGE"; }

need_arg() { [[ $# -ge 2 && -n $2 && $2 != --* ]] || usage_die "Option $1 requires an argument."; }

parse_args() {
  while (( $# )); do
    case $1 in
      --dry-run) DRY_RUN=1 ;;
      --verify) MODE='verify' ;;
      --list-backups) MODE='list' ;;
      --rollback)
        MODE='rollback'
        if [[ ${2:-} =~ $ID_RE ]]; then TARGET_ID=$2; shift; fi ;;
      --confirm) need_arg "$@"; MODE='confirm'; TARGET_ID=$2; shift ;;
      --admin-user) need_arg "$@"; ADMIN_USER=$2; shift ;;
      --test-context) need_arg "$@"; EXTRA_CONTEXTS+=("$2"); shift ;;
      --confirm-timeout) need_arg "$@"; CONFIRM_TIMEOUT=$2; shift ;;
      --no-auto-rollback) AUTO_ROLLBACK=0 ;;
      --fix-precedence) FIX_PRECEDENCE=1 ;;
      --allow-match-overrides) ALLOW_MATCH_OVERRIDES=1 ;;
      --non-interactive) NON_INTERACTIVE=1 ;;
      --confirm-recovery-console) CONFIRM_CONSOLE=1 ;;
      --confirm-key-auth-tested) CONFIRM_KEYAUTH=1 ;;
      --confirm-without-log-evidence) CONFIRM_NO_EVIDENCE=1 ;;
      --auto) AUTO_INVOKED=1 ;;   # internal: set by the rollback timer
      -h|--help) usage; exit "$E_OK" ;;
      --version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION}"; exit "$E_OK" ;;
      *) usage_die "Unknown option: $1" ;;
    esac
    shift
  done

  if [[ -n $ADMIN_USER && ! $ADMIN_USER =~ $USER_RE ]]; then
    usage_die "Invalid --admin-user value."
  fi
  [[ $CONFIRM_TIMEOUT =~ ^[0-9]+$ ]] || usage_die "--confirm-timeout must be an integer."
  if (( CONFIRM_TIMEOUT < 60 || CONFIRM_TIMEOUT > 3600 )); then
    usage_die "--confirm-timeout must be between 60 and 3600 seconds."
  fi
  local c
  for c in "${EXTRA_CONTEXTS[@]}"; do
    [[ $c =~ $CTX_RE && $c == *user=* && $c == *host=* && $c == *addr=* ]] \
      || usage_die "Invalid --test-context '${c}' (need user=,host=,addr=; restricted characters)."
  done
  if [[ $MODE == confirm && ! $TARGET_ID =~ $ID_RE ]]; then
    usage_die "--confirm requires a valid backup ID (see --list-backups)."
  fi
  if (( DRY_RUN )) && [[ $MODE != apply && $MODE != rollback ]]; then
    usage_die "--dry-run applies only to apply and --rollback modes."
  fi
}

# --------------------------------------------------------------------------
# Generic helpers
# --------------------------------------------------------------------------
require_root() { [[ ${EUID} -eq 0 ]] || die "$E_PRIV" "Must run as root (use sudo)."; }

sha256_of() {
  if [[ -f $1 ]]; then sha256sum -- "$1" | awk '{print $1}'; else echo 'none'; fi
}

in_array() { local n=$1 e; shift; for e in "$@"; do [[ $e == "$n" ]] && return 0; done; return 1; }

is_ip() {
  local a=${1:-}
  if [[ $a =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then return 0; fi
  if [[ $a =~ ^[0-9A-Fa-f:]+$ && $a == *:* ]]; then return 0; fi
  return 1
}

to_seconds() { # sshd time format, e.g. 30, 30s, 1m30s
  local s=${1,,} total=0 num unit mult
  if [[ ! $s =~ ^([0-9]+[smhdw]?)+$ ]]; then printf '%s' "$1"; return 0; fi
  while [[ $s =~ ^([0-9]+)([smhdw]?)(.*)$ ]]; do
    num=${BASH_REMATCH[1]}; unit=${BASH_REMATCH[2]}; s=${BASH_REMATCH[3]}
    case $unit in
      ''|s) mult=1 ;; m) mult=60 ;; h) mult=3600 ;; d) mult=86400 ;; w) mult=604800 ;;
    esac
    total=$(( total + 10#$num * mult ))
  done
  printf '%s' "$total"
}

normalize_value() {
  local key=$1 val=$2
  case $key in
    loglevel) printf '%s' "${val^^}" ;;
    logingracetime) to_seconds "$val" ;;
    permitrootlogin)
      val=${val,,}
      if [[ $val == without-password ]]; then val='prohibit-password'; fi
      printf '%s' "$val" ;;
    *) printf '%s' "${val,,}" ;;
  esac
}

check_path_safety() { # $1=path $2=dir|file ; missing paths are accepted
  local p=$1 kind=$2 owner mode
  if [[ ! -e $p && ! -L $p ]]; then return 0; fi
  if [[ -L $p ]]; then die "$E_PREFLIGHT" "Refusing to operate on symlink: ${p}"; fi
  if [[ $kind == dir && ! -d $p ]]; then die "$E_PREFLIGHT" "Expected a directory: ${p}"; fi
  if [[ $kind == file && ! -f $p ]]; then die "$E_PREFLIGHT" "Expected a regular file: ${p}"; fi
  owner=$(stat -c '%u' -- "$p")
  mode=$(stat -c '%a' -- "$p")
  [[ $owner == 0 ]] || die "$E_PREFLIGHT" "${p} is not owned by root (uid ${owner})."
  (( (8#$mode & 8#022) == 0 )) || die "$E_PREFLIGHT" "${p} is group- or world-writable (mode ${mode})."
}

atomic_install() { # $1=src $2=dest $3=mode ; same-directory temp file + rename
  local src=$1 dest=$2 mode=$3 dir base tmp
  dir=$(dirname -- "$dest")
  base=$(basename -- "$dest")
  tmp=$(mktemp -p "$dir" ".${base}.${SCRIPT_NAME}.XXXXXX")
  TMP_FILES+=("$tmp")
  cat -- "$src" >"$tmp"
  chown -- root:root "$tmp"
  chmod -- "$mode" "$tmp"
  sync -- "$tmp" 2>/dev/null || true
  mv -f -T -- "$tmp" "$dest"
}

acquire_lock() { # $1 = seconds to wait (0 = fail immediately)
  local wait=${1:-0}
  if [[ -L $LOCK_FILE ]]; then die "$E_LOCK" "Lock path ${LOCK_FILE} is a symlink; refusing."; fi
  exec {LOCK_FD}>>"$LOCK_FILE"
  if (( wait > 0 )); then
    flock -w "$wait" "$LOCK_FD" || die "$E_LOCK" "Timed out waiting for lock ${LOCK_FILE}."
  else
    flock -n "$LOCK_FD" || die "$E_LOCK" "Another ${SCRIPT_NAME} instance is running (lock ${LOCK_FILE})."
  fi
}

release_lock() {
  if [[ -n $LOCK_FD ]]; then
    flock -u "$LOCK_FD" || true
    exec {LOCK_FD}>&-
    LOCK_FD=''
  fi
}

ask_yes() { # require the literal answer "yes"
  local ans=''
  read -r -p "$1 Type 'yes' to confirm: " ans </dev/tty || return 1
  [[ $ans == yes ]]
}

# --------------------------------------------------------------------------
# sshd helpers
# --------------------------------------------------------------------------
run_sshd_T() { # optional $1 = connection spec for -C
  local spec=${1:-} out errf="${WORK_DIR}/sshd_T.err"
  if [[ -n $spec ]]; then
    if ! out=$("$SSHD_BIN" -T -C "$spec" 2>"$errf"); then
      err "sshd -T -C '${spec}' failed:"; log_file_lines ERROR '  sshd: ' "$errf"; return 1
    fi
  else
    if ! out=$("$SSHD_BIN" -T 2>"$errf"); then
      err "sshd -T failed:"; log_file_lines ERROR '  sshd: ' "$errf"; return 1
    fi
  fi
  printf '%s\n' "$out"
}

cfg_get() { # $1 = sshd -T output, $2 = lowercase keyword ; prints value of first match
  awk -v k="$2" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }' <<<"$1"
}

authmethods_allow_publickey_only() {
  # True if AuthenticationMethods permits a login using publickey alone.
  local v=${1:-any} list m ok
  local -a lists=() ms=()
  [[ $v == any ]] && return 0
  read -ra lists <<<"$v"
  for list in "${lists[@]}"; do
    ok=1
    IFS=',' read -ra ms <<<"$list"
    for m in "${ms[@]}"; do
      if [[ ${m%%:*} != publickey ]]; then ok=0; break; fi
    done
    if (( ok )); then return 0; fi
  done
  return 1
}

# --------------------------------------------------------------------------
# Pre-flight checks
# --------------------------------------------------------------------------
check_os() {
  local id ver
  [[ -r /etc/os-release ]] || die "$E_OS" "/etc/os-release is not readable."
  # Parsed, never sourced, to avoid executing file contents.
  id=$(awk -F= '$1 == "ID" { gsub(/["\047]/, "", $2); print $2; exit }' /etc/os-release)
  ver=$(awk -F= '$1 == "VERSION_ID" { gsub(/["\047]/, "", $2); print $2; exit }' /etc/os-release)
  if [[ $id != debian || $ver != 12 ]]; then
    die "$E_OS" "Unsupported OS (ID='${id}', VERSION_ID='${ver}'); Debian 12 is required."
  fi
  if [[ -r /etc/debian_version ]]; then
    local dv; dv=$(head -n1 /etc/debian_version)
    if [[ $dv != 12* ]]; then warn "/etc/debian_version reports '${dv}' (expected 12.x)."; fi
  fi
  info "Operating system: Debian ${ver}."
}

check_openssh() {
  local status ver c
  for c in dpkg-query systemctl journalctl ssh-keygen sha256sum flock stat mktemp ss sudo getent awk cmp diff; do
    command -v "$c" >/dev/null 2>&1 || die "$E_SSH" "Required command not found: ${c}"
  done
  # shellcheck disable=SC2016  # ${Status} is a dpkg-query format field, not a shell variable
  status=$(dpkg-query -W -f='${Status}' openssh-server 2>/dev/null || true)
  [[ $status == 'install ok installed' ]] \
    || die "$E_SSH" "Package openssh-server is not installed (status: '${status:-absent}')."
  # shellcheck disable=SC2016
  ver=$(dpkg-query -W -f='${Version}' openssh-server)
  [[ -x $SSHD_BIN ]] || die "$E_SSH" "${SSHD_BIN} is missing or not executable."
  [[ -f $MAIN_CONFIG ]] || die "$E_SSH" "${MAIN_CONFIG} not found."
  info "openssh-server installed (package version ${ver})."
}

check_service() {
  systemctl cat "$SERVICE" >/dev/null 2>&1 || die "$E_SSH" "Unit ${SERVICE} not found."
  systemctl is-active --quiet "$SERVICE" \
    || die "$E_SSH" "${SERVICE} is not active. This script reloads a running sshd; it does not start one."
  if systemctl is-active --quiet "$SOCKET_UNIT"; then
    die "$E_SSH" "${SOCKET_UNIT} is active (socket-activated sshd reads the config per connection). Unsupported: changes would take effect before validation."
  fi
  info "${SERVICE} is active; ${SOCKET_UNIT} is not active."
}

preflight_common() {
  local cur ports
  check_os
  check_openssh
  check_service
  check_path_safety "$SSH_DIR" dir
  [[ -d $DROPIN_DIR ]] || die "$E_SSH" "${DROPIN_DIR} is missing (it is shipped by Debian 12 openssh-server)."
  check_path_safety "$DROPIN_DIR" dir
  check_path_safety "$MAIN_CONFIG" file
  check_path_safety "$DROPIN_PATH" file
  if ! "$SSHD_BIN" -t 2>"${WORK_DIR}/pre_t.err"; then
    log_file_lines ERROR '  sshd: ' "${WORK_DIR}/pre_t.err"
    die "$E_SSH" "The EXISTING configuration already fails 'sshd -t'. Fix it before hardening."
  fi
  info "Existing configuration passes 'sshd -t'."
  cur=$(run_sshd_T) || die "$E_SSH" "Cannot read effective configuration with 'sshd -T'."
  ports=$(awk '$1 == "port" { print $2 }' <<<"$cur" | paste -sd, -)
  info "Effective SSH port(s): ${ports} (this script does not modify ports)."
  if [[ $ports != 22 ]]; then warn "Documented environment expects TCP 22 only; found '${ports}'."; fi
}

resolve_admin_user() { # $1 = "soft" to only warn when undeterminable
  local pw shell out
  if [[ -z $ADMIN_USER ]]; then ADMIN_USER=${SUDO_USER:-}; fi
  if [[ -z $ADMIN_USER ]]; then
    if [[ ${1:-} == soft ]]; then warn "No administrator account given; admin-context checks skipped."; return 0; fi
    die "$E_PREFLIGHT" "Cannot determine the administrator account. Run via sudo or pass --admin-user NAME."
  fi
  [[ $ADMIN_USER =~ $USER_RE ]] || die "$E_USAGE" "Invalid administrator username."
  [[ $ADMIN_USER != root ]] || die "$E_PREFLIGHT" "The administrator account must be a non-root user (root login will be disabled)."
  pw=$(getent passwd "$ADMIN_USER") || die "$E_PREFLIGHT" "User '${ADMIN_USER}' does not exist."
  ADMIN_UID=$(cut -d: -f3 <<<"$pw")
  ADMIN_HOME=$(cut -d: -f6 <<<"$pw")
  shell=$(cut -d: -f7 <<<"$pw")
  case $shell in
    ''|*/nologin|*/false) die "$E_PREFLIGHT" "User '${ADMIN_USER}' has no interactive login shell (${shell:-none})." ;;
  esac
  [[ -d $ADMIN_HOME ]] || die "$E_PREFLIGHT" "Home directory of '${ADMIN_USER}' does not exist."
  out=$(sudo -n -l -U "$ADMIN_USER" 2>/dev/null || true)
  [[ $out == *'may run the following commands'* ]] \
    || die "$E_PREFLIGHT" "User '${ADMIN_USER}' has no sudo privileges according to 'sudo -l -U'."
  info "Administrator account: '${ADMIN_USER}' (uid ${ADMIN_UID}) exists, has a login shell, and has sudo rights."
}

expand_akf_token() { # expand %%, %h, %u, %U in an AuthorizedKeysFile entry
  local t=$1
  t=${t//\%\%/$'\001'}
  t=${t//\%h/$ADMIN_HOME}
  t=${t//\%u/$ADMIN_USER}
  t=${t//\%U/$ADMIN_UID}
  if [[ $t == *%* ]]; then return 1; fi
  t=${t//$'\001'/%}
  if [[ $t != /* ]]; then t="${ADMIN_HOME}/${t}"; fi
  printf '%s\n' "$t"
}

check_secure_path() { # approximates sshd StrictModes checks for the key file's directories
  local p=$1 d owner mode
  d=$(dirname -- "$p")
  while :; do
    owner=$(stat -c '%u' -- "$d"); mode=$(stat -c '%a' -- "$d")
    if [[ $owner != 0 && $owner != "$ADMIN_UID" ]]; then echo "${d} is owned by uid ${owner}"; return 1; fi
    if (( (8#$mode & 8#022) != 0 )); then echo "${d} is group/world-writable (mode ${mode})"; return 1; fi
    if [[ $d == "$ADMIN_HOME" || $d == / ]]; then break; fi
    d=$(dirname -- "$d")
  done
  return 0
}

key_algs_for() { # $1=bits $2=ssh-keygen type label -> signature algorithm names
  case $2 in
    ED25519) echo 'ssh-ed25519' ;;
    RSA) echo 'rsa-sha2-512 rsa-sha2-256' ;;
    ECDSA) echo "ecdsa-sha2-nistp$1" ;;
    ED25519-SK) echo 'sk-ssh-ed25519@openssh.com' ;;
    ECDSA-SK) echo 'sk-ecdsa-sha2-nistp256@openssh.com' ;;
    DSA) echo 'ssh-dss' ;;
    *) echo 'unknown' ;;
  esac
}

login_evidence_count() { # $1 = journalctl --since value
  local out n=0
  out=$(journalctl -u "$SERVICE" --since "$1" --no-pager -o cat 2>/dev/null || true)
  n=$(grep -cF -- "Accepted publickey for ${ADMIN_USER} from " <<<"$out" || true)
  printf '%s' "${n:-0}"
}

check_admin_keys() {
  local cfg akf akc accepted am strict p path why kl bits rest ktype alg usable=0 total=0 cmdkeys=0 fromkeys=0 hist
  local -a pats=() algs=()
  local -A types=()
  cfg=$(run_sshd_T "user=${ADMIN_USER},host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22") \
    || die "$E_SSH" "Cannot evaluate configuration for '${ADMIN_USER}'."
  akf=$(cfg_get "$cfg" authorizedkeysfile)
  akc=$(cfg_get "$cfg" authorizedkeyscommand)
  accepted=$(cfg_get "$cfg" pubkeyacceptedalgorithms)
  am=$(cfg_get "$cfg" authenticationmethods)
  strict=$(cfg_get "$cfg" strictmodes)

  if ! authmethods_allow_publickey_only "${am:-any}"; then
    die "$E_PREFLIGHT" "AuthenticationMethods '${am}' for '${ADMIN_USER}' has no publickey-only list; disabling password/keyboard-interactive would lock the account out."
  fi
  if [[ -n $akc && $akc != none ]]; then
    warn "AuthorizedKeysCommand is configured; keys it returns cannot be verified offline by this script."
  fi

  read -ra pats <<<"$akf"
  for p in "${pats[@]}"; do
    [[ $p == none ]] && continue
    if ! path=$(expand_akf_token "$p"); then
      warn "Unsupported token in AuthorizedKeysFile entry '${p}'; not checked."
      continue
    fi
    if [[ ! -e $path ]]; then continue; fi
    if [[ -L $path ]]; then warn "Authorized keys file ${path} is a symlink."; fi
    if [[ ! -f $path || ! -r $path ]]; then warn "${path} is not a readable regular file."; continue; fi
    if [[ $strict != no ]]; then
      local fo fm
      fo=$(stat -c '%u' -- "$path"); fm=$(stat -c '%a' -- "$path")
      if [[ $fo != 0 && $fo != "$ADMIN_UID" ]] || (( (8#$fm & 8#022) != 0 )); then
        warn "StrictModes would reject ${path} (owner uid ${fo}, mode ${fm})."; continue
      fi
      if ! why=$(check_secure_path "$path"); then
        warn "StrictModes would reject ${path}: ${why}."; continue
      fi
    fi
    kl=$(ssh-keygen -l -f "$path" 2>/dev/null || true)
    while read -r bits _ rest; do
      [[ -z $bits ]] && continue
      ktype=${rest##*(}; ktype=${ktype%)}
      total=$((total + 1))
      types[$ktype]=$(( ${types[$ktype]:-0} + 1 ))
      read -ra algs <<<"$(key_algs_for "$bits" "$ktype")"
      for alg in "${algs[@]}"; do
        if [[ ",${accepted}," == *",${alg},"* ]]; then usable=$((usable + 1)); break; fi
      done
    done <<<"$kl"
    cmdkeys=$(( cmdkeys + $(grep -c 'command="' -- "$path" || true) ))
    fromkeys=$(( fromkeys + $(grep -c 'from="' -- "$path" || true) ))
  done

  local summary='' t
  for t in "${!types[@]}"; do summary+="${t}:${types[$t]} "; done
  info "Authorized keys for '${ADMIN_USER}': ${total} parseable (${summary:-none}), ${usable} with an algorithm accepted by PubkeyAcceptedAlgorithms."
  if (( usable == 0 )); then
    die "$E_PREFLIGHT" "No usable public key found for '${ADMIN_USER}'. Refusing to disable password authentication."
  fi
  if (( cmdkeys > 0 )); then warn "${cmdkeys} key line(s) carry a command= restriction and may not give an interactive shell."; fi
  if (( fromkeys > 0 )); then warn "${fromkeys} key line(s) carry a from= source restriction; ensure your source address matches."; fi

  hist=$(login_evidence_count '30 days ago')
  if (( hist > 0 )); then
    info "[AUTH-EVIDENCE] sshd journal shows ${hist} successful publickey login(s) for '${ADMIN_USER}' in the last 30 days."
  else
    warn "[AUTH-EVIDENCE] No 'Accepted publickey for ${ADMIN_USER}' entries in the ssh.service journal (30 days). Key access is UNPROVEN; test it before continuing."
  fi
}

obtain_operator_confirmation() {
  if (( NON_INTERACTIVE )); then
    if (( ! CONFIRM_CONSOLE || ! CONFIRM_KEYAUTH )); then
      die "$E_DECLINED" "--non-interactive requires --confirm-recovery-console and --confirm-key-auth-tested."
    fi
    warn "Operator attestations supplied by flags; they cannot be verified by this script."
    return 0
  fi
  if ! { : </dev/tty; } 2>/dev/null; then
    die "$E_DECLINED" "No terminal available for confirmation. Use --non-interactive with the attestation flags."
  fi
  cat >&2 <<EOF

  ======================================================================
   POTENTIALLY DISRUPTIVE CHANGE: password, keyboard-interactive and root
   SSH logins will be disabled for NEW connections after reload.
   Existing SSH sessions are not terminated by a reload.
   KEEP THIS SESSION OPEN until the change has been confirmed.
  ======================================================================
EOF
  ask_yes "1) An out-of-band recovery console (hypervisor/cloud serial console, IPMI/iLO/iDRAC, or physical access) is available and tested?" \
    || die "$E_DECLINED" "Recovery console not confirmed; no changes made."
  ask_yes "2) You verified in a SEPARATE NEW session that '${ADMIN_USER}' can log in with an SSH key only (ssh -o PreferredAuthentications=publickey -o PasswordAuthentication=no ${ADMIN_USER}@HOST) and use sudo?" \
    || die "$E_DECLINED" "Key-based access not confirmed; no changes made."
  local ans=''
  read -r -p "Type APPLY to back up, write, validate and reload: " ans </dev/tty || true
  [[ $ans == APPLY ]] || die "$E_DECLINED" "Not confirmed; no changes made."
}

# --------------------------------------------------------------------------
# Static configuration analysis (Include / precedence / Match)
# Used for prediction and conflict reporting. `sshd -T` remains authoritative.
# --------------------------------------------------------------------------
parse_config_file() { # $1=file $2=depth $3=in_match(0/1) $4=match context label
  local file=$1 depth=$2 in_match=$3 match_ctx=$4
  local src=$file line lineno=0 kw kwl rest val key norm status pat f vf
  local -a pats=() files=()
  if (( depth > MAX_INCLUDE_DEPTH )); then
    PARSE_NOTES+=("Include depth limit exceeded at ${file}"); return 0
  fi
  if [[ -n ${VIRTUAL[$file]+x} ]]; then src=${VIRTUAL[$file]}; fi
  if [[ ! -f $src || ! -r $src ]]; then
    PARSE_NOTES+=("Unreadable configuration file: ${file}"); return 0
  fi
  if [[ $file == "$DROPIN_PATH" ]]; then
    if (( in_match )); then DROPIN_SEEN_MATCH=1; else DROPIN_SEEN_GLOBAL=1; fi
  fi

  while IFS= read -r line || [[ -n $line ]]; do
    lineno=$((lineno + 1))
    line=${line%$'\r'}
    line=${line#"${line%%[![:space:]]*}"}
    [[ -z $line || $line == '#'* ]] && continue
    kw=${line%%[[:space:]=]*}
    rest=${line:${#kw}}
    rest=${rest#"${rest%%[![:space:]]*}"}
    if [[ $rest == '='* ]]; then rest=${rest:1}; rest=${rest#"${rest%%[![:space:]]*}"}; fi
    kwl=${kw,,}
    if [[ $rest == *'"'* ]]; then
      PARSE_NOTES+=("${file}:${lineno}: quoted argument; static parser treats quotes literally - review manually")
    fi

    case $kwl in
      match)
        in_match=1
        match_ctx="${file}:${lineno}: Match ${rest}"
        MATCH_BLOCKS+=("$match_ctx")
        ;;
      include)
        read -ra pats <<<"$rest"
        for pat in "${pats[@]}"; do
          pat=${pat//\"/}
          if [[ $pat != /* ]]; then pat="${SSH_DIR}/${pat}"; fi
          files=()
          mapfile -t files < <(compgen -G "$pat" || true)
          for vf in "${!VIRTUAL[@]}"; do
            # shellcheck disable=SC2053  # intentional glob match against the Include pattern
            if [[ $vf == $pat ]] && ! in_array "$vf" "${files[@]}"; then files+=("$vf"); fi
          done
          if (( ${#files[@]} > 0 )); then
            mapfile -t files < <(printf '%s\n' "${files[@]}" | sort -u)
          fi
          for f in "${files[@]}"; do
            [[ -z $f ]] && continue
            if [[ -d $f && -z ${VIRTUAL[$f]+x} ]]; then continue; fi
            parse_config_file "$f" $((depth + 1)) "$in_match" "$match_ctx"
          done
        done
        ;;
      *)
        key=$kwl
        if [[ $key == challengeresponseauthentication ]]; then key='kbdinteractiveauthentication'; fi
        [[ -n ${REQUIRED[$key]+x} ]] || continue
        val=''
        read -r val _ <<<"$rest" || true
        val=${val//\"/}
        norm=$(normalize_value "$key" "$val")
        if (( in_match )); then
          status='noncompliant'
          if [[ $norm == "$(normalize_value "$key" "${REQUIRED[$key]}")" ]]; then status='compliant'; fi
          MATCH_FINDINGS+=("${status}|${key}|${val}|${file}:${lineno}|${match_ctx}")
        elif [[ -z ${FIRST_SRC[$key]+x} ]]; then
          FIRST_VAL[$key]=$norm
          FIRST_SRC[$key]="${file}:${lineno}"
        fi
        ;;
    esac
  done <"$src"
  return 0
}

analyze_config() {
  FIRST_VAL=(); FIRST_SRC=(); MATCH_BLOCKS=(); MATCH_FINDINGS=(); PARSE_NOTES=()
  DROPIN_SEEN_GLOBAL=0; DROPIN_SEEN_MATCH=0
  parse_config_file "$MAIN_CONFIG" 0 0 ''
}

evaluate_precedence() {
  local key req src
  PRECEDENCE_CONFLICTS=()
  if (( ! DROPIN_SEEN_GLOBAL )); then
    PRECEDENCE_CONFLICTS+=("${DROPIN_PATH} is not included at global scope by ${MAIN_CONFIG}")
  fi
  if (( DROPIN_SEEN_MATCH )); then
    PRECEDENCE_CONFLICTS+=("${DROPIN_PATH} is (also) included inside a Match block")
  fi
  for key in "${KEY_ORDER[@]}"; do
    req=$(normalize_value "$key" "${REQUIRED[$key]}")
    src=${FIRST_SRC[$key]:-}
    if [[ -z $src ]]; then
      PRECEDENCE_CONFLICTS+=("${key}: no global setting found")
    elif [[ $src != "${DROPIN_PATH}:"* && ${FIRST_VAL[$key]} != "$req" ]]; then
      PRECEDENCE_CONFLICTS+=("${key}: '${FIRST_VAL[$key]}' at ${src} is read before the drop-in and wins")
    fi
  done
  (( ${#PRECEDENCE_CONFLICTS[@]} == 0 ))
}

evaluate_match_blocks() {
  local f status key val loc ctx
  MATCH_NONCOMPLIANT=0
  for f in "${MATCH_FINDINGS[@]}"; do
    IFS='|' read -r status key val loc ctx <<<"$f"
    if [[ $status == noncompliant ]]; then
      MATCH_NONCOMPLIANT=$((MATCH_NONCOMPLIANT + 1))
      warn "Match override: ${key}=${val} at ${loc} (block: ${ctx})"
    else
      info "Match block sets a compliant value: ${key}=${val} at ${loc}"
    fi
  done
}

group_representative() { # a user that belongs to group $1
  local ent members gid u
  ent=$(getent group "$1") || return 1
  members=$(cut -d: -f4 <<<"$ent")
  gid=$(cut -d: -f3 <<<"$ent")
  if [[ -n $members ]]; then printf '%s\n' "${members%%,*}"; return 0; fi
  u=$(getent passwd | awk -F: -v g="$gid" '$4 == g { print $1; exit }' || true)
  [[ -n $u ]] || return 1
  printf '%s\n' "$u"
}

derive_match_context() { # $1 = Match criteria ; prints a -C spec or returns 1
  local user=${ADMIN_USER:-root} host='localhost' addr='127.0.0.1' laddr='' lport='' c v i spec
  local -a t=()
  read -ra t <<<"$1"
  if (( ${#t[@]} == 1 )) && [[ ${t[0],,} == all ]]; then
    printf 'user=%s,host=%s,addr=%s\n' "$user" "$host" "$addr"; return 0
  fi
  (( ${#t[@]} > 0 && ${#t[@]} % 2 == 0 )) || return 1
  for (( i = 0; i < ${#t[@]}; i += 2 )); do
    c=${t[i],,}
    v=${t[i+1]%%,*}
    [[ $v =~ ^[A-Za-z0-9._:@-]+$ ]] || return 1   # wildcards, negation, CIDR -> manual review
    case $c in
      user) getent passwd "$v" >/dev/null || return 1; user=$v ;;
      group) user=$(group_representative "$v") || return 1 ;;
      address) is_ip "$v" || return 1; addr=$v ;;
      host) host=$v ;;
      localaddress) is_ip "$v" || return 1; laddr=$v ;;
      localport) [[ $v =~ ^[0-9]+$ ]] || return 1; lport=$v ;;
      *) return 1 ;;
    esac
  done
  spec="user=${user},host=${host},addr=${addr}"
  if [[ -n $laddr ]]; then spec+=",laddr=${laddr}"; fi
  if [[ -n $lport ]]; then spec+=",lport=${lport}"; fi
  printf '%s\n' "$spec"
}

build_contexts() {
  local u=${ADMIN_USER:-root} src m spec
  CONTEXTS=(); ADVISORY_CONTEXTS=(); MANUAL_REVIEW=()
  CONTEXTS+=("user=${u},host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22")
  if [[ $u != root ]]; then CONTEXTS+=('user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22'); fi
  # The operator's own source address, if the login record shows one.
  src=$(who -m 2>/dev/null | sed -n 's/.*(\([^)]*\)).*/\1/p' | head -n1 || true)
  if is_ip "$src"; then CONTEXTS+=("user=${u},host=${src},addr=${src}"); fi
  for spec in "${EXTRA_CONTEXTS[@]}"; do CONTEXTS+=("$spec"); done
  # One representative context per Match block, where derivable.
  for m in "${MATCH_BLOCKS[@]}"; do
    if spec=$(derive_match_context "${m#*: Match }"); then
      if (( ALLOW_MATCH_OVERRIDES )); then ADVISORY_CONTEXTS+=("$spec"); else CONTEXTS+=("$spec"); fi
    else
      MANUAL_REVIEW+=("$m")
    fi
  done
  if (( ALLOW_MATCH_OVERRIDES )); then
    ADVISORY_CONTEXTS+=("${CONTEXTS[@]}"); CONTEXTS=()
  fi
}

# --------------------------------------------------------------------------
# Effective-configuration verification (authoritative: sshd -T)
# --------------------------------------------------------------------------
compare_cfg() { # $1=label $2=sshd -T output ; returns 1 on any mismatch
  local label=$1 out=$2 key exp act bad=0
  for key in "${KEY_ORDER[@]}"; do
    exp=$(normalize_value "$key" "${REQUIRED[$key]}")
    act=$(cfg_get "$out" "$key")
    act=$(normalize_value "$key" "${act%% *}")
    if [[ $act != "$exp" ]]; then
      warn "[EFFECTIVE-CONFIG] ${label}: ${key} expected '${exp}', effective '${act:-<unset>}'"
      bad=1
    fi
  done
  if (( bad )); then return 1; fi
  info "[EFFECTIVE-CONFIG] ${label}: all ${#KEY_ORDER[@]} managed settings compliant."
  return 0
}

verify_effective() {
  local out spec failures=0 am
  out=$(run_sshd_T) || return 1
  compare_cfg 'global (Match blocks not applied)' "$out" || failures=$((failures + 1))
  for spec in "${CONTEXTS[@]}"; do
    if ! out=$(run_sshd_T "$spec"); then failures=$((failures + 1)); continue; fi
    compare_cfg "context ${spec}" "$out" || failures=$((failures + 1))
  done
  for spec in "${ADVISORY_CONTEXTS[@]}"; do
    if out=$(run_sshd_T "$spec"); then
      compare_cfg "advisory context ${spec}" "$out" || warn "Advisory context not compliant (accepted via --allow-match-overrides)."
    fi
  done
  if [[ -n $ADMIN_USER ]]; then
    if out=$(run_sshd_T "user=${ADMIN_USER},host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"); then
      am=$(cfg_get "$out" authenticationmethods)
      if ! authmethods_allow_publickey_only "${am:-any}"; then
        err "[EFFECTIVE-CONFIG] AuthenticationMethods '${am}' would lock out '${ADMIN_USER}'."
        failures=$((failures + 1))
      fi
    else
      failures=$((failures + 1))
    fi
  fi
  for m in "${MANUAL_REVIEW[@]}"; do
    warn "[MANUAL-REVIEW] No representative test context could be derived for: ${m}"
  done
  (( failures == 0 ))
}

# --------------------------------------------------------------------------
# Planning
# --------------------------------------------------------------------------
render_dropin() {
  {
    printf '%s\n' "# ${DROPIN_NAME} - managed by ${SCRIPT_NAME}; manual edits are overwritten."
    printf '%s\n' '# Read before later drop-ins (lexical order) and before directives that follow'
    printf '%s\n' '# the Include line in /etc/ssh/sshd_config. For most keywords sshd uses the'
    printf '%s\n' '# first value it obtains. Match blocks elsewhere can still override some'
    printf '%s\n' '# of these for matching connections; verify with: sshd -T -C user=...,host=...,addr=...'
    printf '%s\n' '# "KbdInteractiveAuthentication" is the sshd_config(5) keyword for keyboard-interactive auth.'
    printf '%s\n' "${DIRECTIVES[@]}"
  } >"$1"
}

render_main_with_include() {
  {
    printf '%s\n' "# Added by ${SCRIPT_NAME}: read the hardening drop-in first (first-value precedence)."
    printf 'Include %s\n' "$DROPIN_PATH"
    cat -- "$MAIN_CONFIG"
  } >"$1"
}

set_blocker() { if (( PLAN_BLOCKER == 0 )); then PLAN_BLOCKER=$1; PLAN_BLOCKER_MSG=$2; fi; }

plan_changes() {
  local c n
  STAGED_DROPIN="${WORK_DIR}/${DROPIN_NAME}"
  render_dropin "$STAGED_DROPIN"
  if ! "$SSHD_BIN" -t -f "$STAGED_DROPIN" 2>"${WORK_DIR}/syntax.err"; then
    log_file_lines ERROR '  sshd: ' "${WORK_DIR}/syntax.err"
    die "$E_VALIDATE" "Generated drop-in failed standalone syntax validation (sshd -t -f)."
  fi
  info "Generated drop-in passes standalone syntax validation (sshd -t -f <staged file>)."

  DROPIN_CHANGE=1
  if [[ -f $DROPIN_PATH ]] && cmp -s -- "$STAGED_DROPIN" "$DROPIN_PATH"; then DROPIN_CHANGE=0; fi

  VIRTUAL=()
  VIRTUAL[$DROPIN_PATH]=$STAGED_DROPIN
  MAIN_CHANGE=0
  analyze_config
  if ! evaluate_precedence; then
    for c in "${PRECEDENCE_CONFLICTS[@]}"; do warn "Precedence: ${c}"; done
    if (( FIX_PRECEDENCE )); then
      STAGED_MAIN="${WORK_DIR}/sshd_config"
      render_main_with_include "$STAGED_MAIN"
      VIRTUAL[$MAIN_CONFIG]=$STAGED_MAIN
      MAIN_CHANGE=1
      analyze_config
      if evaluate_precedence; then
        info "Precedence resolved by prepending 'Include ${DROPIN_PATH}' to ${MAIN_CONFIG} (--fix-precedence)."
      else
        for c in "${PRECEDENCE_CONFLICTS[@]}"; do warn "Precedence (after fix): ${c}"; done
        set_blocker "$E_CONFLICT" "Precedence conflicts remain even with --fix-precedence."
      fi
    else
      set_blocker "$E_CONFLICT" "Precedence conflicts detected. Resolve them manually, or re-run with --fix-precedence."
    fi
  else
    info "Precedence: the drop-in governs every managed setting at global scope (static analysis)."
  fi

  evaluate_match_blocks
  if (( MATCH_NONCOMPLIANT > 0 )); then
    if (( ALLOW_MATCH_OVERRIDES )); then
      warn "${MATCH_NONCOMPLIANT} Match override(s) accepted (--allow-match-overrides); those contexts will NOT be compliant."
    else
      set_blocker "$E_CONFLICT" "${MATCH_NONCOMPLIANT} Match block override(s) of managed settings found. Edit them manually or use --allow-match-overrides."
    fi
  fi
  for n in "${PARSE_NOTES[@]}"; do warn "Parser: ${n}"; done
  build_contexts
}

print_plan() {
  local cur key exp pred src curv old
  cur=$(run_sshd_T 2>/dev/null || true)
  echo
  echo "=== DRY RUN: no files are written and ${SERVICE} is not reloaded ==="
  echo
  if (( DROPIN_CHANGE )); then
    echo "Drop-in ${DROPIN_PATH}: WOULD BE $( [[ -f $DROPIN_PATH ]] && echo UPDATED || echo CREATED )"
    old=/dev/null; [[ -f $DROPIN_PATH ]] && old=$DROPIN_PATH
    diff -u --label "current ${DROPIN_PATH}" --label "proposed ${DROPIN_PATH}" "$old" "$STAGED_DROPIN" || true
  else
    echo "Drop-in ${DROPIN_PATH}: already up to date"
  fi
  echo
  if (( MAIN_CHANGE )); then
    echo "Main config ${MAIN_CONFIG}: WOULD BE MODIFIED (one Include line prepended)"
    diff -u --label "current ${MAIN_CONFIG}" --label "proposed ${MAIN_CONFIG}" "$MAIN_CONFIG" "$STAGED_MAIN" || true
  else
    echo "Main config ${MAIN_CONFIG}: unchanged"
  fi
  echo
  echo "Managed settings (current = sshd -T now; predicted = static analysis of proposed files):"
  printf '  %-30s %-18s %-18s %s\n' KEYWORD CURRENT PREDICTED 'PREDICTED SOURCE'
  for key in "${KEY_ORDER[@]}"; do
    exp=$(normalize_value "$key" "${REQUIRED[$key]}")
    curv=$(cfg_get "$cur" "$key"); curv=$(normalize_value "$key" "${curv%% *}")
    pred=${FIRST_VAL[$key]:-?}; src=${FIRST_SRC[$key]:-?}
    printf '  %-30s %-18s %-18s %s%s\n' "$key" "${curv:-?}" "$pred" "$src" "$( [[ $pred == "$exp" ]] || echo '  <-- NOT COMPLIANT')"
  done
  echo
  echo "Connection contexts that apply mode would verify with sshd -T -C:"
  for key in "${CONTEXTS[@]}"; do echo "  strict:   ${key}"; done
  for key in "${ADVISORY_CONTEXTS[@]}"; do echo "  advisory: ${key}"; done
  for key in "${MANUAL_REVIEW[@]}"; do echo "  MANUAL REVIEW: ${key}"; done
  echo
  echo "Apply mode would:"
  echo "  1. ask for recovery-console and key-login confirmation"
  echo "  2. back up ${MAIN_CONFIG} and ${DROPIN_DIR}/ to ${BACKUP_ROOT}/<UTC-timestamp>-<pid>/"
  echo "  3. write the file(s) above atomically; run sshd -t, then sshd -T (global + contexts)"
  if (( AUTO_ROLLBACK )); then
    echo "  4. arm an automatic rollback timer (${CONFIRM_TIMEOUT}s) via systemd-run"
  else
    echo "  4. (automatic rollback timer DISABLED)"
  fi
  echo "  5. systemctl reload ${SERVICE}; check service health"
  echo "  6. wait for: sudo ${SCRIPT_NAME}.sh --confirm <ID> from a NEW SSH session"
  echo
  echo "NOTE: predicted values come from static parsing. Apply mode treats sshd -T as authoritative."
  if (( PLAN_BLOCKER )); then echo; echo "BLOCKER (exit ${PLAN_BLOCKER}): ${PLAN_BLOCKER_MSG}"; fi
}

# --------------------------------------------------------------------------
# Backup / write / restore
# --------------------------------------------------------------------------
manifest_get() { # $1=manifest file $2=key
  [[ $2 =~ ^[a-z0-9_]+$ ]] || return 1
  awk -v k="$2" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$1"
}
manifest_add() { printf '%s=%s\n' "$1" "$2" >>"${BACKUP_DIR}/manifest"; }

create_backup() {
  local existed=0
  install -d -m 0700 -o root -g root -- "$BACKUP_ROOT"
  check_path_safety "$BACKUP_ROOT" dir
  BACKUP_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  BACKUP_DIR="${BACKUP_ROOT}/${BACKUP_ID}"
  mkdir -m 0700 -- "$BACKUP_DIR"
  cp -a -- "$MAIN_CONFIG" "${BACKUP_DIR}/sshd_config"
  cp -a -- "$DROPIN_DIR" "${BACKUP_DIR}/sshd_config.d"
  cmp -s -- "$MAIN_CONFIG" "${BACKUP_DIR}/sshd_config" || die "$E_GENERAL" "Backup verification failed for ${MAIN_CONFIG}."
  if [[ -f $DROPIN_PATH ]]; then
    existed=1
    cmp -s -- "$DROPIN_PATH" "${BACKUP_DIR}/sshd_config.d/${DROPIN_NAME}" || die "$E_GENERAL" "Backup verification failed for ${DROPIN_PATH}."
  fi
  {
    printf 'id=%s\n' "$BACKUP_ID"
    printf 'created_utc=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf 'script_version=%s\n' "$SCRIPT_VERSION"
    printf 'admin_user=%s\n' "$ADMIN_USER"
    printf 'dropin_existed=%s\n' "$existed"
    printf 'main_modified=%s\n' "$MAIN_CHANGE"
    printf 'main_sha256_before=%s\n' "$(sha256_of "$MAIN_CONFIG")"
    printf 'dropin_sha256_before=%s\n' "$(sha256_of "$DROPIN_PATH")"
  } >"${BACKUP_DIR}/manifest"
  if (( AUTO_ROLLBACK )); then
    install -m 0700 -o root -g root -- "$SELF_PATH" "${BACKUP_DIR}/${SCRIPT_NAME}.sh"
  fi
  info "Backup created: ${BACKUP_DIR} (configuration files only; no host keys)."
}

write_changes() {
  CHANGES_PENDING=1
  if (( DROPIN_CHANGE )); then
    atomic_install "$STAGED_DROPIN" "$DROPIN_PATH" 0644
    info "Wrote ${DROPIN_PATH} (root:root 0644)."
  fi
  if (( MAIN_CHANGE )); then
    atomic_install "$STAGED_MAIN" "$MAIN_CONFIG" "$(stat -c '%a' -- "$MAIN_CONFIG")"
    info "Prepended Include line to ${MAIN_CONFIG}."
  fi
  manifest_add dropin_sha256_after "$(sha256_of "$DROPIN_PATH")"
  manifest_add main_sha256_after "$(sha256_of "$MAIN_CONFIG")"
}

restore_files() { # $1 = backup directory
  local b=$1 existed main_mod
  existed=$(manifest_get "${b}/manifest" dropin_existed) || return 1
  main_mod=$(manifest_get "${b}/manifest" main_modified) || return 1
  case $existed in
    1)
      [[ -f ${b}/sshd_config.d/${DROPIN_NAME} ]] || { err "Backup copy of the drop-in is missing."; return 1; }
      atomic_install "${b}/sshd_config.d/${DROPIN_NAME}" "$DROPIN_PATH" "$(stat -c '%a' -- "${b}/sshd_config.d/${DROPIN_NAME}")" || return 1 ;;
    0) rm -f -- "$DROPIN_PATH" || return 1 ;;
    *) err "Manifest is corrupt (dropin_existed='${existed}')."; return 1 ;;
  esac
  if [[ $main_mod == 1 ]]; then
    atomic_install "${b}/sshd_config" "$MAIN_CONFIG" "$(stat -c '%a' -- "${b}/sshd_config")" || return 1
  fi
  return 0
}

validate_syntax() {
  if "$SSHD_BIN" -t 2>"${WORK_DIR}/sshd_t.err"; then
    info "[CONFIG-VALIDATION] sshd -t: PASSED"
    return 0
  fi
  err "[CONFIG-VALIDATION] sshd -t: FAILED"
  log_file_lines ERROR '  sshd: ' "${WORK_DIR}/sshd_t.err"
  die "$E_VALIDATE" "Configuration rejected by sshd -t; pre-change files will be restored; ${SERVICE} was not reloaded."
}

# --------------------------------------------------------------------------
# Service operations
# --------------------------------------------------------------------------
arm_rollback_timer() {
  local unit="${TIMER_PREFIX}-${BACKUP_ID}"
  if (( ! AUTO_ROLLBACK )); then
    warn "Automatic rollback timer DISABLED (--no-auto-rollback). Recovery depends on console access."
    return 0
  fi
  systemd-run --quiet --collect --unit="$unit" \
    --description="${SCRIPT_NAME} automatic SSH configuration rollback ${BACKUP_ID}" \
    --on-active="${CONFIRM_TIMEOUT}s" --timer-property=AccuracySec=1s \
    /bin/bash "${BACKUP_DIR}/${SCRIPT_NAME}.sh" --rollback "$BACKUP_ID" --non-interactive --auto
  systemctl is-active --quiet "${unit}.timer" || die "$E_GENERAL" "Failed to arm ${unit}.timer."
  TIMER_ARMED=1
  info "Automatic rollback armed: ${unit}.timer fires in ${CONFIRM_TIMEOUT}s unless confirmed."
}

disarm_timer() { # $1 = backup id
  local unit="${TIMER_PREFIX}-$1"
  if systemctl is-active --quiet "${unit}.timer"; then
    systemctl stop "${unit}.timer" || true
    info "Rollback timer ${unit}.timer stopped."
  fi
}

listen_probe_addr() { # first ListenAddress -> loopback equivalent
  local la a
  la=$(cfg_get "$1" listenaddress)
  if [[ $la == \[*\]:* ]]; then a=${la#[}; a=${a%%]*}; else a=${la%:*}; fi
  case $a in
    ''|0.0.0.0) a='127.0.0.1' ;;
    ::) a='::1' ;;
  esac
  printf '%s' "$a"
}

health_check() {
  local i cfg port addr listening='' banner=''
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if systemctl is-active --quiet "$SERVICE"; then break; fi
    sleep 1
  done
  systemctl is-active --quiet "$SERVICE" || { err "[SERVICE-HEALTH] ${SERVICE} is not active."; return 1; }
  cfg=$(run_sshd_T) || return 1
  port=$(cfg_get "$cfg" port); port=${port:-22}
  addr=$(listen_probe_addr "$cfg")
  for i in 1 2 3 4 5 6 7 8 9 10; do
    listening=$(ss -Hltn "sport = :${port}" 2>/dev/null || true)
    [[ -n $listening ]] && break
    sleep 1
  done
  [[ -n $listening ]] || { err "[SERVICE-HEALTH] nothing is listening on TCP ${port}."; return 1; }
  if command -v ssh-keyscan >/dev/null 2>&1; then
    banner=$(timeout 20 ssh-keyscan -T 5 -p "$port" "$addr" 2>/dev/null || true)
    [[ -n $banner ]] || { err "[SERVICE-HEALTH] no SSH key exchange from ${addr}:${port}."; return 1; }
    info "[SERVICE-HEALTH] ${SERVICE} active, TCP ${port} listening, key exchange with ${addr}:${port} succeeded."
  else
    warn "[SERVICE-HEALTH] ssh-keyscan not installed; protocol-level probe skipped."
    info "[SERVICE-HEALTH] ${SERVICE} active, TCP ${port} listening."
  fi
  if [[ -n $RELOAD_EPOCH ]]; then
    local errs
    errs=$(journalctl -u "$SERVICE" --since "@${RELOAD_EPOCH}" -p err --no-pager -o cat 2>/dev/null || true)
    if [[ -n $errs ]]; then warn "[SERVICE-HEALTH] ${SERVICE} logged error-priority messages since the reload; review: journalctl -u ${SERVICE} -p err"; fi
  fi
  return 0
}

restart_or_reload() {
  if systemctl is-active --quiet "$SERVICE"; then
    systemctl reload "$SERVICE"
  else
    warn "${SERVICE} is not active; restarting it to restore access."
    systemctl restart "$SERVICE"
  fi
}

immediate_rollback() {
  err "Rolling back immediately from ${BACKUP_DIR}."
  restore_files "$BACKUP_DIR" || { err "File restore failed."; return 1; }
  if ! "$SSHD_BIN" -t 2>"${WORK_DIR}/rb_t.err"; then
    log_file_lines ERROR '  sshd: ' "${WORK_DIR}/rb_t.err"
    err "Restored configuration fails sshd -t; NOT reloading. Use the recovery console."
    return 1
  fi
  RELOAD_EPOCH=$(date +%s)
  restart_or_reload || return 1
  : >"${BACKUP_DIR}/ROLLED_BACK"
  disarm_timer "$BACKUP_ID"
  info "Immediate rollback completed."
}

# --------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------
do_apply() {
  if (( ! DRY_RUN )); then init_log_file; acquire_lock 0; fi
  info "${SCRIPT_NAME} ${SCRIPT_VERSION}: $( (( DRY_RUN )) && echo 'DRY RUN' || echo 'APPLY' ) started."
  preflight_common
  resolve_admin_user
  plan_changes

  if (( DRY_RUN )); then
    check_admin_keys
    print_plan
    exit "$PLAN_BLOCKER"
  fi
  if (( PLAN_BLOCKER )); then die "$PLAN_BLOCKER" "$PLAN_BLOCKER_MSG"; fi

  if (( ! DROPIN_CHANGE && ! MAIN_CHANGE )); then
    info "Managed files are already up to date; verifying the effective configuration."
    if verify_effective; then
      info "No changes required. [CONFIG-VALIDATION] compliant on disk. No reload performed."
      info "Note: this does not prove the running daemon has loaded these files or that remote login works."
      exit "$E_OK"
    fi
    die "$E_VERIFY" "Managed files are current but the effective configuration is NOT compliant (see warnings)."
  fi

  check_admin_keys
  if (( AUTO_ROLLBACK )); then
    SELF_PATH=$(readlink -f -- "${BASH_SOURCE[0]}")
    [[ -f $SELF_PATH ]] || die "$E_USAGE" "Run this script from a regular file (needed for the rollback timer)."
    command -v systemd-run >/dev/null 2>&1 || die "$E_SSH" "systemd-run not found (needed for the rollback timer)."
  else
    SELF_PATH=$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || echo "${SCRIPT_NAME}.sh")
  fi
  obtain_operator_confirmation

  create_backup
  write_changes
  validate_syntax
  if ! verify_effective; then
    die "$E_VERIFY" "Effective configuration is not compliant; pre-change files will be restored; ${SERVICE} was not reloaded."
  fi
  info "[EFFECTIVE-CONFIG] sshd -T verification PASSED (global + ${#CONTEXTS[@]} strict context(s))."

  arm_rollback_timer
  RELOAD_EPOCH=$(date +%s)
  if ! systemctl reload "$SERVICE"; then
    err "systemctl reload ${SERVICE} failed."
    CHANGES_PENDING=0
    immediate_rollback || die "$E_ROLLBACK" "Reload failed AND rollback failed. Use the recovery console."
    exit "$E_HEALTH"
  fi
  CHANGES_PENDING=0
  manifest_add reload_epoch "$RELOAD_EPOCH"
  info "${SERVICE} reloaded."

  if ! health_check; then
    immediate_rollback || die "$E_ROLLBACK" "Health check failed AND rollback failed. Use the recovery console."
    exit "$E_HEALTH"
  fi
  release_lock

  cat >&2 <<EOF

  ======================================================================
   RESULT (backup ID ${BACKUP_ID})
    [CONFIG-VALIDATION]  sshd -t ................................ PASSED
    [EFFECTIVE-CONFIG]   sshd -T (global + contexts) ............ PASSED
    [SERVICE-HEALTH]     ${SERVICE} active and accepting connections
    [REMOTE-AUTH-TEST]   NOT PERFORMED BY THIS SCRIPT
       Configuration validation does NOT prove that remote login works.

   NEXT STEP - keep this session open. From a NEW terminal:
     ssh -o PreferredAuthentications=publickey -o PasswordAuthentication=no ${ADMIN_USER}@<this-host>
     sudo ${SELF_PATH} --confirm ${BACKUP_ID}
EOF
  if (( AUTO_ROLLBACK )); then
    echo "   Without confirmation the change is rolled back automatically in ${CONFIRM_TIMEOUT}s." >&2
    echo "  ======================================================================" >&2
    if (( ! NON_INTERACTIVE )); then
      info "Waiting for confirmation (Ctrl-C stops waiting; the rollback timer stays armed)."
      local deadline=$(( $(date +%s) + CONFIRM_TIMEOUT + 30 ))
      while :; do
        if [[ -e ${BACKUP_DIR}/CONFIRMED ]]; then info "Change confirmed; hardening retained."; exit "$E_OK"; fi
        if [[ -e ${BACKUP_DIR}/ROLLED_BACK ]]; then err "Automatic rollback executed (no confirmation)."; exit "$E_CONFIRM"; fi
        (( $(date +%s) < deadline )) || { warn "Stopped waiting; check with --list-backups."; exit "$E_CONFIRM"; }
        sleep 5
      done
    fi
    info "Non-interactive apply finished; confirmation pending."
  else
    echo "   Automatic rollback is DISABLED; roll back manually with --rollback ${BACKUP_ID}." >&2
    echo "  ======================================================================" >&2
  fi
  exit "$E_OK"
}

do_confirm() {
  local b admin epoch unit n
  init_log_file
  acquire_lock 60
  check_os
  check_openssh
  b="${BACKUP_ROOT}/${TARGET_ID}"
  [[ -d $b && ! -L $b && -f ${b}/manifest ]] || die "$E_CONFIRM" "Backup ${TARGET_ID} not found."
  BACKUP_DIR=$b
  if [[ -e ${b}/ROLLED_BACK ]]; then die "$E_CONFIRM" "Change ${TARGET_ID} has already been rolled back; nothing to confirm."; fi
  if [[ -e ${b}/CONFIRMED ]]; then info "Change ${TARGET_ID} is already confirmed."; exit "$E_OK"; fi
  admin=$(manifest_get "${b}/manifest" admin_user)
  epoch=$(manifest_get "${b}/manifest" reload_epoch)
  [[ $admin =~ $USER_RE ]] || die "$E_CONFIRM" "Manifest has an invalid admin_user."
  [[ $epoch =~ ^[0-9]+$ ]] || die "$E_CONFIRM" "Manifest has no reload timestamp (the change was never reloaded)."
  ADMIN_USER=$admin
  n=$(login_evidence_count "@${epoch}")
  if (( n > 0 )); then
    info "[REMOTE-AUTH-EVIDENCE] sshd logged ${n} successful publickey login(s) for '${admin}' since the reload."
  elif (( CONFIRM_NO_EVIDENCE )); then
    warn "[REMOTE-AUTH-EVIDENCE] none found; confirming anyway (--confirm-without-log-evidence)."
  else
    die "$E_CONFIRM" "No 'Accepted publickey for ${admin}' since the reload. Log in again with a key in a NEW session and retry. The rollback timer stays armed."
  fi
  unit="${TIMER_PREFIX}-${TARGET_ID}"
  if systemctl is-active --quiet "${unit}.service"; then
    die "$E_CONFIRM" "The rollback is running right now; confirmation is too late."
  fi
  if systemctl is-active --quiet "${unit}.timer"; then
    systemctl stop "${unit}.timer"
    info "Rollback timer ${unit}.timer disarmed."
  else
    warn "Rollback timer ${unit}.timer is not active (disabled or already elapsed)."
  fi
  : >"${b}/CONFIRMED"
  manifest_add confirmed_utc "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  info "Change ${TARGET_ID} confirmed and retained."
  exit "$E_OK"
}

do_rollback() {
  local b id cur_sha exp_sha ans='' snap
  if (( ! DRY_RUN )); then init_log_file; acquire_lock 120; fi
  check_os
  check_openssh
  systemctl cat "$SERVICE" >/dev/null 2>&1 || die "$E_SSH" "Unit ${SERVICE} not found."
  if [[ -n $TARGET_ID ]]; then
    id=$TARGET_ID
  else
    id=''
    for b in "$BACKUP_ROOT"/*/; do
      b=${b%/}; b=${b##*/}
      if [[ $b =~ $ID_RE ]]; then id=$b; fi
    done
    [[ -n $id ]] || die "$E_ROLLBACK" "No backups found under ${BACKUP_ROOT}."
  fi
  b="${BACKUP_ROOT}/${id}"
  [[ -d $b && ! -L $b && -f ${b}/manifest ]] || die "$E_ROLLBACK" "Backup ${id} not found or incomplete."
  check_path_safety "$b" dir
  BACKUP_DIR=$b; BACKUP_ID=$id

  if (( AUTO_INVOKED )) && [[ -e ${b}/CONFIRMED ]]; then
    info "Automatic rollback skipped: change ${id} was confirmed."; exit "$E_OK"
  fi
  if [[ -e ${b}/ROLLED_BACK ]]; then warn "Backup ${id} was already rolled back; restoring again (idempotent)."; fi

  exp_sha=$(manifest_get "${b}/manifest" dropin_sha256_after || true)
  cur_sha=$(sha256_of "$DROPIN_PATH")
  if [[ -n $exp_sha && $exp_sha != "$cur_sha" ]]; then
    warn "${DROPIN_PATH} changed since backup ${id} was applied; the current copy will be saved before restoring."
  fi

  if (( DRY_RUN )); then
    echo "=== DRY RUN: rollback of ${id} ==="
    echo "Drop-in: $( [[ $(manifest_get "${b}/manifest" dropin_existed) == 1 ]] && echo "restore ${b}/sshd_config.d/${DROPIN_NAME}" || echo "remove ${DROPIN_PATH}" )"
    echo "Main config: $( [[ $(manifest_get "${b}/manifest" main_modified) == 1 ]] && echo "restore ${b}/sshd_config" || echo 'unchanged' )"
    echo "Then: sshd -t; systemctl reload ${SERVICE}; health check."
    exit "$E_OK"
  fi

  if (( ! NON_INTERACTIVE )); then
    read -r -p "Type ROLLBACK to restore backup ${id}: " ans </dev/tty || true
    [[ $ans == ROLLBACK ]] || die "$E_DECLINED" "Rollback not confirmed."
  fi

  snap="${b}/pre-rollback-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -m 0700 -- "$snap"
  cp -a -- "$MAIN_CONFIG" "${snap}/sshd_config"
  if [[ -f $DROPIN_PATH ]]; then cp -a -- "$DROPIN_PATH" "${snap}/${DROPIN_NAME}"; fi
  info "Current state saved to ${snap}."

  restore_files "$b" || die "$E_ROLLBACK" "Restoring files from ${b} failed."
  info "Files restored from ${b}."
  if ! "$SSHD_BIN" -t 2>"${WORK_DIR}/rb_t.err"; then
    log_file_lines ERROR '  sshd: ' "${WORK_DIR}/rb_t.err"
    die "$E_ROLLBACK" "Restored configuration fails sshd -t; ${SERVICE} NOT reloaded (the running daemon keeps its current in-memory config)."
  fi
  RELOAD_EPOCH=$(date +%s)
  restart_or_reload || die "$E_ROLLBACK" "Reload/restart of ${SERVICE} failed after restoring files."
  health_check || die "$E_ROLLBACK" "${SERVICE} health check failed after rollback."
  : >"${b}/ROLLED_BACK"
  manifest_add rolled_back_utc "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  if (( ! AUTO_INVOKED )); then disarm_timer "$id"; fi
  info "Rollback of ${id} completed."
  exit "$E_OK"
}

do_verify() {
  check_os
  check_openssh
  check_service
  resolve_admin_user soft
  if ! "$SSHD_BIN" -t 2>"${WORK_DIR}/v_t.err"; then
    log_file_lines ERROR '  sshd: ' "${WORK_DIR}/v_t.err"
    die "$E_VALIDATE" "[CONFIG-VALIDATION] sshd -t: FAILED"
  fi
  info "[CONFIG-VALIDATION] sshd -t: PASSED"
  analyze_config
  evaluate_match_blocks
  build_contexts
  if verify_effective; then
    info "Effective configuration is compliant on disk. Remote authentication was NOT tested."
    exit "$E_OK"
  fi
  exit "$E_VERIFY"
}

do_list() {
  local d id status
  if [[ ! -d $BACKUP_ROOT ]]; then info "No backups."; exit "$E_OK"; fi
  printf '%-26s %-22s %-14s %s\n' ID CREATED_UTC STATUS ADMIN
  for d in "$BACKUP_ROOT"/*/; do
    d=${d%/}; id=${d##*/}
    [[ $id =~ $ID_RE && -f ${d}/manifest ]] || continue
    status='pending'
    if [[ -e ${d}/CONFIRMED ]]; then status='confirmed'; fi
    if [[ -e ${d}/ROLLED_BACK ]]; then status='rolled-back'; fi
    printf '%-26s %-22s %-14s %s\n' "$id" "$(manifest_get "${d}/manifest" created_utc)" "$status" "$(manifest_get "${d}/manifest" admin_user)"
  done
  exit "$E_OK"
}

# --------------------------------------------------------------------------
main() {
  parse_args "$@"
  require_root
  WORK_DIR=$(mktemp -d "/tmp/${SCRIPT_NAME}.XXXXXX")
  case $MODE in
    apply) do_apply ;;
    verify) do_verify ;;
    confirm) do_confirm ;;
    rollback) do_rollback ;;
    list) do_list ;;
    *) usage_die "Unknown mode." ;;
  esac
}

main "$@"
