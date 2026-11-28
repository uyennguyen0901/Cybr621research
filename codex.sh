#!/bin/bash
# Debian 12, stock OpenSSH ssh.service, TCP 22.
# Backups contain the previous main configuration. Included files are read in place.
# Run --help for usage and exit statuses.

set -Eeuo pipefail
umask 077
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH ENV BASH_ENV

readonly CONFIG=/etc/ssh/sshd_config
readonly BACKUPS=/etc/ssh/.sshd-hardening-backups
readonly SERVICE=ssh.service
readonly SSHD=/usr/sbin/sshd
readonly BEGIN_MARK='# BEGIN managed SSH hardening'
readonly END_MARK='# END managed SSH hardening'
readonly -a POLICY=(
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

mode=apply
rollback_id=
admin=
declare -a contexts=()
declare -A managed=()
scratch=
backup_id=
restore_needed=0
reload_attempted=0

log() {
    printf 'ssh-harden: %s\n' "$*" >&2
}

die() {
    local code=$1
    shift
    log "$*"
    exit "$code"
}

usage() {
    cat <<'EOF'
Usage:
  ssh-harden.sh [--dry-run] --admin USER --context SPEC [--context SPEC ...]
  ssh-harden.sh --rollback BACKUP_ID --admin USER --context SPEC [--context SPEC ...]
  ssh-harden.sh --help

SPEC must use this order:
  user=USER,host=CLIENT_HOST,addr=CLIENT_IP,laddr=SERVER_IP,lport=22
  Optionally append ,rdomain=ROUTING_DOMAIN.

Supply at least one context for the non-root sudo administrator.
Use a local terminal or verified recovery console for interactive operations.

Exit statuses:
  0  Preflight passed, change committed, or configuration already matched
  2  Invalid arguments
  3  Unsupported environment, unsafe filesystem state, or lock unavailable
  4  Syntax, policy, listener, or effective-configuration validation failed
  5  Confirmation or remote access check declined, interrupted, or timed out
  6  I/O, backup, reload, or service-health failure
  7  Automatic recovery failed and requires console intervention
EOF
}

while (( $# )); do
    case "$1" in
        --dry-run)
            [[ $mode == apply ]] || die 2 'Choose one operation.'
            mode=dry-run
            shift
            ;;
        --rollback)
            [[ $mode == apply && $# -ge 2 ]] || die 2 'Supply one rollback ID.'
            mode=rollback
            rollback_id=$2
            shift 2
            ;;
        --admin)
            [[ $# -ge 2 && -z $admin ]] || die 2 'Supply one administrator name.'
            admin=$2
            shift 2
            ;;
        --context)
            [[ $# -ge 2 ]] || die 2 'Supply a connection specification.'
            contexts+=("$2")
            shift 2
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            die 2 'Unknown argument. See --help.'
            ;;
    esac
done

[[ $admin && ${#contexts[@]} -gt 0 ]] ||
    die 2 'An administrator and at least one connection context are required.'

if [[ $mode == rollback ]]; then
    [[ $rollback_id =~ ^[0-9]{8}T[0-9]{6}Z\.[a-zA-Z0-9]{8}$ ]] ||
        die 2 'Invalid rollback ID.'
fi

admin_context=0
context_pattern='^user=([^,[:space:]]+),host=[^,[:space:]]+,addr=[^,[:space:]]+,laddr=[^,[:space:]]+,lport=22(,rdomain=[^,[:space:]]+)?$'
for spec in "${contexts[@]}"; do
    [[ $spec =~ $context_pattern && $spec != *[[:cntrl:]]* ]] ||
        die 2 'Invalid connection context. See --help.'
    if [[ ${BASH_REMATCH[1]} == "$admin" ]]; then
        admin_context=1
    fi
done
(( admin_context )) || die 2 'Supply a context for the administrator.'

trap 'log "Unexpected failure near script line $LINENO."; exit 6' ERR
trap 'exit 5' HUP INT TERM

(( EUID == 0 )) || die 3 'Run as root through sudo or from the recovery console.'
[[ -r /etc/os-release ]] || die 3 'Cannot identify the operating system.'
# Debian supplies this root-controlled shell-compatible file.
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 12 ]] ||
    die 3 'This script requires Debian 12.'
[[ $(dpkg-query -W -f='${Status}' openssh-server 2>/dev/null) == \
    'install ok installed' && -x $SSHD ]] ||
    die 3 'The openssh-server package must be installed.'

admin_uid=$(id -u -- "$admin" 2>/dev/null) || die 3 'Administrator lookup failed.'
[[ $admin_uid =~ ^[0-9]+$ && $admin_uid != 0 ]] ||
    die 3 'The administrator must have a nonzero UID.'

safe_directory() {
    local path=$1 metadata owner permissions
    [[ -d $path && ! -L $path ]] || return 1
    metadata=$(stat -c '%u %a' -- "$path") || return 1
    read -r owner permissions <<< "$metadata"
    [[ $owner == 0 ]] && (( (8#$permissions & 022) == 0 ))
}

safe_config() {
    local path=$1 metadata owner permissions links
    [[ -f $path && ! -L $path ]] || return 1
    metadata=$(stat -c '%u %a %h' -- "$path") || return 1
    read -r owner permissions links <<< "$metadata"
    [[ $owner == 0 && $links == 1 ]] && (( (8#$permissions & 07022) == 0 ))
}

safe_directory /etc && safe_directory /etc/ssh && safe_config "$CONFIG" ||
    die 3 'Unsafe ownership, permissions, file type, or link count under /etc/ssh.'

# Lock the stable directory inode across atomic replacements of the config file.
exec {lock_fd}< /etc/ssh || die 3 'Cannot open the SSH directory for locking.'
flock -n -x "$lock_fd" || die 3 'Another hardening operation holds the lock.'

# Require the standard Debian service entry points. Other unit settings and
# EnvironmentFile contents still require operator review.
exec_start=$(systemctl show -p ExecStart --value "$SERVICE") ||
    die 3 'Cannot inspect ssh.service.'
case "$exec_start" in
    *'path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ;'*) ;;
    *) die 3 'Unsupported ssh.service ExecStart. Review the service definition.' ;;
esac

exec_reload=$(systemctl show -p ExecReload --value "$SERVICE") ||
    die 3 'Cannot inspect ssh.service reload commands.'
case "$exec_reload" in
    *'path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t ;'*\
*'path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ;'*) ;;
    *) die 3 'Unsupported ssh.service ExecReload. Review the service definition.' ;;
esac

check_running_master() {
    local pid executable title
    pid=$(systemctl show -p MainPID --value "$SERVICE") || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    executable=$(readlink -- "/proc/$pid/exe") || return 1
    [[ $executable == "$SSHD" ]] || return 1

    # sshd normally rewrites argv into one process-title string.
    # Reject visible arguments beyond the stock "-D" invocation.
    local -a argv=()
    mapfile -d '' -t argv < "/proc/$pid/cmdline" || return 1
    case ${#argv[@]} in
        1)
            title=${argv[0]}
            [[ $title =~ ^sshd:\ /usr/sbin/sshd\ -D\ \[listener\](\ .*)?$ ]]
            ;;
        2)
            [[ ${argv[0]} == "$SSHD" && ${argv[1]} == -D ]]
            ;;
        *) return 1 ;;
    esac
}

service_healthy() {
    local pid listeners
    systemctl is-active --quiet "$SERVICE" || return 1
    pid=$(systemctl show -p MainPID --value "$SERVICE") || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    listeners=$(ss -H -ltnp 'sport = :22') || return 1
    [[ $listeners == *"pid=$pid,"* ]]
}

wait_for_health() {
    local attempt
    for (( attempt=0; attempt<10; attempt++ )); do
        if service_healthy; then
            return 0
        fi
        sleep 1
    done
    return 1
}

systemctl is-active --quiet "$SERVICE" && check_running_master && service_healthy ||
    die 3 'Expected an active, stock ssh.service master listening on TCP 22.'

cleanup() {
    local status=$?
    trap - EXIT ERR
    trap '' HUP INT TERM
    set +e

    if (( restore_needed )); then
        log "Restoring configuration from backup $backup_id."
        if ! cp --preserve=all -- "$BACKUPS/$backup_id/sshd_config" "$scratch/restore" ||
           ! "$SSHD" -t -f "$scratch/restore" ||
           ! mv -fT -- "$scratch/restore" "$CONFIG"; then
            log "Recovery failed. Restore backup $backup_id from the console."
            status=7
        elif (( reload_attempted )); then
            if ! systemctl reload "$SERVICE" || ! wait_for_health; then
                log "Backup $backup_id is on disk. Recover ssh.service from the console."
                status=7
            else
                log 'Previous configuration restored and service listener detected.'
            fi
        fi
    fi

    if ! rm -rf -- "$scratch"; then
        log 'Could not remove the private staging directory.'
        (( status != 0 )) || status=6
    fi
    exit "$status"
}

scratch=$(mktemp -d -- /etc/ssh/.sshd-hardening-work.XXXXXXXX) ||
    die 6 'Cannot create a private staging directory.'
trap cleanup EXIT

validate_syntax() {
    local path=$1 label=$2
    if ! "$SSHD" -t -f "$path" > "$scratch/diagnostic" 2>&1; then
        die 4 "$label failed sshd -t. Inspect SSH configuration from the console."
    fi
}

render_effective() {
    local path=$1 destination=$2 context=$3
    local -a options=(-T -f "$path")
    if [[ $context ]]; then
        options+=(-C "$context")
    fi
    if ! "$SSHD" "${options[@]}" > "$destination" 2> "$scratch/diagnostic"; then
        die 4 'sshd -T failed for the global configuration or a supplied context.'
    fi
}

# sshd -T may emit the legacy name for this directive on some versions.
canonicalize_effective() {
    sed 's/^challengeresponseauthentication /kbdinteractiveauthentication /' "$1"
}

validate_port() {
    local file=$1
    awk '
        $1 == "port" { ++ports; if ($2 != "22") bad = 1 }
        $1 == "listenaddress" {
            ++listeners
            if ($2 !~ /:22$/) bad = 1
        }
        END { exit !(ports && listeners && !bad) }
    ' "$file" || die 4 'Effective ports or ListenAddress ports differ from TCP 22.'
}

validate_policy() {
    local file=$1 label=$2 key line value count
    for key in "${!managed[@]}"; do
        count=0
        while IFS= read -r line; do
            [[ ${line%% *} == "$key" ]] || continue
            value=${line#* }
            [[ ${value,,} == "${managed[$key]}" ]] ||
                die 4 "$label violates the required value for $key."
            count=$(( count + 1 ))
        done < "$file"
        (( count == 1 )) || die 4 "$label has no unique value for $key."
    done
}

strip_managed() {
    local file=$1 line
    while IFS= read -r line; do
        if [[ -n $line && ! ${managed[${line%% *}]+present} ]]; then
            printf '%s\n' "$line"
        fi
    done < "$file"
    return 0
}

for directive in "${POLICY[@]}"; do
    key=${directive%% *}
    value=${directive#* }
    managed[${key,,}]=${value,,}
done

original=$scratch/original
candidate=$scratch/candidate
cp --preserve=all -- "$CONFIG" "$original" ||
    die 6 'Cannot capture the original configuration.'
validate_syntax "$original" 'Current configuration'

if [[ $mode == rollback ]]; then
    safe_directory "$BACKUPS" && safe_directory "$BACKUPS/$rollback_id" &&
        safe_config "$BACKUPS/$rollback_id/sshd_config" ||
        die 3 'Rollback backup is missing or has unsafe ownership or permissions.'
    cp --preserve=all -- "$BACKUPS/$rollback_id/sshd_config" "$candidate" ||
        die 6 'Cannot stage the rollback backup.'
else
    # Remove one well-formed managed block only if it starts on line 1.
    # Fail on misplaced, duplicate, or unclosed markers.
    if ! awk -v begin="$BEGIN_MARK" -v end="$END_MARK" '
        $0 == begin {
            if (NR != 1 || inside || closed) { invalid = 1; exit }
            inside = 1
            next
        }
        $0 == end {
            if (!inside) { invalid = 1; exit }
            inside = 0
            closed = 1
            next
        }
        !inside { print }
        END { if (inside || invalid) exit 1 }
    ' "$original" > "$scratch/body"; then
        die 4 'Managed block markers are malformed, or staging the body failed.'
    fi

    cp --preserve=all -- "$original" "$candidate" ||
        die 6 'Cannot stage configuration with original metadata.'
    {
        printf '%s\n' "$BEGIN_MARK"
        printf '%s\n' "${POLICY[@]}"
        printf '%s\n' "$END_MARK"
        cat -- "$scratch/body"
    } > "$candidate" || die 6 'Cannot write the staged configuration.'
fi

validate_syntax "$candidate" 'Staged configuration'

verify_effective() {
    local proposed=$1 enforce=$2 context index=0 label
    for context in '' "${contexts[@]}"; do
        if (( index == 0 )); then
            label='Global configuration'
        else
            label="Connection context $index"
        fi

        render_effective "$original" "$scratch/before.raw" "$context"
        render_effective "$proposed" "$scratch/after.raw" "$context"
        canonicalize_effective "$scratch/before.raw" > "$scratch/before"
        canonicalize_effective "$scratch/after.raw" > "$scratch/after"
        validate_port "$scratch/before"
        validate_port "$scratch/after"

        if (( enforce )); then
            validate_policy "$scratch/after" "$label"
            strip_managed "$scratch/before" > "$scratch/before.other"
            strip_managed "$scratch/after" > "$scratch/after.other"
        else
            # Rollback may intentionally change managed values. Require every
            # other effective option to agree in the supplied contexts.
            strip_managed "$scratch/before" > "$scratch/before.other"
            strip_managed "$scratch/after" > "$scratch/after.other"
        fi
        cmp -s -- "$scratch/before.other" "$scratch/after.other" ||
            die 4 "$label would change an option outside the hardening policy."
        index=$(( index + 1 ))
    done
}

enforce=1
if [[ $mode == rollback ]]; then
    enforce=0
fi
verify_effective "$candidate" "$enforce"
log "Syntax and effective settings validated for the global configuration and ${#contexts[@]} supplied context(s)."

if [[ $mode == dry-run ]]; then
    if cmp -s -- "$original" "$candidate"; then
        log 'Dry run passed. The managed configuration already matches.'
    else
        log 'Dry run passed. The staged configuration differs from the current file.'
    fi
    log 'Remote authentication has not been tested by this script.'
    exit 0
fi

if cmp -s -- "$original" "$candidate"; then
    log 'Configuration already matches. No backup or reload was needed.'
    log 'Remote authentication has not been tested by this script.'
    exit 0
fi

confirm() {
    local expected=$1 timeout=$2 prompt=$3 reply
    printf '%s\nType %s to continue: ' "$prompt" "$expected" > /dev/tty ||
        die 5 'An interactive terminal is required.'
    if ! IFS= read -r -t "$timeout" reply < /dev/tty ||
       [[ $reply != "$expected" ]]; then
        die 5 'Required confirmation was not received.'
    fi
}

confirm APPLY 600 \
    'Verify the recovery console, keep the current session open, and independently complete a fresh public-key-only administrator login with working sudo. Confirm the Include/Match review and stock service settings before proceeding.'

if [[ ! -e $BACKUPS && ! -L $BACKUPS ]]; then
    mkdir -m 0700 -- "$BACKUPS" || die 6 'Cannot create the backup directory.'
fi
safe_directory "$BACKUPS" &&
    [[ $(stat -c '%a' -- "$BACKUPS") == 700 ]] ||
    die 3 'Backup directory must be root-owned with mode 0700.'

stamp=$(date -u +%Y%m%dT%H%M%SZ) || die 6 'Cannot obtain a backup timestamp.'
backup_dir=$(mktemp -d -- "$BACKUPS/$stamp.XXXXXXXX") ||
    die 6 'Cannot create a timestamped backup directory.'
backup_id=${backup_dir##*/}
cp --preserve=all -- "$original" "$backup_dir/sshd_config" ||
    die 6 'Cannot save the backup.'
cmp -s -- "$original" "$backup_dir/sshd_config" ||
    die 6 'Backup verification failed.'
log "Backup ID: $backup_id"

safe_config "$CONFIG" && cmp -s -- "$original" "$CONFIG" ||
    die 6 'The live configuration changed during preflight.'
validate_syntax "$candidate" 'Staged configuration before replacement'
verify_effective "$candidate" "$enforce"

# Arm recovery before changing the live pathname. The staged file is on the
# same filesystem as the live configuration, so mv can replace it atomically.
restore_needed=1
mv -fT -- "$candidate" "$CONFIG" || die 6 'Cannot replace the live configuration.'
validate_syntax "$CONFIG" 'Installed configuration'
verify_effective "$CONFIG" "$enforce"

# Set this before calling systemctl. A failed reload can be partial.
reload_attempted=1
systemctl reload "$SERVICE" || die 6 'ssh.service reload failed.'
wait_for_health || die 6 'ssh.service did not regain a TCP 22 listener.'

confirm KEEP 300 \
    'Reload succeeded and a TCP 22 service listener is present. From an independent client connection, complete a new public-key-only administrator login and verify sudo. Type KEEP only after both succeed. Any other response or timeout triggers recovery.'

service_healthy || die 6 'ssh.service health changed during remote testing.'
restore_needed=0
log "Change committed. Administrator confirmed a fresh public-key login and sudo. Backup ID: $backup_id"
