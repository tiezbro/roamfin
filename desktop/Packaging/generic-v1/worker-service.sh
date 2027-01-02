#!/bin/bash
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset ENV BASH_ENV CDPATH
die(){ printf '%s\n' "Roamfin: $*" >&2; exit 1; }
present(){ [ -e "$1" ] || [ -L "$1" ]; }
trusted_dir(){ [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -f '%u' "$1")" = 0 ] && [ -z "$(find "$1" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) -print)" ] || die "untrusted root directory"; }
trusted_file(){ [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -f '%u' "$1")" = 0 ] && [ "$(stat -f '%l' "$1")" = 1 ] && [ -z "$(find "$1" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) -print)" ] || die "untrusted root file"; }
base=/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes
db=/private/var/db/roamfin
plist=/Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist
job=system/io.github.tiezbro.roamfin.routes

# Only an exact service lookup can establish absence. Never reinterpret a
# failed lookup by issuing a second one and discarding the first result.
job_absent(){
    local info rc
    if info=$(launchctl print "$1" 2>/dev/null); then return 1; else rc=$?; fi
    [ "$rc" -eq 113 ] && [ -z "$info" ]
}

# Print absent, idle, or the registered PID. launchctl print is diagnostic
# text. Reject incomplete records, duplicate fields and unknown identities.
worker_registration(){
    local info rc
    if info=$(launchctl print "$job" 2>/dev/null); then
        printf '%s\n' "$info" | LC_ALL=C awk -v job="$job" -v path="$base/roamfin" '
            NR==1 { if ($0 != job " = {") bad=1; next }
            /^[[:space:]]*program([[:space:]]|=|$)/ {
                if (++programs != 1 || NF != 3 || $2 != "=" || $3 != path) bad=1
            }
            /^[[:space:]]*pid([[:space:]]|=|$)/ {
                if (++pids != 1 || NF != 3 || $2 != "=" || $3 !~ /^[1-9][0-9]*$/ || $3 <= 1 || $3 > 2147483647) bad=1
                pid=$3
            }
            END {
                if (bad || programs != 1 || $0 != "}") exit 1
                print (pids ? pid : "idle")
            }'
    else
        rc=$?
        [ "$rc" -eq 113 ] && [ -z "$info" ] || return 1
        echo absent
    fi
}

# A single-PID query cannot prove absence or exclude another live worker.
# Stream only PID, effective UID and untruncated command. Require a successful
# enumeration, unique rows and both launchd and this root script as witnesses.
# Never log process data. A different PID at the installed path is a conflict.
worker_snapshot() (
    set -o pipefail
    export LC_ALL=C
    # A marker emitted only after successful enumeration also detects an
    # interrupted last row with no terminating newline.
    { ps -Aww -o pid=,uid=,comm= && printf '%s\n' ROAMFIN_END_OF_SNAPSHOT; } 2>&1 |
      awk -v owner="$$" -v target="$1" -v path="$base/roamfin" -v stopping="${2:-no}" '
        BEGIN { state="gone" }
        $0 == "ROAMFIN_END_OF_SNAPSHOT" { if (++complete != 1) bad=1; next }
        {
            if (complete || NF < 3 || $1 !~ /^[1-9][0-9]*$/ || $1 > 2147483647 ||
                $2 !~ /^(0|-?[1-9][0-9]*)$/ || seen[$1]++) { bad=1; next }
            pid=$1; uid=$2
            sub(/^[[:space:]]*[0-9]+[[:space:]]+-?[0-9]+[[:space:]]+/, "")
            if (pid == 1 && uid == 0) init=1
            if (pid == owner && uid == 0) self=1
            if ($0 == path) {
                if (uid != 0 || pid != target) conflict=1
                else state="live"
            } else if ($0 == "(roamfin)" || $0 == "roamfin") {
                # A short process name is never proof of absence. Once an
                # exact registered worker has been booted out, a transient
                # root process at its old PID may be rechecked until gone.
                if (stopping == "yes" && uid == 0 && pid == target) state="exiting"
                else conflict=1
            } else if (pid == target) {
                if ($0 == "<defunct>" || $0 == "<exiting>") state="exiting"
                else if ($0 ~ /^\//) state="foreign"
                else bad=1
            }
        }
        END {
            if (bad || !init || !self || complete != 1) exit 1
            print (conflict ? "conflict" : state)
        }'
)

worker_absent(){
    local state
    job_absent "$job" && state=$(worker_snapshot absent) && [ "$state" = gone ] && job_absent "$job"
}

worker_running(){
    local pid state latest
    pid=$(worker_registration) && [[ "$pid" =~ ^[0-9]+$ ]] &&
        state=$(worker_snapshot "$pid") && [ "$state" = live ] &&
        latest=$(worker_registration) && [ "$latest" = "$pid" ]
}

# Remember registration separately from process lifetime for archive recovery.
# Only boot out the verified label once. Never signal a PID or a replacement.
stop_worker(){
    local initial current state attempt removed=no
    worker_was_registered=no
    initial=$(worker_registration) || { echo 'Roamfin: invalid worker registration' >&2; return 1; }
    if [ "$initial" != absent ]; then
        worker_was_registered=yes
        if [ "${1:-}" = verify-status ]; then
            trusted_file "$status/worker-status-v1.json"
            [ "$(plutil -extract protocol raw -o - "$status/worker-status-v1.json")" = 1 ] || die 'running worker not verified'
        fi
        state=$(worker_snapshot "$initial") || { echo 'Roamfin: worker snapshot unavailable' >&2; return 1; }
        case "$state" in
            live|gone|exiting) ;;
            *) echo 'Roamfin: registered worker identity mismatch' >&2; return 1;;
        esac
        current=$(worker_registration) || return 1
        case "$current" in
            absent) removed=yes;;
            "$initial"|idle)
                if ! launchctl bootout "$job"; then
                    job_absent "$job" || { echo 'Roamfin: launchd bootout failed' >&2; return 1; }
                    removed=yes
                fi;;
            *) echo 'Roamfin: worker PID changed before bootout' >&2; return 1;;
        esac
    else
        removed=yes
    fi

    # Unregistration and process exit can occur in either order. A reused
    # number is harmless only after removal, with no worker anywhere and
    # another exact lookup bracketing the snapshot.
    for attempt in {1..30}; do
        current=$(worker_registration) || { echo 'Roamfin: launchd registration unavailable' >&2; return 1; }
        if [ "$current" = absent ]; then
            removed=yes
        elif [ "$removed" = yes ] || { [ "$current" != idle ] && [ "$current" != "$initial" ]; }; then
            echo 'Roamfin: worker registration replaced while stopping' >&2; return 1
        fi
        state=$(worker_snapshot "$initial" yes) || { echo 'Roamfin: worker snapshot unavailable' >&2; return 1; }
        case "$state" in
            gone|foreign)
                if [ "$removed" = yes ]; then job_absent "$job"; return; fi;;
            live|exiting) ;;
            *) echo 'Roamfin: conflicting worker process' >&2; return 1;;
        esac
        sleep 1
    done
    echo 'Roamfin: timed out waiting for exact worker removal' >&2
    return 1
}
