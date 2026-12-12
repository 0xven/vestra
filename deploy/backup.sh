#!/bin/sh
# NullExpert backup. Runs inside the postgres:16 image (see the `backup`
# service in compose.yaml), which provides pg_dump, pg_restore, and tar.
#
# Every run writes one matching pair into /backups:
#   nullexpert-<UTC stamp>.dump     pg_dump custom format of the nullexpert database
#   files-<UTC stamp>.tar.gz        the evidence file store (mounted read-only at /files)
# then keeps only the newest BACKUP_RETENTION_DAYS pairs. With one run per
# night that is the same number of days. Pruning happens only after a
# successful backup, so a failing night never deletes the last good copy.
#
# Usage:
#   backup.sh           loop forever, one backup per day at BACKUP_TIME_UTC (default 02:00)
#   backup.sh --once    back up now and exit (use before an upgrade)
#
# Connection settings come from the standard libpq variables set in
# compose.yaml: PGHOST, PGUSER, PGDATABASE, PGPASSWORD.
#
# The files hold customer evidence and the dump holds encrypted connector
# credentials: keep them private (umask 077) and copy them off this host.
# The dump cannot be decrypted without NULLEXPERT_CONNECTOR_SECRET_KEY, so
# store that key somewhere safe and separate.
set -eu
umask 077

BACKUP_DIR="${BACKUP_DIR_IN_CONTAINER:-/backups}"
FILES_DIR="${FILES_DIR_IN_CONTAINER:-/files}"
RETENTION="${BACKUP_RETENTION_DAYS:-14}"
RUN_AT="${BACKUP_TIME_UTC:-02:00}"

log() {
    printf '%s backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

case "$RETENTION" in
    '' | *[!0-9]* | 0)
        echo "backup: BACKUP_RETENTION_DAYS must be a positive integer, got '$RETENTION'" >&2
        exit 1
        ;;
esac

# "HH:MM" to seconds after midnight. Leading zeros are stripped first because
# POSIX arithmetic reads 08 and 09 as invalid octal.
to_seconds() {
    case "$1" in
        [0-2][0-9]:[0-5][0-9]) ;;
        *)
            echo "backup: invalid time '$1', expected HH:MM (UTC)" >&2
            return 1
            ;;
    esac
    h=${1%%:*}
    m=${1##*:}
    h=${h#0}
    m=${m#0}
    h=${h:-0}
    m=${m:-0}
    if [ "$h" -ge 24 ]; then
        echo "backup: invalid hour in '$1'" >&2
        return 1
    fi
    echo $((h * 3600 + m * 60))
}

# Seconds from now until the next occurrence of the target second-of-day (UTC).
seconds_until() {
    into_day=$(($(date -u +%s) % 86400))
    delay=$(($1 - into_day))
    if [ "$delay" -le 0 ]; then
        delay=$((delay + 86400))
    fi
    echo "$delay"
}

# One line, "<state> <epoch>": waiting (since the loop started), ok, or failed
# (time of the last backup). The compose healthcheck reads it, so a failed or
# overdue backup shows as unhealthy in `docker compose ps`.
STATUS_FILE="${BACKUP_STATUS_FILE:-/tmp/nullexpert-backup.status}"

write_status() {
    printf '%s %s\n' "$1" "$(date -u +%s)" > "$STATUS_FILE.tmp" && mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

prune() {
    # UTC stamps sort lexicographically, so reverse sort is newest first.
    printf '%s\n' "$BACKUP_DIR"/nullexpert-*.dump |
        grep -E '/nullexpert-[0-9]{8}T[0-9]{6}Z\.dump$' |
        sort -r |
        tail -n +"$((RETENTION + 1))" |
        while read -r path; do
            old=${path##*/nullexpert-}
            old=${old%.dump}
            rm -f "$BACKUP_DIR/nullexpert-$old.dump" "$BACKUP_DIR/files-$old.tar.gz"
            log "pruned $old"
        done
}

backup_once() {
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    dump="$BACKUP_DIR/nullexpert-$stamp.dump"
    files="$BACKUP_DIR/files-$stamp.tar.gz"
    rm -f "$BACKUP_DIR"/*.partial

    log "database dump starting"
    if ! pg_dump --format=custom --file="$dump.partial" || ! pg_restore --list "$dump.partial" >/dev/null; then
        rm -f "$dump.partial"
        log "FAILED: database dump"
        write_status failed
        return 1
    fi
    mv "$dump.partial" "$dump"

    log "files archive starting"
    if ! tar -C "$FILES_DIR" -czf "$files.partial" . || ! tar -tzf "$files.partial" >/dev/null; then
        rm -f "$files.partial"
        # A dump without its files archive is not a usable pair.
        rm -f "$dump"
        log "FAILED: files archive"
        write_status failed
        return 1
    fi
    mv "$files.partial" "$files"

    log "OK: $stamp dump $(du -h "$dump" | cut -f1), files $(du -h "$files" | cut -f1)"
    write_status ok
    prune
}

if [ "${1:-}" = "--once" ]; then
    backup_once
    exit $?
fi

target=$(to_seconds "$RUN_AT")
sleeper=""
trap 'log "stopping"; if [ -n "$sleeper" ]; then kill "$sleeper" 2>/dev/null || true; fi; exit 0' TERM INT

write_status waiting
log "started; backing up at $RUN_AT UTC every day, keeping $RETENTION"
while true; do
    delay=$(seconds_until "$target")
    log "next backup in ${delay}s"
    sleep "$delay" &
    sleeper=$!
    wait "$sleeper" || true
    sleeper=""
    backup_once || true
done
