#!/bin/sh
# NullExpert daily scheduler.
#
# Sleeps until the next DAILY_RUN_TIME_UTC (default 00:15), runs
#   python -m src.appstore.cli run-daily
# (every org: readiness snapshot, email digests, purge of expired sessions and
# tokens), logs the outcome, and repeats. A failed run is logged and retried
# the next day; it never stops the loop.
#
# Usage:
#   scheduler.sh           loop forever (the container's normal mode)
#   scheduler.sh --once    run now, once, and exit with run-daily's exit code
#
# If the container is down at the scheduled time, that day's run is skipped.
# Run `... run --rm app run-daily` by hand to catch up.
set -eu

RUN_AT="${DAILY_RUN_TIME_UTC:-00:15}"
# One line, "<state> <epoch>": waiting (since the loop started), ok, or failed
# (time of the last run). The compose healthcheck reads it, so a failed or
# overdue run shows as unhealthy in `docker compose ps`.
STATUS_FILE="${SCHEDULER_STATUS_FILE:-/tmp/nullexpert-scheduler.status}"

write_status() {
    printf '%s %s\n' "$1" "$(date -u +%s)" > "$STATUS_FILE.tmp" && mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

log() {
    printf '%s scheduler: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

# "HH:MM" to seconds after midnight. Leading zeros are stripped first because
# POSIX arithmetic reads 08 and 09 as invalid octal.
to_seconds() {
    case "$1" in
        [0-2][0-9]:[0-5][0-9]) ;;
        *)
            echo "scheduler: invalid time '$1', expected HH:MM (UTC)" >&2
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
        echo "scheduler: invalid hour in '$1'" >&2
        return 1
    fi
    echo $((h * 3600 + m * 60))
}

# Seconds from now until the next occurrence of the target second-of-day
# (UTC). The Unix epoch starts on a UTC midnight and Unix time has no leap
# seconds, so now % 86400 is the UTC second-of-day.
seconds_until() {
    into_day=$(($(date -u +%s) % 86400))
    delay=$(($1 - into_day))
    if [ "$delay" -le 0 ]; then
        delay=$((delay + 86400))
    fi
    echo "$delay"
}

run_daily() {
    log "run-daily starting"
    started=$(date -u +%s)
    if python -m src.appstore.cli run-daily; then
        status=0
        outcome=ok
    else
        status=$?
        outcome=FAILED
    fi
    elapsed=$(($(date -u +%s) - started))
    log "run-daily finished: $outcome (exit $status, ${elapsed}s)"
    if [ "$status" -eq 0 ]; then write_status ok; else write_status failed; fi
    return "$status"
}

if [ "${1:-}" = "--once" ]; then
    run_daily
    exit $?
fi

target=$(to_seconds "$RUN_AT")
sleeper=""
trap 'log "stopping"; if [ -n "$sleeper" ]; then kill "$sleeper" 2>/dev/null || true; fi; exit 0' TERM INT

write_status waiting
log "started; run-daily at $RUN_AT UTC every day"
while true; do
    delay=$(seconds_until "$target")
    log "next run-daily in ${delay}s"
    # Sleep in the background and wait on it so a stop signal is handled
    # immediately instead of after the sleep ends.
    sleep "$delay" &
    sleeper=$!
    wait "$sleeper" || true
    sleeper=""
    run_daily || true
done
