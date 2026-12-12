#!/bin/sh
# NullExpert restore: put a database dump and its files archive back.
#
# Run it on the Docker host (not inside a container), from any directory:
#
#   deploy/restore.sh list                  show the backup sets that can be restored
#   deploy/restore.sh latest                restore the newest complete set
#   deploy/restore.sh 20261007T020000Z      restore one set, named by its UTC stamp
#   deploy/restore.sh <stamp> --yes         skip the typed confirmation
#
# A set is one nullexpert-<stamp>.dump plus files-<stamp>.tar.gz written by
# backup.sh. This is destructive: it REPLACES the live database and the whole
# evidence file store. What it does, in order:
#
#   1. checks the set (both files present, both archives readable) while the
#      app is still running, so a bad choice changes nothing
#   2. stops app and scheduler (the proxy keeps running and answers 502)
#   3. starts db and makes sure the nullexpert_app role exists
#   4. restores the dump into a scratch database and unpacks the files into a
#      staging folder, so a bad dump or archive fails before anything is replaced
#   5. swaps the database in; the previous one is kept as nullexpert_prev
#   6. replaces the files with the staged copy
#   7. starts everything again (the app then runs any newer migrations); if a
#      step fails after the stop, the script starts app and scheduler again
#
# Disaster recovery on a new VM: clone the repo, copy the old deploy/.env
# (the passwords and NULLEXPERT_CONNECTOR_SECRET_KEY must be the ones in use
# when the backup was made, or encrypted connector credentials cannot be
# read), put the backup files into BACKUP_DIR, then run this script.
#
# After checking the restored app, reclaim the old copy with:
#   docker compose -f deploy/compose.yaml exec db psql -U nullexpert -d postgres -c 'DROP DATABASE nullexpert_prev'
set -eu

# ---- Inside the restore container (called by the host part below) -----------
if [ "${1:-}" = "--inside" ]; then
    shift
    BACKUP_DIR=/backups
    FILES_DIR=/files
    DB="$PGDATABASE"
    SCRATCH="${DB}_restore"
    PREV="${DB}_prev"

    list_sets() {
        # Complete sets only, newest first.
        printf '%s\n' "$BACKUP_DIR"/nullexpert-*.dump |
            grep -E '/nullexpert-[0-9]{8}T[0-9]{6}Z\.dump$' |
            sort -r |
            while read -r path; do
                s=${path##*/nullexpert-}
                s=${s%.dump}
                if [ -f "$BACKUP_DIR/files-$s.tar.gz" ]; then
                    echo "$s"
                fi
            done
    }

    mode=restore
    if [ "${1:-}" = "check" ]; then
        mode=check
        shift
    fi

    case "${1:-}" in
        list)
            sets=$(list_sets)
            if [ -z "$sets" ]; then
                echo "No complete backup sets in $BACKUP_DIR" >&2
                exit 1
            fi
            echo "$sets"
            exit 0
            ;;
        latest)
            stamp=$(list_sets | head -n 1)
            ;;
        *)
            stamp="${1:-}"
            ;;
    esac

    case "$stamp" in
        [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
        *)
            echo "restore: no valid backup stamp (got '$stamp')" >&2
            exit 1
            ;;
    esac
    dump="$BACKUP_DIR/nullexpert-$stamp.dump"
    files="$BACKUP_DIR/files-$stamp.tar.gz"
    [ -f "$dump" ] || { echo "restore: missing $dump" >&2; exit 1; }
    [ -f "$files" ] || { echo "restore: missing $files" >&2; exit 1; }

    echo "restore: checking archives for $stamp"
    pg_restore --list "$dump" >/dev/null
    tar -tzf "$files" >/dev/null
    if [ "$mode" = "check" ]; then
        echo "restore: set $stamp is complete and readable"
        exit 0
    fi

    echo "restore: loading the dump into scratch database $SCRATCH"
    psql -d postgres -v ON_ERROR_STOP=1 -q \
        -c "DROP DATABASE IF EXISTS \"$SCRATCH\" WITH (FORCE)" \
        -c "CREATE DATABASE \"$SCRATCH\""
    # No --no-acl: the dump's GRANTs to nullexpert_app must come back, and the
    # host script has already made sure that role exists.
    pg_restore --no-owner --exit-on-error --dbname="$SCRATCH" "$dump"

    # Unpacked before anything is replaced, so a damaged archive leaves the
    # live database and files untouched. Same volume, so the swap is a move.
    STAGING="$FILES_DIR/.restore-staging"
    echo "restore: unpacking the evidence files into a staging folder"
    rm -rf "$STAGING"
    mkdir "$STAGING"
    tar -C "$STAGING" -xzf "$files"

    echo "restore: swapping databases (old one is kept as $PREV)"
    exists=$(psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$DB'")
    psql -d postgres -v ON_ERROR_STOP=1 -q -c "DROP DATABASE IF EXISTS \"$PREV\" WITH (FORCE)"
    if [ "$exists" = "1" ]; then
        psql -d postgres -v ON_ERROR_STOP=1 -q -c "ALTER DATABASE \"$DB\" RENAME TO \"$PREV\""
    fi
    psql -d postgres -v ON_ERROR_STOP=1 -q -c "ALTER DATABASE \"$SCRATCH\" RENAME TO \"$DB\""

    echo "restore: replacing the evidence files"
    find "$FILES_DIR" -mindepth 1 -maxdepth 1 ! -name .restore-staging -exec rm -rf {} +
    find "$STAGING" -mindepth 1 -maxdepth 1 -exec mv {} "$FILES_DIR"/ \;
    rmdir "$STAGING"
    # The app runs as UID/GID 10001 (see the Dockerfile).
    chown -R 10001:10001 "$FILES_DIR"

    echo "restore: data restored from $stamp"
    exit 0
fi

# ---- On the Docker host ------------------------------------------------------
DEPLOY_DIR=$(cd "$(dirname "$0")" && pwd)
compose() {
    docker compose -f "$DEPLOY_DIR/compose.yaml" "$@"
}

usage() {
    sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

die() {
    echo "restore: $*" >&2
    exit 1
}

[ "$#" -ge 1 ] || usage
target="$1"
assume_yes=no
if [ "${2:-}" = "--yes" ]; then
    assume_yes=yes
fi
case "$target" in
    -h | --help) usage ;;
esac

[ -f "$DEPLOY_DIR/.env" ] || die "$DEPLOY_DIR/.env not found (copy .env.example and fill it in)"

if [ "$target" = "list" ]; then
    exec docker compose -f "$DEPLOY_DIR/compose.yaml" --profile tools run --rm --no-deps -T restore list
fi

echo "This REPLACES the live NullExpert database and all evidence files with backup '$target'."
echo "The previous database is kept as nullexpert_prev; the previous files are not kept."
if [ "$assume_yes" != "yes" ]; then
    printf 'Type RESTORE to continue: '
    read -r answer
    [ "$answer" = "RESTORE" ] || die "aborted, nothing was changed"
fi

echo "restore: checking backup set '$target'"
compose --profile tools run --rm --no-deps -T restore check "$target" \
    || die "the backup set could not be checked; nothing was changed"

# From here on the app is down. If any step fails, start it again so the
# site does not stay on 502; the message says which data is now live.
stopped=no
restart_on_failure() {
    status=$?
    if [ "$status" -ne 0 ] && [ "$stopped" = "yes" ]; then
        echo "restore: FAILED (exit $status). Starting app and scheduler again." >&2
        echo "restore: if the swap step had not finished, the live data is unchanged;" >&2
        echo "restore: otherwise the previous database is kept as nullexpert_prev (see docs/DEPLOY.md)." >&2
        compose up -d app scheduler || true
    fi
}
trap restart_on_failure EXIT

echo "restore: stopping app and scheduler"
stopped=yes
compose stop app scheduler
echo "restore: starting db"
compose up -d --wait db
echo "restore: making sure the nullexpert_app role exists"
compose run --rm --no-deps -T app provision-app-role
compose --profile tools run --rm --no-deps -T restore "$target"
echo "restore: starting the stack"
compose up -d
stopped=no
echo "restore: done. Check https://<your domain>/api/health and sign in."
