#!/bin/sh
# NullExpert container entrypoint.
#
#   serve (default)       provision the runtime database role, then run the
#                         HTTP server on 0.0.0.0:8080
#   <cli subcommand> ...  run `python -m src.appstore.cli <subcommand> ...`,
#                         for example: run-daily, bootstrap, provision-app-role
#   sh | python | /path   run that program instead (debugging)
#
# Examples:
#   docker compose -f deploy/compose.yaml run --rm app bootstrap --org-name ...
#   docker compose -f deploy/compose.yaml run --rm app sh
set -eu

# provision-app-role is idempotent: it creates the nullexpert_app role or
# updates its password from NULLEXPERT_APP_DB_PASSWORD, using the owner DSN.
# It must succeed before the server starts, because the server refuses to run
# as a superuser. The retry only covers a database that is still coming up.
provision_role() {
    # A missing or short password is a configuration error, not a database
    # that is still starting, so fail at once instead of retrying.
    app_db_password="${NULLEXPERT_APP_DB_PASSWORD:-}"
    if [ "${#app_db_password}" -lt 16 ]; then
        echo "entrypoint: NULLEXPERT_APP_DB_PASSWORD must be set to at least 16 characters" >&2
        return 1
    fi
    attempt=1
    until python -m src.appstore.cli provision-app-role; do
        if [ "$attempt" -ge 5 ]; then
            echo "entrypoint: provision-app-role failed after $attempt attempts" >&2
            return 1
        fi
        echo "entrypoint: provision-app-role failed (attempt $attempt of 5), retrying in 3s" >&2
        attempt=$((attempt + 1))
        sleep 3
    done
}

case "${1:-serve}" in
    serve)
        if [ "$#" -gt 0 ]; then
            shift
        fi
        provision_role
        # exec so the server is PID 1 of the container process tree and
        # receives SIGTERM from `docker stop` directly.
        exec python -m src.dashboard.app --host 0.0.0.0 --port 8080 "$@"
        ;;
    sh | bash | python | python3 | env | /*)
        exec "$@"
        ;;
    *)
        exec python -m src.appstore.cli "$@"
        ;;
esac
