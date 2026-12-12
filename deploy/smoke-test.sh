#!/usr/bin/env bash
# Production-mode smoke test for the NullExpert image.
#
# CI runs this in the `docker` job. To run it locally:
#
#   docker build -t nullexpert:ci .
#   deploy/smoke-test.sh nullexpert:ci
#
# It starts a throwaway Postgres 16 and the app image on a private Docker
# network with NULLEXPERT_ENV=production and freshly generated throwaway
# secrets, then checks that:
#   1. the provision-app-role command works,
#   2. the server starts with the same hardening flags compose.yaml uses
#      (read-only root, no capabilities) and /api/health reports database ok,
#   3. the image's own HEALTHCHECK turns healthy and the process is not root,
#   4. the runtime role is not a superuser,
#   5. `bootstrap` creates the first admin non-interactively.
# Everything it creates is removed on exit. Container logs are printed when
# a step fails. Nothing is pushed anywhere.
set -euo pipefail

IMAGE="${1:-nullexpert:ci}"
WAIT_SECONDS="${SMOKE_WAIT_SECONDS:-90}"

RUN_ID="nxsmoke-$$"
NET="$RUN_ID"
DB="$RUN_ID-db"
APP="$RUN_ID-app"
FILES="$RUN_ID-files"

step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'SMOKE TEST FAILED: %s\n' "$*" >&2; exit 1; }

cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        printf '\n--- app container logs (last 200 lines) ---\n' >&2
        docker logs --tail 200 "$APP" >&2 2>&1 || true
        printf '\n--- database container logs (last 40 lines) ---\n' >&2
        docker logs --tail 40 "$DB" >&2 2>&1 || true
    fi
    docker rm -f "$APP" "$DB" >/dev/null 2>&1 || true
    docker volume rm "$FILES" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    exit "$status"
}
trap cleanup EXIT

# Throwaway secrets for this run only. Hex, so they are safe inside DSNs.
rand() { openssl rand -hex 24; }
export POSTGRES_PASSWORD
POSTGRES_PASSWORD="$(rand)"
export NULLEXPERT_APP_DB_PASSWORD
NULLEXPERT_APP_DB_PASSWORD="$(rand)"
export NULLEXPERT_CONNECTOR_SECRET_KEY
NULLEXPERT_CONNECTOR_SECRET_KEY="$(rand)"
ADMIN_PASSWORD="Smoke-$(rand)"

export NULLEXPERT_DATABASE_URL="postgresql://nullexpert:${POSTGRES_PASSWORD}@db:5432/nullexpert"
export NULLEXPERT_APP_DATABASE_URL="postgresql://nullexpert_app:${NULLEXPERT_APP_DB_PASSWORD}@db:5432/nullexpert"

# Variables with no value are copied from this shell, so secrets stay off the
# command line.
APP_ENV=(
    -e NULLEXPERT_ENV=production
    -e NULLEXPERT_DATABASE_URL
    -e NULLEXPERT_APP_DATABASE_URL
    -e NULLEXPERT_APP_DB_PASSWORD
    -e NULLEXPERT_CONNECTOR_SECRET_KEY
    -e NULLEXPERT_FILES_DIR=/app/data/files
    -e NULLEXPERT_PUBLIC_URL=https://ci.example.test
    # The host reaches the container through the Docker bridge, so allow all
    # peers here. compose.yaml restricts this to the reverse proxy.
    -e NULLEXPERT_API_ALLOWED_NETWORKS=0.0.0.0/0
)
HARDENING=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true --init)

step "Creating network and Postgres 16"
docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" --network-alias db \
    --tmpfs /var/lib/postgresql/data \
    -e POSTGRES_USER=nullexpert -e POSTGRES_PASSWORD -e POSTGRES_DB=nullexpert \
    postgres:16 >/dev/null
deadline=$((SECONDS + 60))
until docker exec "$DB" pg_isready -h 127.0.0.1 -U nullexpert -d nullexpert >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || fail "Postgres was not ready after 60s"
    sleep 1
done

step "provision-app-role"
docker run --rm --network "$NET" "${HARDENING[@]}" "${APP_ENV[@]}" "$IMAGE" provision-app-role

step "Starting the server (production mode)"
docker run -d --name "$APP" --network "$NET" "${HARDENING[@]}" \
    -v "$FILES":/app/data/files -p 127.0.0.1::8080 \
    --health-interval 3s \
    "${APP_ENV[@]}" "$IMAGE" >/dev/null
port="$(docker port "$APP" 8080/tcp | head -n 1 | sed 's/.*://')"
[ -n "$port" ] || fail "could not find the published port"

step "Waiting up to ${WAIT_SECONDS}s for GET /api/health (database ok)"
deadline=$((SECONDS + WAIT_SECONDS))
while true; do
    [ "$(docker inspect -f '{{.State.Running}}' "$APP")" = "true" ] || fail "the app container exited"
    response="$(curl -sS --max-time 3 -w '\n%{http_code}' "http://127.0.0.1:${port}/api/health" 2>/dev/null || true)"
    code="${response##*$'\n'}"
    body="${response%$'\n'*}"
    if [ "$code" = "200" ] && printf '%s' "$body" | grep -Eq '"database"[[:space:]]*:[[:space:]]*"ok"'; then
        echo "healthy: $body"
        break
    fi
    [ "$SECONDS" -lt "$deadline" ] || fail "/api/health did not return 200 with database ok within ${WAIT_SECONDS}s (last: HTTP ${code:-none} ${body})"
    sleep 2
done

step "Image HEALTHCHECK, non-root user, runtime role"
deadline=$((SECONDS + 30))
until [ "$(docker inspect -f '{{.State.Health.Status}}' "$APP")" = "healthy" ]; do
    [ "$SECONDS" -lt "$deadline" ] || fail "the image HEALTHCHECK did not become healthy within 30s"
    sleep 1
done
echo "HEALTHCHECK: healthy"
uid="$(docker exec "$APP" id -u)"
[ "$uid" = "10001" ] || fail "the app runs as uid $uid, expected 10001"
echo "uid: $uid"
is_super="$(docker exec "$DB" psql -U nullexpert -d nullexpert -tAc "SELECT rolsuper FROM pg_roles WHERE rolname = 'nullexpert_app'")"
[ "$is_super" = "f" ] || fail "role nullexpert_app is missing or a superuser (rolsuper='$is_super')"
echo "nullexpert_app is not a superuser"

step "bootstrap (non-interactive)"
printf '%s' "$ADMIN_PASSWORD" | docker run --rm -i --network "$NET" "${HARDENING[@]}" "${APP_ENV[@]}" "$IMAGE" \
    bootstrap --org-name "CI Smoke Org" --admin-email ci-admin@example.test --admin-name "CI Admin" --password-stdin \
    || fail "bootstrap exited non-zero"

printf '\nSMOKE TEST PASSED\n'
