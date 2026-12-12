#!/usr/bin/env bash
# scripts/dev_postgres.sh
# Starts the local Postgres containers for development and test use.
# Safe to rerun: it never removes a container, so dev data is never lost.
#
#   nullexpert-postgres-dev   127.0.0.1:${NULLEXPERT_DEV_PG_PORT:-7777}
#                             named volume nullexpert_dev_pgdata (data persists)
#   nullexpert-postgres-test  127.0.0.1:${NULLEXPERT_TEST_PG_PORT:-5433}
#                             no volume (scratch, so test runs never touch dev data)
#
# Each container is left alone if running, started if stopped, and created if
# missing. Creation is refused when something else already listens on the port.
set -euo pipefail

IMAGE="postgres:16-alpine"
DEV_PORT="${NULLEXPERT_DEV_PG_PORT:-7777}"
TEST_PORT="${NULLEXPERT_TEST_PG_PORT:-5433}"

port_busy() {
  command -v lsof >/dev/null 2>&1 || return 1
  lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
}

ensure() {
  local name="$1" port="$2" db="$3" volume="$4"
  if docker ps --format '{{.Names}}' | grep -qx "$name"; then
    echo "$name is already running on 127.0.0.1:$port"
    return 0
  fi
  if docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    echo "Starting existing container $name"
    docker start "$name" >/dev/null \
      || { echo "Could not start $name (see the docker error above; is port $port in use?)" >&2; return 1; }
    return 0
  fi
  if port_busy "$port"; then
    echo "Port $port is already in use by another process. Not creating $name." >&2
    echo "Free the port or set NULLEXPERT_DEV_PG_PORT / NULLEXPERT_TEST_PG_PORT." >&2
    return 1
  fi
  local args=(-d --name "$name")
  if [ -n "$volume" ]; then
    args+=(--restart unless-stopped -v "$volume:/var/lib/postgresql/data")
  fi
  echo "Creating $name on 127.0.0.1:$port"
  docker run "${args[@]}" \
    -e POSTGRES_USER=nullexpert -e POSTGRES_PASSWORD=nullexpert -e "POSTGRES_DB=$db" \
    -p "127.0.0.1:$port:5432" "$IMAGE" >/dev/null
}

status=0
ensure nullexpert-postgres-dev "$DEV_PORT" nullexpert nullexpert_dev_pgdata || status=1
ensure nullexpert-postgres-test "$TEST_PORT" nullexpert_test "" || status=1
[ "$status" -eq 0 ] || exit "$status"

echo "Dev Postgres:  postgresql://nullexpert:nullexpert@127.0.0.1:$DEV_PORT/nullexpert"
echo "Test Postgres: postgresql://nullexpert:nullexpert@127.0.0.1:$TEST_PORT/nullexpert_test"
echo "then run: scripts/nullexpert.sh migrate"
