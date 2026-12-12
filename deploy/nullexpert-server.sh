#!/usr/bin/env bash
# NullExpert production server operations. One entry point on the VM.
#
#   deploy/nullexpert-server.sh status              services, health, jobs, image, migration, disk
#   deploy/nullexpert-server.sh start               start the stack (no build)
#   deploy/nullexpert-server.sh stop                stop the stack; keeps containers and volumes
#   deploy/nullexpert-server.sh restart [service...] restart everything or the named services
#   deploy/nullexpert-server.sh logs [service...] [-f] show service logs
#   deploy/nullexpert-server.sh backup              take a backup now
#   deploy/nullexpert-server.sh backups             list the backup sets
#   deploy/nullexpert-server.sh restore <stamp|latest> restore a set (asks you to type RESTORE)
#   deploy/nullexpert-server.sh update [version]    back up, upgrade, wait for health
#   deploy/nullexpert-server.sh check               validate deploy/.env and compose config
#   deploy/nullexpert-server.sh shell [service]     open a shell in a service (default app)
#   deploy/nullexpert-server.sh help                show this list
#
# Run it on the Docker host from any directory. It wraps
# `docker compose -f deploy/compose.yaml ...` (see docs/DEPLOY.md). Set
# NULLEXPERT_COMPOSE_FILE to use another compose file. It never runs
# `down -v`, never prints the resolved compose config, and never prints a
# value from deploy/.env: those hold the database passwords and the connector
# secret key.

set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
COMPOSE_FILE="${NULLEXPERT_COMPOSE_FILE:-$SCRIPT_DIR/compose.yaml}"
ENV_FILE="$SCRIPT_DIR/.env"
HEALTH_TIMEOUT="${NULLEXPERT_HEALTH_TIMEOUT:-180}"
STALE_SECONDS=90000   # same 25 hour threshold as the compose healthchecks
MIGRATION_SQL="SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1"

# Names compose refuses to start without (see the :? checks in compose.yaml).
REQUIRED_ENV=(POSTGRES_PASSWORD NULLEXPERT_APP_DB_PASSWORD NULLEXPERT_CONNECTOR_SECRET_KEY NULLEXPERT_DOMAIN ACME_EMAIL)

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_RED=$'\033[31m'; C_PURPLE=$'\033[35m'
else
  C_RESET=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_PURPLE=""
fi

say()  { printf '%s\n' "$*"; }
info() { printf '%s==>%s %s\n' "$C_PURPLE" "$C_RESET" "$*"; }
ok()   { printf '%s ok %s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%swarn%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
fail() { printf '%sfail%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()  { fail "$*"; exit 1; }

dc() { docker compose -f "$COMPOSE_FILE" "$@"; }

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

# True if NAME is set to a non-empty value in deploy/.env. The value is never
# printed or kept.
env_name_set() {
  grep -Eq "^[[:space:]]*(export[[:space:]]+)?$1=[^[:space:]#]" "$ENV_FILE" 2>/dev/null
}

# Value of NAME from deploy/.env. Only for non-secret names (NULLEXPERT_IMAGE).
env_plain_value() {
  { grep -E "^[[:space:]]*(export[[:space:]]+)?$1=" "$ENV_FILE" 2>/dev/null || true; } \
    | tail -n 1 | sed -E 's/^[^=]*=//; s/[[:space:]]+#.*$//' | tr -d "\"'\r"
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed or not on PATH"
  dc version >/dev/null 2>&1 || die "Docker Compose v2 is not available ('docker compose version' failed)"
  [ -f "$COMPOSE_FILE" ] || die "compose file not found: $COMPOSE_FILE"
}

require_env_file() {
  [ -f "$ENV_FILE" ] && return 0
  fail "deploy/.env not found, so there is no production stack to manage here."
  say "  On the server: cp deploy/.env.example deploy/.env, fill it in, then run: $0 check" >&2
  say "  For the local development stack use: scripts/nullexpert.sh status" >&2
  exit 1
}

# An unreadable file must not be reported as an incomplete one: recreating it
# from the example would replace the database passwords and the connector key.
require_env_readable() {
  [ -r "$ENV_FILE" ] \
    || die "deploy/.env exists but $(id -un) cannot read it; run as its owner or fix its owner and mode (do not recreate it)"
}

# Every command that drives Compose needs a complete deploy/.env first;
# otherwise Compose prints one interpolation error per variable and service.
# Its output is discarded because an error can echo configuration values.
require_stack_config() {
  require_docker
  require_env_file
  require_env_readable
  dc config --quiet >/dev/null 2>&1 \
    || die "deploy/.env is incomplete or the compose file is invalid; run: $0 check"
}

# ---------------------------------------------------------------- probes

# GET /api/health from inside the app container (same probe as the image
# HEALTHCHECK; loopback is allowed by NULLEXPERT_API_ALLOWED_NETWORKS).
app_health() {
  dc exec -T app python -c "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4); print(r.read().decode()); sys.exit(0 if r.status == 200 else 1)" 2>/dev/null
}

# Prints "<state> <epoch>" from a job container's status file, or nothing.
job_status() {
  dc exec -T "$1" cat "/tmp/nullexpert-$2.status" 2>/dev/null | head -n 1
}

# Reports one job's last state. Returns 1 when failed, stale, or unknown.
report_job() {
  local label=$1 service=$2 file=$3 line state epoch age
  line=$(job_status "$service" "$file" || true)
  if [ -z "$line" ]; then
    warn "$label: no status yet (container not running or no run recorded)"
    return 1
  fi
  state=${line%% *}
  epoch=${line##* }
  case "$epoch" in ''|*[!0-9]*) warn "$label: unreadable status"; return 1 ;; esac
  age=$(( $(date -u +%s) - epoch ))
  if [ "$state" = "failed" ]; then
    fail "$label: last run failed $((age / 60)) minutes ago"
    return 1
  fi
  if [ "$age" -ge "$STALE_SECONDS" ]; then
    fail "$label: $state, but nothing recorded for $((age / 3600)) hours"
    return 1
  fi
  ok "$label: $state, $((age / 60)) minutes ago"
}

latest_migration() {
  dc exec -T db psql -U nullexpert -d nullexpert -tAc "$MIGRATION_SQL" 2>/dev/null
}

# ---------------------------------------------------------------- commands

cmd_status() {
  require_stack_config
  local bad=0 rows line name state health body image version
  info "Services"
  dc ps --all || bad=1
  rows=$(dc ps --all --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null || true)
  if [ -z "$rows" ]; then
    fail "no services found (is the stack created? try: $0 start)"
    bad=1
  else
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      name=${line%% *}; line=${line#* }; state=${line%% *}; health=""
      [ "$line" = "$state" ] || health=${line#* }
      if [ "$state" != "running" ]; then
        fail "$name is $state"; bad=1
      elif [ "$health" = "starting" ]; then
        # A fresh container has not run its first healthcheck yet (the
        # scheduler and backup checks run every 5 minutes). Not a failure.
        warn "$name is starting (first healthcheck not run yet; check again shortly)"
      elif [ -n "$health" ] && [ "$health" != "healthy" ]; then
        fail "$name is $health"; bad=1
      fi
    done <<<"$rows"
  fi

  info "App health (GET /api/health from inside the app container)"
  if body=$(app_health); then ok "$body"; else fail "/api/health did not return 200"; bad=1; fi

  info "Scheduled jobs"
  report_job "scheduler (daily run)" scheduler scheduler || bad=1
  report_job "backup" backup backup || bad=1

  info "Image"
  image=$(dc ps --all --format '{{.Image}}' app 2>/dev/null | head -n 1 || true)
  if [ -n "$image" ]; then say "app image: $image"; else warn "app image unknown"; bad=1; fi

  info "Applied migration"
  if version=$(latest_migration); then
    say "newest applied migration: ${version:-none}"
  else
    fail "could not read schema_migrations"; bad=1
  fi

  info "Disk use of volumes"
  docker system df -v 2>/dev/null | grep -E 'nullexpert_(pgdata|files|backups|caddy_data|caddy_config)|^VOLUME NAME' \
    || warn "no volume sizes reported"
  if env_name_set BACKUP_DIR; then
    say "backups are in a host path (BACKUP_DIR); check it with: df -h <that path>"
  fi

  if [ "$bad" -ne 0 ]; then
    fail "something is unhealthy"
    return 1
  fi
  ok "everything is healthy"
}

cmd_start() {
  require_stack_config
  info "Starting the stack"
  dc up -d
  ok "started; check it with: $0 status"
}

# `compose stop`, never `down`: containers and volumes stay.
cmd_stop() {
  require_stack_config
  info "Stopping the stack (volumes are kept)"
  dc stop
  ok "stopped; start again with: $0 start"
}

cmd_restart() {
  require_stack_config
  info "Restarting ${*:-all services}"
  dc restart "$@"
  ok "restarted"
}

cmd_logs() {
  require_stack_config
  local follow=() services=() arg
  for arg in "$@"; do
    case "$arg" in
      -f|--follow) follow=(-f) ;;
      *) services+=("$arg") ;;
    esac
  done
  dc logs --tail 200 ${follow[@]+"${follow[@]}"} ${services[@]+"${services[@]}"}
}

cmd_backup() {
  require_stack_config
  info "Taking a backup now"
  dc run --rm backup --once
  ok "backup finished"
}

cmd_backups() {
  require_stack_config
  "$SCRIPT_DIR/restore.sh" list
}

cmd_restore() {
  [ "$#" -ge 1 ] || die "usage: restore <stamp|latest> (see: $0 backups)"
  require_stack_config
  # restore.sh asks you to type RESTORE; this wrapper does not bypass it.
  exec "$SCRIPT_DIR/restore.sh" "$@"
}

print_rollback() {
  local old_migration=$1 old_version=$2 new_version=$3 image_name=$4 old_tag
  old_tag=${old_version:-latest}
  {
    say ""
    say "Rollback (docs/DEPLOY.md, Upgrades and rollback):"
    if [ -n "$image_name" ]; then
      say "  1. Set NULLEXPERT_VERSION back to '$old_tag' in deploy/.env and pull it:"
      say "     docker compose -f deploy/compose.yaml pull app"
    elif [ -z "$new_version" ] || [ "$new_version" = "$old_tag" ]; then
      say "  1. This upgrade rebuilt the '$old_tag' tag in place, so the old image is gone."
      say "     Check out the old code and rebuild it before anything else:"
      say "     docker compose -f deploy/compose.yaml build"
    else
      say "  1. Check out the old code and set NULLEXPERT_VERSION back to '$old_tag' in"
      say "     deploy/.env."
    fi
    say "     Do this first: a restore restarts the app with whatever version"
    say "     deploy/.env names, and the new version would migrate again."
    say "  2. No new migration ran: run $0 start"
    say "     A migration ran: older code cannot use the migrated schema. Restore the"
    say "     pre-upgrade backup with: $0 restore <stamp>   (see: $0 backups)"
    if [ -n "$old_migration" ]; then
      say "  - Newest migration before this upgrade: $old_migration"
    fi
    say "  - Logs: $0 logs app"
  } >&2
}

# Waits until /api/health answers 200 with the database ok.
wait_for_health() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if app_health >/dev/null; then return 0; fi
    sleep 3
  done
  return 1
}

# Sets NULLEXPERT_VERSION in deploy/.env without printing anything from it.
# The new text is built in a private temp file (removed on any exit) and then
# written back into the existing file, so a symlink, the owner, and the mode
# of deploy/.env are kept.
set_env_version() {
  local version=$1 tmp
  tmp=$(umask 077 && mktemp "${TMPDIR:-/tmp}/nullexpert-env.XXXXXX")
  # shellcheck disable=SC2064  # expand $tmp now: it is local to this function
  trap "rm -f '$tmp'" EXIT
  # Ctrl+C or SIGTERM must stop here, not carry on into the write-back below
  # (that would truncate deploy/.env and then find the temp file gone).
  trap 'exit 130' INT TERM
  if grep -Eq '^[[:space:]]*(export[[:space:]]+)?NULLEXPERT_VERSION=' "$ENV_FILE"; then
    sed -E "s/^[[:space:]]*(export[[:space:]]+)?NULLEXPERT_VERSION=.*/\1NULLEXPERT_VERSION=$version/" "$ENV_FILE" >"$tmp"
  else
    cat "$ENV_FILE" >"$tmp"
    # Command substitution drops a trailing newline, so this is non-empty only
    # when the last line has none; without it the version would be glued onto
    # the last setting (possibly a secret).
    if [ -s "$ENV_FILE" ] && [ -n "$(tail -c 1 "$ENV_FILE")" ]; then
      printf '\n' >>"$tmp"
    fi
    printf 'NULLEXPERT_VERSION=%s\n' "$version" >>"$tmp"
  fi
  [ -s "$tmp" ] || die "could not prepare the new deploy/.env; it was not changed"
  if ! cat "$tmp" >"$ENV_FILE"; then
    # Keep the only complete copy: the write may have left deploy/.env partial.
    trap - EXIT INT TERM
    die "could not write deploy/.env (disk full?); the complete new file is $tmp (mode 600): copy it back, then delete it"
  fi
  rm -f "$tmp"
  trap - EXIT INT TERM
}

# Follows docs/DEPLOY.md "Upgrades and rollback" (back up, new code, set the
# version, rebuild and restart, watch startup) and, when NULLEXPERT_IMAGE is
# set, "Using the image CI built" (pull instead of build).
cmd_update() {
  local version=${1:-} old_migration new_migration image_name old_version
  # Validated before anything runs: the value is written into deploy/.env.
  if [ -n "$version" ]; then
    case "$version" in
      -*|*[!A-Za-z0-9._-]*) die "invalid version (letters, digits, dot, dash, underscore only)" ;;
    esac
  fi
  require_stack_config
  old_migration=$(latest_migration || true)
  old_version=$(env_plain_value NULLEXPERT_VERSION)
  say "newest applied migration before the upgrade: ${old_migration:-unknown}"
  say "running version before the upgrade: ${old_version:-latest (NULLEXPERT_VERSION not set)}"

  info "1. Backing up first"
  dc run --rm backup --once || die "the backup failed; not upgrading"

  image_name=$(env_plain_value NULLEXPERT_IMAGE)
  if [ -z "$image_name" ]; then
    info "2. New code (git pull)"
    git -C "$ROOT" pull || die "git pull failed"
  fi

  if [ -n "$version" ]; then
    info "3. Setting NULLEXPERT_VERSION=$version in deploy/.env"
    set_env_version "$version"
  else
    warn "no version given: without a distinct NULLEXPERT_VERSION the old image is overwritten (docs/DEPLOY.md)"
  fi

  if [ -n "$image_name" ]; then
    info "4. Pulling the image and restarting"
    if ! { dc pull app && dc up -d --no-build; }; then
      fail "pull or restart failed"; print_rollback "$old_migration" "$old_version" "$version" "$image_name"; return 1
    fi
  else
    info "4. Rebuilding and restarting"
    if ! dc up -d --build; then
      fail "build or restart failed"; print_rollback "$old_migration" "$old_version" "$version" "$image_name"; return 1
    fi
  fi

  info "5. Waiting up to ${HEALTH_TIMEOUT}s for the app to become healthy"
  if ! wait_for_health; then
    fail "the app did not become healthy"
    dc logs --tail 60 app >&2 || true
    print_rollback "$old_migration" "$old_version" "$version" "$image_name"
    return 1
  fi
  new_migration=$(latest_migration || true)
  say "newest applied migration after the upgrade: ${new_migration:-unknown}"
  if [ "$new_migration" != "$old_migration" ]; then
    warn "a migration ran; rolling back needs a restore of the pre-upgrade backup"
  fi

  info "Health check of every service"
  if cmd_status; then
    ok "upgrade complete"
  else
    print_rollback "$old_migration" "$old_version" "$version" "$image_name"
    return 1
  fi
}

cmd_check() {
  local bad=0 name
  info "Prerequisites"
  command -v docker >/dev/null 2>&1 || die "docker is not installed"
  ok "docker found"
  dc version >/dev/null 2>&1 || die "Docker Compose v2 is not available"
  ok "Docker Compose v2 available"
  [ -f "$COMPOSE_FILE" ] || die "compose file not found: $COMPOSE_FILE"
  ok "compose file: $COMPOSE_FILE"
  [ -f "$ENV_FILE" ] || die "deploy/.env missing (cp deploy/.env.example deploy/.env)"
  require_env_readable
  ok "deploy/.env present"
  info "Required settings (names only; values are never shown)"
  for name in "${REQUIRED_ENV[@]}"; do
    if env_name_set "$name"; then ok "$name is set"; else fail "$name is not set"; bad=1; fi
  done
  info "Compose configuration"
  # --quiet prints nothing on success. All output is discarded: an error
  # message can echo configuration that contains secrets.
  if dc config --quiet >/dev/null 2>&1; then
    ok "compose config is valid"
  else
    fail "compose config is invalid (run 'docker compose -f deploy/compose.yaml config --quiet' yourself to read the error)"
    bad=1
  fi
  [ "$bad" -eq 0 ] || return 1
  ok "ready"
}

cmd_shell() {
  require_stack_config
  local service=${1:-app}
  info "Opening a shell in $service"
  dc exec "$service" sh
}

# ---------------------------------------------------------------- dispatch

cmd=${1:-help}
[ "$#" -eq 0 ] || shift
case "$cmd" in
  status)   cmd_status "$@" ;;
  start)    cmd_start "$@" ;;
  stop)     cmd_stop "$@" ;;
  restart)  cmd_restart "$@" ;;
  logs)     cmd_logs "$@" ;;
  backup)   cmd_backup "$@" ;;
  backups)  cmd_backups "$@" ;;
  restore)  cmd_restore "$@" ;;
  update)   cmd_update "$@" ;;
  check)    cmd_check "$@" ;;
  shell)    cmd_shell "$@" ;;
  help|-h|--help) usage ;;
  *) fail "unknown command '$cmd'"; usage >&2; exit 2 ;;
esac
