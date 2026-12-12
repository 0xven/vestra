#!/usr/bin/env bash
# Vestra local operations. One entry point for the whole stack.
#
#   scripts/nullexpert.sh start [dev|serve]   start the stack
#   scripts/nullexpert.sh stop                stop the stack
#   scripts/nullexpert.sh restart [dev|serve] stop then start
#   scripts/nullexpert.sh pause [api|web|site] suspend with SIGSTOP
#   scripts/nullexpert.sh resume [api|web|site] continue with SIGCONT
#   scripts/nullexpert.sh status              show state, ports, health
#   scripts/nullexpert.sh logs [api|web|site] [-f] show service logs
#   scripts/nullexpert.sh install             create .venv, install psycopg, frontend, and site deps
#   scripts/nullexpert.sh build               build the production frontend
#   scripts/nullexpert.sh seed                run the registered demo check once
#   scripts/nullexpert.sh demo                seed a demo org, then start dev mode
#   scripts/nullexpert.sh migrate             apply application database migrations
#   scripts/nullexpert.sh samples [seed|purge] manage sample application records
#   scripts/nullexpert.sh dbstatus            show application database state
#   scripts/nullexpert.sh verify              run the full validation suite
#   scripts/nullexpert.sh doctor              check local prerequisites
#
# Python: $NULLEXPERT_PYTHON if set, else .venv/bin/python (made by 'install'),
# else python3. Only psycopg[binary] is needed beyond the standard library.
#
# Services run in their own process group so pause, resume, and stop reach
# every child process, including Vite worker processes.
#
# 'seed' and 'samples seed|purge' are org-scoped and need NULLEXPERT_ORG set to an
# existing org's id (create one with '$PYTHON -m src.appstore.cli create-org
# <name>').

set -uo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
RUN_DIR="${NULLEXPERT_RUN_DIR:-$ROOT/.run}"
LOG_DIR="$RUN_DIR/logs"
MODE_FILE="$RUN_DIR/mode"

API_HOST="${NULLEXPERT_API_HOST:-127.0.0.1}"
API_PORT="${NULLEXPERT_API_PORT:-8444}"
WEB_HOST="${NULLEXPERT_WEB_HOST:-127.0.0.1}"
WEB_PORT="${NULLEXPERT_WEB_PORT:-8443}"
SITE_HOST="${NULLEXPERT_SITE_HOST:-127.0.0.1}"
SITE_PORT="${NULLEXPERT_SITE_PORT:-4321}"

# Exported so the Vite child process can point its dev proxy at the API port
# this script actually chose, instead of a value baked into vite.config.ts.
export NULLEXPERT_API_HOST="$API_HOST"
export NULLEXPERT_API_PORT="$API_PORT"

if [ -n "${NULLEXPERT_PYTHON:-}" ]; then
  PYTHON="$NULLEXPERT_PYTHON"
elif [ -x "$ROOT/.venv/bin/python" ]; then
  PYTHON="$ROOT/.venv/bin/python"
else
  PYTHON=python3
fi
NPM="${NULLEXPERT_NPM:-npm}"
NULLEXPERT_ORG="${NULLEXPERT_ORG:-}"

SERVICES=(api web site)
START_TIMEOUT="${NULLEXPERT_START_TIMEOUT:-40}"
STOP_TIMEOUT="${NULLEXPERT_STOP_TIMEOUT:-12}"
LAST_START_CREATED=0

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_RED=$'\033[31m'; C_PURPLE=$'\033[35m'
else
  C_RESET=""; C_DIM=""; C_BOLD=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_PURPLE=""
fi

say()  { printf '%s\n' "$*"; }
info() { printf '%s==>%s %s\n' "$C_PURPLE" "$C_RESET" "$*"; }
ok()   { printf '%s ok %s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%swarn%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
fail() { printf '%sfail%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()  { fail "$*"; exit 1; }

# Org-scoped commands (seed/purge/the demo check run) need an org id, and this
# script has no way to guess which one - set once, per shell, not per command.
require_org() {
  [ -n "$NULLEXPERT_ORG" ] || die "Set NULLEXPERT_ORG to an org id first. Create one with '$PYTHON -m src.appstore.cli create-org <name>', or find an existing one's id in Postgres."
}

# ---------------------------------------------------------------- service spec

svc_label() {
  case "$1" in
    api) printf 'Python API' ;;
    web) printf 'Vite dev server' ;;
    site) printf 'Public site (dev)' ;;
  esac
}

svc_dir() {
  case "$1" in
    api) printf '%s' "$ROOT" ;;
    web) printf '%s' "$ROOT/frontend" ;;
    site) printf '%s' "$ROOT/site" ;;
  esac
}

svc_host() {
  case "$1" in
    api) printf '%s' "$API_HOST" ;;
    web) printf '%s' "$WEB_HOST" ;;
    site) printf '%s' "$SITE_HOST" ;;
  esac
}

svc_port() {
  case "$1" in
    api) printf '%s' "$API_PORT" ;;
    web) printf '%s' "$WEB_PORT" ;;
    site) printf '%s' "$SITE_PORT" ;;
  esac
}

svc_health_path() {
  case "$1" in
    api) printf '/api/health' ;;
    web) printf '/' ;;
    site) printf '/' ;;
  esac
}

# Substring used to confirm a recycled PID is still our service.
svc_marker() {
  case "$1" in
    api) printf 'src.dashboard.app' ;;
    web) printf 'vite' ;;
    site) printf 'astro' ;;
  esac
}

# Argument vector for the service, emitted one argument per line.
svc_argv() {
  case "$1" in
    api)
      printf '%s\n' "$PYTHON" -u -m src.dashboard.app --host "$API_HOST" --port "$API_PORT"
      ;;
    web)
      local vite="$ROOT/frontend/node_modules/.bin/vite"
      [ -x "$vite" ] || die "Frontend dependencies are missing. Run: scripts/nullexpert.sh install"
      printf '%s\n' "$vite" --host "$WEB_HOST" --port "$WEB_PORT" --strictPort
      ;;
    site)
      # Local preview of the Vestra public site. PUBLIC_SHOWCASE shows every
      # claim as available; it only works on the dev server, never in
      # `astro build`. Sign in goes to the local console's /login. --ignore-lock
      # keeps Astro in the foreground (it backgrounds itself when it detects an
      # AI agent), so this script owns the process like the other services.
      local astro="$ROOT/site/node_modules/.bin/astro"
      [ -x "$astro" ] || die "Site dependencies are missing. Run: ./vestra install (or: cd site && npm ci)"
      printf '%s\n' env PUBLIC_SHOWCASE=true "PUBLIC_CONSOLE_URL=http://$WEB_HOST:$WEB_PORT" \
        "$astro" dev --host "$SITE_HOST" --port "$SITE_PORT" --ignore-lock
      ;;
  esac
}

# Services that belong to a mode. dev runs both. serve runs the API alone and
# lets Python serve the built SPA from frontend/dist.
mode_services() {
  case "$1" in
    dev)   printf '%s\n' api web site ;;
    serve) printf '%s\n' api ;;
    *)     die "Unknown mode '$1'. Use 'dev' or 'serve'." ;;
  esac
}

current_mode() {
  if [ -s "$MODE_FILE" ]; then cat "$MODE_FILE"; else printf 'dev'; fi
}

# ------------------------------------------------------------------ pid helpers

pid_file()    { printf '%s/%s.pid' "$RUN_DIR" "$1"; }
marker_file() { printf '%s/%s.marker' "$RUN_DIR" "$1"; }
log_file()    { printf '%s/%s.log' "$LOG_DIR" "$1"; }

read_pid() {
  local file; file=$(pid_file "$1")
  [ -s "$file" ] || return 1
  local pid; pid=$(tr -dc '0-9' < "$file")
  [ -n "$pid" ] || return 1
  printf '%s' "$pid"
}

pid_matches_service() {
  local name=$1 pid=$2 marker command
  kill -0 "$pid" 2>/dev/null || return 1
  marker=$(cat "$(marker_file "$name")" 2>/dev/null || svc_marker "$name")
  command=$(ps -o command= -p "$pid" 2>/dev/null) || return 1
  case "$command" in
    *"$marker"*) return 0 ;;
    *) return 1 ;;
  esac
}

# A live PID whose command line still matches the recorded marker.
live_pid() {
  local name=$1 pid
  pid=$(read_pid "$name") || return 1
  pid_matches_service "$name" "$pid" || return 1
  printf '%s' "$pid"
}

# running | paused | stopped
svc_state() {
  local name=$1 pid state
  pid=$(live_pid "$name") || { printf 'stopped'; return; }
  state=$(ps -o state= -p "$pid" 2>/dev/null | tr -d ' ')
  case "$state" in
    T*) printf 'paused' ;;
    *)  printf 'running' ;;
  esac
}

clear_pid() { rm -f "$(pid_file "$1")" "$(marker_file "$1")"; }

port_owner_pid() {
  command -v lsof >/dev/null 2>&1 || return 1
  lsof -nP -iTCP:"$1" -sTCP:LISTEN -t 2>/dev/null | head -n 1
}

port_is_free() {
  local owner; owner=$(port_owner_pid "$1")
  [ -z "$owner" ]
}

listener_owned_by_service() {
  local name=$1 pid=$2 owner owner_pgid
  while IFS= read -r owner; do
    [ -n "$owner" ] || continue
    [ "$owner" = "$pid" ] && return 0
    owner_pgid=$(ps -o pgid= -p "$owner" 2>/dev/null | tr -d ' ')
    [ "$owner_pgid" = "$pid" ] && return 0
  done < <(lsof -nP -iTCP:"$(svc_port "$name")" -sTCP:LISTEN -t 2>/dev/null)
  return 1
}

http_ok() {
  local url=$1
  if command -v curl >/dev/null 2>&1; then
    curl -fs --max-time 3 -o /dev/null "$url"
    return $?
  fi
  "$PYTHON" -c \
    'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=3).close()' \
    "$url" >/dev/null 2>&1
}

svc_url() { printf 'http://%s:%s' "$(svc_host "$1")" "$(svc_port "$1")"; }

# ------------------------------------------------------------------- lifecycle

start_service() {
  local name=$1 state pid owner wait_status=0 argv=()
  LAST_START_CREATED=0
  state=$(svc_state "$name")

  if [ "$state" = "running" ]; then
    ok "$(svc_label "$name") is already running (pid $(live_pid "$name"))"
    return 0
  fi
  if [ "$state" = "paused" ]; then
    warn "$(svc_label "$name") is paused. Resuming instead of starting a second copy."
    resume_service "$name"
    return $?
  fi

  if ! command -v lsof >/dev/null 2>&1; then
    fail "lsof is required to verify that a new service owns its listening port."
    return 1
  fi

  clear_pid "$name"

  if ! port_is_free "$(svc_port "$name")"; then
    owner=$(port_owner_pid "$(svc_port "$name")")
    fail "Port $(svc_port "$name") is already in use by pid ${owner:-unknown}."
    say "     Vestra did not start $(svc_label "$name"). Stop that process, or set"
    say "     NULLEXPERT_$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')_PORT to a free port."
    return 1
  fi

  mkdir -p "$LOG_DIR"
  while IFS= read -r line; do argv+=("$line"); done < <(svc_argv "$name")
  [ "${#argv[@]}" -gt 0 ] || die "No command defined for service '$name'"

  {
    printf '\n===== %s start %s =====\n' "$name" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf 'command: %s\n' "${argv[*]}"
  } >> "$(log_file "$name")"

  # Job control puts the background subshell in its own process group, so
  # signals sent to -PGID reach every child the service spawns.
  set -m
  ( cd "$(svc_dir "$name")" && exec "${argv[@]}" ) </dev/null >> "$(log_file "$name")" 2>&1 &
  pid=$!
  set +m

  printf '%s\n' "$pid" > "$(pid_file "$name")"
  svc_marker "$name" > "$(marker_file "$name")"

  local pgid; pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')
  if [ "$pgid" != "$pid" ]; then
    fail "$(svc_label "$name") could not create an isolated process group."
    cleanup_failed_start "$name" "$pid" "$pgid" || \
      warn "$(svc_label "$name") cleanup could not confirm that the child exited."
    return 1
  fi

  wait_for_service "$name" "$pid" || wait_status=$?
  if [ "$wait_status" -eq 0 ]; then
    LAST_START_CREATED=1
    ok "$(svc_label "$name") is running on $(svc_url "$name") (pid $pid)"
    return 0
  fi

  if [ "$wait_status" -eq 2 ]; then
    fail "$(svc_label "$name") exited before becoming reachable."
  else
    fail "$(svc_label "$name") did not become reachable within ${START_TIMEOUT}s."
  fi
  cleanup_failed_start "$name" "$pid" "$pgid" || \
    warn "$(svc_label "$name") cleanup could not confirm that every child exited."
  say "     Last log lines from $(log_file "$name"):"
  tail -n 15 "$(log_file "$name")" | sed 's/^/     /'
  return 1
}

wait_for_service() {
  local name=$1 pid=$2 url deadline
  url="$(svc_url "$name")$(svc_health_path "$name")"
  deadline=$((SECONDS + START_TIMEOUT))
  while [ "$SECONDS" -lt "$deadline" ]; do
    # The freshly forked child can briefly retain the shell's command line
    # before exec replaces it with Python or Vite. Marker-based live_pid checks
    # are correct for later lifecycle commands, but create a startup race here.
    # During readiness, the exact PID written above is the authoritative signal.
    kill -0 "$pid" 2>/dev/null || return 2
    if http_ok "$url"; then
      kill -0 "$pid" 2>/dev/null || return 2
      # A successful response is only this launch's readiness signal after the
      # exact child has completed exec and exposes the recorded service marker.
      if pid_matches_service "$name" "$pid" && listener_owned_by_service "$name" "$pid"; then
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

service_target_alive() {
  local pid=$1 pgid=$2
  if [ -n "$pgid" ] && [ "$pgid" = "$pid" ]; then
    kill -0 "-$pgid" 2>/dev/null
  else
    kill -0 "$pid" 2>/dev/null
  fi
}

signal_service_target() {
  local signal=$1 pid=$2 pgid=$3
  if [ -n "$pgid" ] && [ "$pgid" = "$pid" ]; then
    kill "-$signal" "-$pgid" 2>/dev/null
  else
    kill "-$signal" "$pid" 2>/dev/null
  fi
}

cleanup_failed_start() {
  local name=$1 pid=$2 pgid="${3:-}" deadline recorded
  [ -n "$pgid" ] || pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')
  if service_target_alive "$pid" "$pgid"; then
    signal_service_target TERM "$pid" "$pgid" || true
    deadline=$((SECONDS + STOP_TIMEOUT))
    while service_target_alive "$pid" "$pgid" && [ "$SECONDS" -lt "$deadline" ]; do
      sleep 1
    done
    if service_target_alive "$pid" "$pgid"; then
      signal_service_target KILL "$pid" "$pgid" || true
    fi
  fi

  wait "$pid" 2>/dev/null || true
  deadline=$((SECONDS + 2))
  while service_target_alive "$pid" "$pgid" && [ "$SECONDS" -lt "$deadline" ]; do
    sleep 1
  done
  service_target_alive "$pid" "$pgid" && return 1

  recorded=$(read_pid "$name" 2>/dev/null || true)
  [ "$recorded" != "$pid" ] || clear_pid "$name"
}

stop_service() {
  local name=$1 pid pgid deadline
  pid=$(live_pid "$name") || {
    clear_pid "$name"
    say "  $C_DIM$(svc_label "$name") was not running$C_RESET"
    return 0
  }
  pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')
  if [ "$pgid" != "$pid" ]; then
    warn "$(svc_label "$name") does not own its process group. Signaling only pid $pid."
  fi

  # A stopped process cannot act on SIGTERM until it is continued first.
  signal_service_target CONT "$pid" "$pgid" || true
  signal_service_target TERM "$pid" "$pgid" || true

  deadline=$((SECONDS + STOP_TIMEOUT))
  while service_target_alive "$pid" "$pgid" && [ "$SECONDS" -lt "$deadline" ]; do
    sleep 1
  done

  if service_target_alive "$pid" "$pgid"; then
    warn "$(svc_label "$name") ignored SIGTERM. Sending SIGKILL."
    signal_service_target KILL "$pid" "$pgid" || true
  fi

  deadline=$((SECONDS + 2))
  while service_target_alive "$pid" "$pgid" && [ "$SECONDS" -lt "$deadline" ]; do
    sleep 1
  done
  if service_target_alive "$pid" "$pgid"; then
    fail "$(svc_label "$name") could not be stopped completely. PID state was preserved."
    return 1
  fi

  clear_pid "$name"
  ok "$(svc_label "$name") stopped"
}

pause_service() {
  local name=$1 pid pgid state
  state=$(svc_state "$name")
  case "$state" in
    stopped) warn "$(svc_label "$name") is not running"; return 1 ;;
    paused)  ok "$(svc_label "$name") is already paused"; return 0 ;;
  esac
  pid=$(live_pid "$name")
  pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')
  [ "$pgid" = "$pid" ] || warn "$(svc_label "$name") does not own its process group. Pausing only pid $pid."
  signal_service_target STOP "$pid" "$pgid" || die "Could not pause $(svc_label "$name")"
  sleep 1
  if [ "$(svc_state "$name")" = "paused" ]; then
    ok "$(svc_label "$name") paused (pid $pid). Requests will hang until resume."
  else
    fail "$(svc_label "$name") did not report a stopped state"
    return 1
  fi
}

resume_service() {
  local name=$1 pid pgid state
  state=$(svc_state "$name")
  case "$state" in
    stopped) warn "$(svc_label "$name") is not running"; return 1 ;;
    running) ok "$(svc_label "$name") is already running"; return 0 ;;
  esac
  pid=$(live_pid "$name")
  pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')
  [ "$pgid" = "$pid" ] || warn "$(svc_label "$name") does not own its process group. Resuming only pid $pid."
  signal_service_target CONT "$pid" "$pgid" || die "Could not resume $(svc_label "$name")"
  sleep 1
  ok "$(svc_label "$name") resumed (pid $pid)"
}

# ------------------------------------------------------------------- selection

# Services named on the command line, or every service in the active mode.
selected_services() {
  if [ "$#" -gt 0 ]; then
    local name
    for name in "$@"; do
      case "$name" in
        api|web|site) printf '%s\n' "$name" ;;
        *) die "Unknown service '$name'. Use 'api', 'web', or 'site'." ;;
      esac
    done
  else
    mode_services "$(current_mode)"
  fi
}

validate_service_names() {
  local name
  for name in "$@"; do
    case "$name" in
      api|web|site) ;;
      *) die "Unknown service '$name'. Use 'api', 'web', or 'site'." ;;
    esac
  done
}

# Every service that has a recorded PID file, in canonical order.
tracked_services() {
  local name
  for name in "${SERVICES[@]}"; do
    [ -s "$(pid_file "$name")" ] && printf '%s\n' "$name"
  done
  return 0
}

# ------------------------------------------------------------------- commands

cmd_start() {
  local mode="${1:-dev}" name failures=0 index started=() site_skipped=0
  mode_services "$mode" > /dev/null
  mkdir -p "$LOG_DIR"

  if [ "$mode" = "serve" ] && [ ! -f "$ROOT/frontend/dist/index.html" ]; then
    warn "frontend/dist is missing. The API will serve the build-instructions page."
    say "     Run './vestra build' (or 'scripts/nullexpert.sh build') to build the console."
  fi

  info "Starting Vestra in $mode mode"
  while IFS= read -r name; do
    if [ "$name" = "site" ] && [ ! -x "$ROOT/site/node_modules/.bin/astro" ]; then
      site_skipped=1
      warn "Skipping public site preview (site/node_modules missing). Run './vestra install' or '(cd site && npm ci)' to enable it."
      continue
    fi
    if start_service "$name"; then
      [ "$LAST_START_CREATED" -eq 0 ] || started+=("$name")
    else
      failures=$((failures + 1))
      break
    fi
  done < <(mode_services "$mode")

  if [ "$failures" -ne 0 ]; then
    for ((index=${#started[@]} - 1; index >= 0; index--)); do
      warn "Rolling back $(svc_label "${started[$index]}") from this start attempt."
      stop_service "${started[$index]}"
    done
    fail "$failures service(s) failed to start. See 'scripts/nullexpert.sh status'."
    return 1
  fi

  printf '%s' "$mode" > "$MODE_FILE"

  say ""
  if [ "$mode" = "dev" ]; then
    say "  Console      ${C_BOLD}$(svc_url web)${C_RESET}"
    if [ "$site_skipped" -eq 0 ]; then
      say "  Public site  ${C_BOLD}$(svc_url site)${C_RESET}  (Sign in goes to $(svc_url web)/login)"
    else
      say "  Public site  ${C_DIM}skipped (run '(cd site && npm ci)' to enable)${C_RESET}"
    fi
  else
    say "  Open ${C_BOLD}$(svc_url api)${C_RESET}"
  fi
  say "  ${C_DIM}Logs: $LOG_DIR${C_RESET}"
}

cmd_stop() {
  local name any=0 failures=0
  [ "$#" -eq 0 ] || validate_service_names "$@"
  info "Stopping Vestra"
  while IFS= read -r name; do
    any=1
    stop_service "$name" || failures=$((failures + 1))
  done < <(if [ "$#" -gt 0 ]; then selected_services "$@"; else tracked_services; fi)
  [ "$any" -eq 1 ] || say "  ${C_DIM}Nothing was running${C_RESET}"
  [ "$failures" -eq 0 ]
}

cmd_restart() {
  local mode="${1:-$(current_mode)}"
  mode_services "$mode" >/dev/null
  cmd_stop || return 1
  say ""
  cmd_start "$mode"
}

cmd_pause() {
  local name failures=0
  [ "$#" -eq 0 ] || validate_service_names "$@"
  info "Pausing Vestra"
  while IFS= read -r name; do
    pause_service "$name" || failures=$((failures + 1))
  done < <(if [ "$#" -gt 0 ]; then selected_services "$@"; else tracked_services; fi)
  say "  ${C_DIM}Run 'scripts/nullexpert.sh resume' to continue.${C_RESET}"
  [ "$failures" -eq 0 ]
}

cmd_resume() {
  local name failures=0
  [ "$#" -eq 0 ] || validate_service_names "$@"
  info "Resuming Vestra"
  while IFS= read -r name; do
    resume_service "$name" || failures=$((failures + 1))
  done < <(if [ "$#" -gt 0 ]; then selected_services "$@"; else tracked_services; fi)
  [ "$failures" -eq 0 ]
}

cmd_status() {
  local name state pid health url tone
  info "Vestra status (mode: $(current_mode))"
  printf '  %-16s %-9s %-8s %-24s %s\n' SERVICE STATE PID URL HEALTH
  for name in "${SERVICES[@]}"; do
    state=$(svc_state "$name")
    pid=$(live_pid "$name" || printf '-')
    url=$(svc_url "$name")
    case "$state" in
      running) tone=$C_GREEN ;;
      paused)  tone=$C_YELLOW ;;
      *)       tone=$C_DIM ;;
    esac
    if [ "$state" = "running" ] && http_ok "$url$(svc_health_path "$name")"; then
      health="reachable"
    elif [ "$state" = "paused" ]; then
      health="not answering"
    else
      health="-"
    fi
    printf '  %-16s %s%-9s%s %-8s %-24s %s\n' \
      "$(svc_label "$name")" "$tone" "$state" "$C_RESET" "$pid" "$url" "$health"
  done
  say ""
  say "  ${C_DIM}Logs: $LOG_DIR${C_RESET}"
}

cmd_logs() {
  local follow=0 names=() name
  for argument in "$@"; do
    case "$argument" in
      -f|--follow) follow=1 ;;
      api|web|site) names+=("$argument") ;;
      *) die "Usage: scripts/nullexpert.sh logs [api|web|site] [-f]" ;;
    esac
  done
  [ "${#names[@]}" -gt 0 ] || names=("${SERVICES[@]}")

  local files=()
  for name in "${names[@]}"; do
    [ -f "$(log_file "$name")" ] && files+=("$(log_file "$name")")
  done
  [ "${#files[@]}" -gt 0 ] || { warn "No logs yet. Start the stack first."; return 0; }

  if [ "$follow" -eq 1 ]; then
    tail -n 40 -f "${files[@]}"
  else
    tail -n 60 "${files[@]}"
  fi
}

ensure_venv() {
  local venv="$ROOT/.venv" candidate base="" clear=()
  # A Homebrew Python upgrade can leave .venv/bin/python pointing at a removed
  # interpreter. .venv only holds reinstallable packages, so rebuild it then.
  if [ -e "$venv" ] && ! "$venv/bin/python" -c 'import sys' >/dev/null 2>&1; then
    warn ".venv exists but its Python no longer runs; rebuilding it"
    clear=(--clear)
  fi
  if [ ! -x "$venv/bin/python" ] || [ "${#clear[@]}" -gt 0 ]; then
    # Minimum matches pyproject.toml (requires-python >= 3.9); the Docker image uses 3.13.
    for candidate in python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
      command -v "$candidate" >/dev/null 2>&1 || continue
      "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null || continue
      base="$candidate"; break
    done
    [ -n "$base" ] || die "No Python 3.9 or newer found. Install python3.12 or python3.13 first."
    info "Creating $venv with $base"
    "$base" -m venv ${clear[@]+"${clear[@]}"} "$venv" || die "Could not create the virtual environment"
    "$venv/bin/python" -c 'import sys' >/dev/null 2>&1 || die "The new .venv does not run; check $base"
  fi
  info "Installing Python dependencies into .venv"
  "$venv/bin/python" -m pip install --quiet 'psycopg[binary]==3.3.5' || die "pip install failed"
  ok "Python dependencies installed"
}

cmd_install() {
  ensure_venv
  info "Installing frontend dependencies"
  ( cd "$ROOT/frontend" && "$NPM" ci ) || die "npm ci failed"
  if [ -f "$ROOT/site/package-lock.json" ]; then
    info "Installing public site dependencies"
    ( cd "$ROOT/site" && "$NPM" ci ) || warn "Public site npm ci failed; console can still run without the site preview"
  fi
  ok "Dependencies installed"
}

cmd_build() {
  info "Building the production frontend"
  [ -d "$ROOT/frontend/node_modules" ] || cmd_install
  ( cd "$ROOT/frontend" && "$NPM" run build ) || die "Frontend build failed"
  ok "Build written to frontend/dist"
}

cmd_seed() {
  require_org
  info "Running the registered demo check once"
  say "  ${C_DIM}This writes an immutable evidence snapshot. It is fictional demo data.${C_RESET}"
  ( cd "$ROOT" && "$PYTHON" -m src.runner --org "$NULLEXPERT_ORG" --demo ) || die "Demo check run failed"
  ok "Demo check complete"
}

# Demo workspace in one step: migrate, reuse or create the "Vestra Demo"
# org, seed sample records (plus one demo check run for a new org), then start
# dev mode. Uses NULLEXPERT_CONFIG when set, else .run/demo-config.yaml when it
# exists, else the default config. The org id is kept in .run/demo-org; delete
# that file after pointing the demo at a fresh database.
cmd_demo() {
  local org_file="$RUN_DIR/demo-org" created=0 output
  if [ -z "${NULLEXPERT_CONFIG:-}" ] && [ -f "$RUN_DIR/demo-config.yaml" ]; then
    export NULLEXPERT_CONFIG="$RUN_DIR/demo-config.yaml"
  fi
  info "Preparing the demo workspace${NULLEXPERT_CONFIG:+ ($NULLEXPERT_CONFIG)}"
  cmd_migrate
  # A saved id goes stale when the demo database is recreated; forget it then.
  if [ -s "$org_file" ] && ! ( cd "$ROOT" && "$PYTHON" -c '
import sys
from src.appstore.cli import build_store
with build_store().read(org_id=None) as connection:
    sys.exit(0 if connection.execute("SELECT 1 FROM org WHERE id::text = %s", (sys.argv[1],)).fetchone() else 1)
' "$(cat "$org_file")" ) >/dev/null 2>&1; then
    warn "The saved demo org is not in this database. Creating a new one."
    rm -f "$org_file"
  fi
  if [ -s "$org_file" ]; then
    NULLEXPERT_ORG=$(cat "$org_file")
  else
    output=$( cd "$ROOT" && "$PYTHON" -m src.appstore.cli create-org "Vestra Demo" ) || die "Could not create the demo org"
    NULLEXPERT_ORG=$(printf '%s\n' "$output" | sed -n 's/^Created org \([0-9a-f-]*\) .*/\1/p' | tail -n 1)
    [ -n "$NULLEXPERT_ORG" ] || die "Could not read the new demo org's id"
    mkdir -p "$RUN_DIR"
    printf '%s' "$NULLEXPERT_ORG" > "$org_file"
    created=1
  fi
  export NULLEXPERT_ORG
  ok "Demo org $NULLEXPERT_ORG"
  cmd_samples seed
  [ "$created" -eq 0 ] || cmd_seed
  cmd_start dev || return 1
  say ""
  say "  Sign in at http://$WEB_HOST:$WEB_PORT as a seeded sample user (RUNBOOK, Seeded sample users)."
}

cmd_migrate() {
  info "Applying application database migrations"
  ( cd "$ROOT" && "$PYTHON" -m src.appstore.cli migrate ) || die "Migration failed"
  ok "Application schema is current"
}

cmd_samples() {
  local mode="${1:-seed}"
  case "$mode" in
    seed)
      require_org
      info "Seeding sample application records"
      say "  ${C_DIM}Records are tagged origin=sample and are not audit evidence.${C_RESET}"
      ( cd "$ROOT" && "$PYTHON" -m src.appstore.cli seed --org "$NULLEXPERT_ORG" ) || die "Seeding failed"
      ok "Sample records present"
      ;;
    purge)
      require_org
      info "Removing sample application records"
      ( cd "$ROOT" && "$PYTHON" -m src.appstore.cli purge --org "$NULLEXPERT_ORG" ) || die "Purge failed"
      ok "Sample records removed. Audit history is append only and was preserved."
      ;;
    *) die "Unknown samples mode '$mode'. Use 'seed' or 'purge'." ;;
  esac
}

cmd_dbstatus() {
  info "Application database"
  ( cd "$ROOT" && "$PYTHON" -m src.appstore.cli status ) || die "Could not read the application database"
}

cmd_verify() {
  local failures=0
  info "Frontend typecheck"
  ( cd "$ROOT/frontend" && "$NPM" run typecheck ) || failures=$((failures + 1))
  info "Frontend tests"
  ( cd "$ROOT/frontend" && "$NPM" test ) || failures=$((failures + 1))
  info "Frontend build"
  if ( cd "$ROOT/frontend" && "$NPM" run build ); then
    info "Frontend bundle budget"
    ( cd "$ROOT/frontend" && "$NPM" run budget ) || failures=$((failures + 1))
  else
    failures=$((failures + 1))
    # A failed build can leave an older dist behind; do not report on it.
    warn "Skipping the bundle budget because the frontend build failed."
  fi
  info "Application migrations"
  ( cd "$ROOT" && "$PYTHON" -m src.appstore.cli migrate >/dev/null ) || failures=$((failures + 1))
  info "Backend tests"
  ( cd "$ROOT" && "$PYTHON" -m unittest discover -s tests ) || failures=$((failures + 1))
  info "Shared AI context"
  "$ROOT/scripts/check_ai_context.sh" || failures=$((failures + 1))

  if [ -d "$ROOT/site/node_modules" ]; then
    info "Public site tests"
    ( cd "$ROOT/site" && "$NPM" test ) || failures=$((failures + 1))
    info "Public site build"
    if ( cd "$ROOT/site" && ASTRO_TELEMETRY_DISABLED=1 "$NPM" run build ); then
      info "Public site dist tests"
      ( cd "$ROOT/site" && "$NPM" run test:dist ) || failures=$((failures + 1))
      info "Public site links"
      ( cd "$ROOT/site" && "$NPM" run links ) || failures=$((failures + 1))
    else
      failures=$((failures + 1))
      warn "Skipping site dist and link checks because the public site build failed."
    fi
  fi

  say ""
  if [ "$failures" -eq 0 ]; then
    ok "All verification steps passed"
    return 0
  fi
  fail "$failures verification step(s) failed"
  return 1
}

cmd_doctor() {
  local problems=0
  info "Checking prerequisites"

  if command -v "$PYTHON" >/dev/null 2>&1; then
    ok "$PYTHON $("$PYTHON" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
    if "$PYTHON" -c 'import psycopg' >/dev/null 2>&1; then
      ok "psycopg importable with $PYTHON"
    else
      fail "psycopg is not importable with $PYTHON. Run: scripts/nullexpert.sh install"; problems=$((problems + 1))
    fi
  else
    fail "$PYTHON was not found"; problems=$((problems + 1))
  fi

  if command -v node >/dev/null 2>&1; then
    ok "node $(node --version)"
  else
    fail "node was not found. Vestra targets the version in frontend/.nvmrc"; problems=$((problems + 1))
  fi

  if command -v "$NPM" >/dev/null 2>&1; then
    ok "npm $("$NPM" --version)"
  else
    fail "npm was not found"; problems=$((problems + 1))
  fi

  if [ -x "$ROOT/frontend/node_modules/.bin/vite" ]; then
    ok "frontend dependencies installed"
  else
    warn "frontend dependencies missing. Run: scripts/nullexpert.sh install"; problems=$((problems + 1))
  fi

  command -v lsof >/dev/null 2>&1 && ok "lsof available for port ownership checks" \
    || { fail "lsof is required for safe service startup"; problems=$((problems + 1)); }
  command -v curl >/dev/null 2>&1 && ok "curl available for health checks" \
    || warn "curl was not found. Python urllib will provide health checks."

  [ -f "$ROOT/catalogs/index.json" ] && ok "control catalog index present" \
    || { fail "catalogs/index.json is missing"; problems=$((problems + 1)); }

  say ""
  [ "$problems" -eq 0 ] && ok "Environment looks ready" || warn "$problems item(s) need attention"
}

usage() {
  sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

main() {
  local command="${1:-status}"
  [ "$#" -gt 0 ] && shift
  case "$command" in
    start)   cmd_start "$@" ;;
    stop)    cmd_stop "$@" ;;
    restart) cmd_restart "$@" ;;
    pause)   cmd_pause "$@" ;;
    resume)  cmd_resume "$@" ;;
    status)  cmd_status ;;
    logs)    cmd_logs "$@" ;;
    install) cmd_install ;;
    build)   cmd_build ;;
    seed)    cmd_seed ;;
    demo)    cmd_demo ;;
    migrate) cmd_migrate ;;
    samples) cmd_samples "$@" ;;
    dbstatus) cmd_dbstatus ;;
    verify)  cmd_verify ;;
    doctor)  cmd_doctor ;;
    help|-h|--help) usage ;;
    *) fail "Unknown command '$command'"; say ""; usage; exit 2 ;;
  esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
