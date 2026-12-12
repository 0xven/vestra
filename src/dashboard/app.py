"""Dependency-free HTTP server for Vestra: the API, and the built console."""

import argparse
import base64
import functools
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import signal
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg

from src.api.middleware import TokenBucketRateLimiter, make_request_id
from src.api.router import FileResponse, Request, body_too_large, parse_body
from src.api.routes import build_router
from src.appstore import auth as auth_api
from src.appstore.errors import AppError, AuthenticationError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.brand import PRODUCT_NAME
from src.catalog import aggregate_dashboard, load_catalogs
from src.config import (
    DEFAULT_POSTGRES_APP_DSN, DEFAULT_POSTGRES_DSN, ConfigError, client_allowed, is_production,
    load_config, parse_networks, public_base_url, resolve_connector_passphrase,
)
from src.integrations.registry import CHECK_PROVIDERS, declared_providers, provider_configured
from src.appstore import evidence
from src.jobs.worker import wait_for_active_jobs
from src.production import enforce_production
from src.runner import registered_modules, run_checks


NO_BUILD_DIR = Path(__file__).with_name("static").resolve()
FRONTEND_DIST_DIR = Path(__file__).resolve().parents[2] / "frontend" / "dist"

SESSION_COOKIE = "nullexpert_session"
SESSION_MAX_AGE = 12 * 3600

# The `Server` header: the product, never the Python version.
SERVER_NAME = PRODUCT_NAME
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()"
HSTS_VALUE = "max-age=31536000; includeSubDomains"
# The legacy sign-in, forgot-password, reset-password, and check-run routes take
# a few hundred bytes of JSON; anything near this is not a real request.
SMALL_BODY_LIMIT = 4096
# Seconds the health probe waits for the database before answering 503.
HEALTH_DB_TIMEOUT = 3
# Conservative per-IP defaults for unauthenticated/sensitive routes.
DEFAULT_RATE_LIMIT = 60
DEFAULT_RATE_WINDOW_SECONDS = 60
BUCKET_RATE_LIMITS: Dict[str, Tuple[int, float]] = {
    "auth_login": (15, 60.0),
    "auth_forgot_password": (10, 60.0),
    "auth_reset_password": (15, 60.0),
    "public_trust": (60, 60.0),
    "webhook_ingest": (300, 60.0),
    "mcp_rpc": (120, 60.0),
}
MCP_RATE_LIMITED_CODE = -32029


def _normalize_ip(value: Any) -> Optional[Any]:
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _ip_in_networks(ip: Any, networks: List[Any]) -> bool:
    return any(ip.version == network.version and ip in network for network in networks)


def _trusted_proxy_networks(config: Mapping[str, Any]) -> List[Any]:
    """Networks explicitly trusted to supply client-IP forwarding headers.

    Reads `NULLEXPERT_TRUSTED_PROXIES` or `dashboard.trusted_proxies`. When
    neither is configured, returns an empty list so direct callers cannot spoof
    `X-Forwarded-For` or `X-Real-IP` to evade per-IP rate limiting.
    """
    dashboard = config.get("dashboard") or {}
    env_proxies = os.environ.get("NULLEXPERT_TRUSTED_PROXIES", "").strip()
    raw = env_proxies or dashboard.get("trusted_proxies")
    if not raw:
        return []
    try:
        return parse_networks(raw, source="dashboard.trusted_proxies")
    except ConfigError:
        return []


def _header_values_ci(headers: Any, name: str) -> List[str]:
    if not headers:
        return []
    if hasattr(headers, "get_all"):
        values = headers.get_all(name)
        if values:
            return [str(value) for value in values if value is not None]
    if hasattr(headers, "items"):
        target = name.lower()
        matched = [
            str(value)
            for key, value in headers.items()
            if str(key).lower() == target and value is not None
        ]
        if matched:
            return matched
    if hasattr(headers, "get"):
        direct = headers.get(name)
        if direct is not None:
            return [str(direct)]
    return []


def _header_ci(headers: Any, name: str) -> str:
    values = _header_values_ci(headers, name)
    return values[0] if values else ""


def resolve_client_ip(peer_address: Any, headers: Any, config: Mapping[str, Any]) -> str:
    """Resolves the rate-limit client IP safely behind a trusted reverse proxy.

    Only inspects `X-Forwarded-For` / `X-Real-IP` when the socket peer address
    belongs to a trusted proxy network. Joins all `X-Forwarded-For` header
    values in wire order (supporting non-merging proxies that append a second
    header line) and selects the rightmost valid IP that is not itself a
    trusted proxy so a client cannot bypass rate limits by prepending spoofed
    left-hand addresses.
    """
    peer_ip = _normalize_ip(peer_address)
    if peer_ip is None:
        return str(peer_address or "unknown")
    trusted = _trusted_proxy_networks(config)
    if not trusted or not _ip_in_networks(peer_ip, trusted):
        return str(peer_ip)

    xff_values = _header_values_ci(headers, "X-Forwarded-For")
    if xff_values:
        xff = ", ".join(xff_values)
        parsed_chain = [ip for part in xff.split(",") if (ip := _normalize_ip(part)) is not None]
        if parsed_chain:
            for candidate in reversed(parsed_chain):
                if not _ip_in_networks(candidate, trusted):
                    return str(candidate)
            return str(parsed_chain[0])

    real_ip_values = _header_values_ci(headers, "X-Real-IP")
    for raw_real in reversed(real_ip_values):
        real_ip = _normalize_ip(raw_real)
        if real_ip is not None:
            return str(real_ip)

    return str(peer_ip)

_INLINE_SCRIPT = re.compile(rb"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_SRC_ATTRIBUTE = re.compile(rb"\bsrc\s*=", re.IGNORECASE)
# A query string can carry a token (an SSO `code`, a `state`); it is never logged.
_QUERY_IN_TEXT = re.compile(r"\?[^\s'\"]*")
# Public share links carry a bearer token in the path; never log it.
_SHARE_TOKEN_IN_PATH = re.compile(r"(/api/v1/public/trust/[^/]+/share/)[^/?#\s]+")
_UNPRINTABLE = re.compile(r"[^\x20-\x7e]")


def inline_script_hashes(html: bytes) -> List[str]:
    """CSP source tokens (`'sha256-...'`) for every inline `<script>` in a page."""
    tokens: List[str] = []
    for attributes, body in _INLINE_SCRIPT.findall(html):
        if _SRC_ATTRIBUTE.search(attributes):
            continue
        token = "'sha256-%s'" % base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
        if token not in tokens:
            tokens.append(token)
    return tokens


@functools.lru_cache(maxsize=16)
def content_security_policy(html: bytes) -> str:
    """The Content-Security-Policy for an HTML page, from the page itself.

    Scripts may come from this origin or be one of the page's own inline
    scripts, matched by hash, so the policy never needs `'unsafe-inline'` for
    script. Computed from the bytes that are sent (and warmed for the built
    index.html when the server starts), so it always matches the served file.
    """
    script_src = " ".join(["'self'"] + inline_script_hashes(html))
    return "; ".join([
        "default-src 'self'",
        "script-src %s" % script_src,
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
    ])


def _index_page() -> Optional[Path]:
    """The HTML file that would be served at `/` right now."""
    built = FRONTEND_DIST_DIR / "index.html"
    if built.is_file():
        return built
    fallback = NO_BUILD_DIR / "index.html"
    return fallback if fallback.is_file() else None

# Unauthenticated read-only lookups a browser needs before it has a session:
# the list of SSO buttons to show, and the authorize URL for one of them.
_PUBLIC_API_PATTERN = re.compile(r"^/api/v1/auth/sso/(providers|[^/]+/start)$")
_SSO_START_PATTERN = re.compile(r"^/api/v1/auth/sso/[^/]+/start$")
# Holds the `state` of the SSO sign-in this browser started. The callback must
# present the same value, so a callback URL captured from someone else's
# sign-in cannot log this browser into their account (login CSRF).
SSO_STATE_COOKIE = "nullexpert_sso_state"
SSO_STATE_MAX_AGE = 600
_SSO_CALLBACK_PATTERN = re.compile(r"^/api/v1/auth/sso/(?P<provider_id>[^/]+)/callback$")
# Public Trust Center routes (`/api/v1/public/trust/{slug}`, NDA, access
# requests, and token-gated share packages). Pre-login like SSO discovery, but
# served to a visitor with no identity and no permissions rather than as
# system, so handlers cannot lean on an actor even by mistake. Any session
# cookie is ignored.
_PUBLIC_PAGE_PATTERN = re.compile(r"^/api/v1/public/trust(?:/.*)?$")
# Public token- or HMAC-authenticated integration ingress routes (Streamable HTTP
# MCP and inbound signed webhooks). Run as visitor so session cookies are never
# consulted; each handler performs its own constant-time credential verification.
_PUBLIC_INTEGRATION_PATTERN = re.compile(r"^/api/v1/(?:mcp|webhooks/ingest/[^/]+)$")
# Only the published overview page (`GET /api/v1/public/trust/{slug}`) is safe
# for a short shared cache; token-gated shares and POST routes stay `no-store`.
_PUBLIC_TRUST_PAGE_CACHE_PATTERN = re.compile(r"^/api/v1/public/trust/[^/]+/?$")
# Published content only, recomputed per request; a short shared cache is
# acceptable. A miss is never cached, so publishing takes effect at once, but a
# shared cache may keep serving a taken-down page for up to five minutes. The
# web app itself fetches with `cache: "no-store"` and always sees the server.
_PUBLIC_PAGE_CACHE = "public, max-age=300"


def _public_visitor() -> Actor:
    return Actor(None, "Public visitor", "public", permissions=frozenset())


class DashboardState:
    def __init__(self, config: Dict[str, Any]) -> None:
        self.catalogs = load_catalogs()
        self.config = config
        storage = config.get("storage", {})
        owner_dsn = storage.get("postgres_dsn", DEFAULT_POSTGRES_DSN)
        runtime_dsn = storage.get("postgres_app_dsn", DEFAULT_POSTGRES_APP_DSN)
        # Migrations need owner/DDL privileges; every subsequent request must run
        # as the non-superuser nullexpert_app role or Row-Level Security is bypassed.
        AppStore(str(owner_dsn)).migrate()
        self.app_store = AppStore(str(runtime_dsn))
        self.router = build_router()
        self.rate_limiter = TokenBucketRateLimiter()

    def payload(self, org_id: str, framework_id: str = "pci-dss-4") -> Dict[str, Any]:
        if framework_id not in self.catalogs:
            raise NotFoundError("Unknown framework: %s" % framework_id)
        # Real evidence speaks for each (control, module); a demo run's result
        # only fills in where that module has none, and is labeled `demo` (it
        # never counts as passing).
        shown = evidence.display_view(self.app_store, org_id)
        data = aggregate_dashboard(self.catalogs[framework_id], shown, registered_modules(), framework_id)
        data["available_frameworks"] = [
            {"id": fid, "name": catalog.get("_meta", {}).get("framework", fid)}
            for fid, catalog in self.catalogs.items()
        ]
        data["evidence_count"] = evidence.evidence_count(self.app_store, org_id)
        data["demo_evidence_count"] = evidence.demo_evidence_count(self.app_store, org_id)
        data["recent_runs"] = evidence.recent_runs(self.app_store, org_id)
        # Where a snapshot's payload used to sit on disk is no longer even a
        # concept - the row's digest identifies the evidence directly.
        data["recent_snapshots"] = evidence.recent_snapshots(self.app_store, org_id)
        data["mode"] = "local"
        return data

    def integrations(self, org_id: str) -> Dict[str, Any]:
        """Declared providers with the checks each one actually powers.

        `state` reports how far each provider actually got, not just whether a
        check module is registered: `declared_only` (no registered module),
        `registered` (module registered, no credential found), `configured`
        (credential found, never run), `check_failed` (the last recorded
        attempt could not get evidence), or `verified` (the last recorded
        attempt actually reached the vendor and produced evidence). Only
        `verified` and `check_failed` come from a real, non-demo run; a demo
        run's evidence is deterministic fiction and never counts here. The
        rest are inferred with no network call. `configured` reports only
        whether the required environment variable is present; its value is
        never read here and never leaves the server.
        """
        registered = set(registered_modules())
        latest_by_module = evidence.latest_real_run_by_module(self.app_store, org_id)
        providers = []
        for provider in declared_providers():
            modules = sorted(module for module, pid in CHECK_PROVIDERS.items() if pid == provider["id"])
            live = sorted(module for module in modules if module in registered)
            configured = bool(live) and provider_configured(
                provider["id"], self.config, org_id=org_id, store=self.app_store,
                passphrase=resolve_connector_passphrase(self.config),
            )
            evidence_rows = [latest_by_module[module] for module in live if module in latest_by_module]
            if not live:
                state = "declared_only"
            elif any(row["status"] == "check_failed" for row in evidence_rows):
                state = "check_failed"
            elif evidence_rows:
                state = "verified"
            elif configured:
                state = "configured"
            else:
                state = "registered"
            providers.append({
                **provider,
                "check_modules": modules,
                "registered_check_modules": live,
                "configured": configured,
                "state": state,
            })
        return {
            "providers": providers,
            "registered_check_modules": sorted(registered),
            "generated_at": self.catalogs["pci-dss-4"].get("_meta", {}).get("generated_at", ""),
        }


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = SERVER_NAME
    sys_version = ""
    # Seconds a connection may sit idle or trickle a body before it is closed,
    # so a slow client cannot hold a worker thread indefinitely.
    timeout = 30

    @property
    def state(self) -> DashboardState:
        return self.server.state  # type: ignore[attr-defined]

    def version_string(self) -> str:
        """The `Server` header: the product name, with no Python version."""
        return SERVER_NAME

    def _config(self) -> Dict[str, Any]:
        return getattr(self.state, "config", None) or {}

    def _production(self) -> bool:
        return is_production(self._config())

    # ------------------------------------------------------------------ logging

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        """One line per request: method, path, status. Never the query string,
        which can carry an SSO code or state, never a share token in the path,
        and never a header or a body."""
        path = _UNPRINTABLE.sub("~", str(getattr(self, "path", "") or "").split("?", 1)[0].split("#", 1)[0])
        path = _SHARE_TOKEN_IN_PATH.sub(r"\1[redacted]", path)
        status = code.value if isinstance(code, HTTPStatus) else code
        self.log_message("%s %s %s", getattr(self, "command", None) or "-", path[:300], status)

    def log_message(self, format: str, *args: Any) -> None:
        text = _UNPRINTABLE.sub("~", _QUERY_IN_TEXT.sub("", format % args))
        print("[%s] %s" % (self.log_date_time_string(), text))

    # ------------------------------------------------------------------ headers

    def _request_id(self) -> str:
        rid = getattr(self, "_cached_request_id", None)
        if not rid:
            rid = make_request_id()
            self._cached_request_id = rid
        return rid

    def end_headers(self) -> None:
        """Headers every response carries, whichever code path built it."""
        self.send_header("X-Request-ID", self._request_id())
        self.send_header("Permissions-Policy", PERMISSIONS_POLICY)
        if self._production():
            self.send_header("Strict-Transport-Security", HSTS_VALUE)
        super().end_headers()
        self._cached_request_id = None

    def _write_body(self, body: bytes) -> None:
        """HEAD gets the headers of the GET it mirrors and no body."""
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        payload: Any,
        status: int = 200,
        cache_control: str = "no-store",
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        # default=str: several evidence rows carry raw UUID columns (org_id)
        # from `SELECT *` queries; json.dumps only knows str, int, etc, so
        # anything else (UUID, datetime) is coerced to its string form.
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in getattr(self, "_extra_headers", ()):
            self.send_header(name, value)
        for name, value in extra_headers or ():
            self.send_header(name, value)
        self.end_headers()
        self._write_body(body)

    def _content_length(self, limit: int) -> int:
        """The declared body length. A value that is not a whole number (empty
        is zero, but "-1", "abc", "1.5", "+5" are not) is a 400, and one over
        this route's limit is a 413, before anything is read. Every route reads
        its body through here, so nothing ever calls `read(-1)`."""
        raw = str(self.headers.get("Content-Length", "0") or "0").strip()
        if not (raw.isascii() and raw.isdigit()) or len(raw) > 12:
            raise AppError("Content-Length must be a whole number")
        length = int(raw)
        if length > limit:
            raise body_too_large(limit)
        return length

    def _read_body(self, limit: int) -> bytes:
        length = self._content_length(limit)
        return self.rfile.read(length) if length else b""

    # ------------------------------------------------------------ client gate

    def _client_allowed(self) -> bool:
        """Whether this client's address is inside `dashboard.api_allowed_networks`.

        The one gate every API route asks. The default is this machine only, so
        development is unchanged; a deployment behind a reverse proxy lists the
        proxy's network. The address is the socket's peer, never a header.
        """
        return client_allowed(self._config(), self.client_address[0])

    def _refuse_client(self) -> None:
        self._send_json({"error": "forbidden", "message": "The API is not available from this address"}, 403)

    def _rate_limit_settings(self, bucket: str) -> Optional[Tuple[int, float]]:
        config = self._config()
        dashboard = config.get("dashboard") or {}
        if (
            config.get("rate_limit_disabled")
            or dashboard.get("rate_limit_disabled")
            or os.environ.get("NULLEXPERT_RATE_LIMIT_DISABLED", "").strip().lower() in ("1", "true", "yes")
        ):
            return None
        overrides = dashboard.get("rate_limits") or config.get("rate_limits") or {}
        if isinstance(overrides, dict) and isinstance(overrides.get(bucket), dict):
            entry = overrides[bucket]
            default_limit, default_window = BUCKET_RATE_LIMITS.get(
                bucket, (DEFAULT_RATE_LIMIT, float(DEFAULT_RATE_WINDOW_SECONDS))
            )
            limit = int(entry.get("limit", default_limit))
            window = float(entry.get("window_seconds", default_window))
            return limit, window
        if "rate_limit_per_minute" in dashboard or "rate_limit_window_seconds" in dashboard:
            limit = int(dashboard.get("rate_limit_per_minute", DEFAULT_RATE_LIMIT))
            window = float(dashboard.get("rate_limit_window_seconds", DEFAULT_RATE_WINDOW_SECONDS))
            return limit, window
        return BUCKET_RATE_LIMITS.get(bucket, (DEFAULT_RATE_LIMIT, float(DEFAULT_RATE_WINDOW_SECONDS)))

    def _client_ip_for_rate_limit(self) -> str:
        client_addr = getattr(self, "client_address", None)
        peer_ip = str(client_addr[0]) if client_addr else "unknown"
        return resolve_client_ip(peer_ip, getattr(self, "headers", None), self._config())

    def _check_rate_limit(self, bucket: str, *, jsonrpc_mcp: bool = False) -> bool:
        limiter = getattr(self.state, "rate_limiter", None)
        if limiter is None:
            return True
        settings = self._rate_limit_settings(bucket)
        if settings is None:
            return True
        limit, window_seconds = settings
        client_ip = self._client_ip_for_rate_limit()
        allowed, retry_after = limiter.allow("%s:%s" % (bucket, client_ip), limit, window_seconds)
        if not allowed:
            if jsonrpc_mcp:
                payload: Dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": MCP_RATE_LIMITED_CODE,
                        "message": "Too many requests. Try again shortly.",
                        "data": {"retry_after": retry_after},
                    },
                }
            else:
                payload = {
                    "error": "rate_limited",
                    "message": "Too many requests. Try again shortly.",
                    "retry_after": retry_after,
                }
            self._send_json(
                payload,
                429,
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return False
        return True

    # ------------------------------------------------------------------ health

    def _database_ok(self) -> bool:
        try:
            with psycopg.connect(self.state.app_store.dsn, connect_timeout=HEALTH_DB_TIMEOUT) as connection:
                connection.execute("SELECT 1")
            return True
        except Exception:
            return False

    def _send_health(self) -> None:
        """Liveness plus a database round trip. No auth and no detail: a status,
        the service name, and whether the runtime database answered."""
        if self._database_ok():
            self._send_json({"status": "ok", "service": "nullexpert", "database": "ok"})
        else:
            self._send_json({"status": "unavailable", "service": "nullexpert", "database": "unavailable"}, 503)

    def _send_file(self, path: Path, root: Path, cache_control: str = "no-cache") -> None:
        try:
            resolved_root = root.resolve(strict=True)
            resolved = path.resolve(strict=True)
            resolved.relative_to(resolved_root)
        except (OSError, RuntimeError, ValueError):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not resolved.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = resolved.read_bytes()
        content_type = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        if content_type == "text/html":
            self.send_header("Content-Security-Policy", content_security_policy(body))
        self.end_headers()
        self._write_body(body)

    @staticmethod
    def _dist_is_available() -> bool:
        return (FRONTEND_DIST_DIR / "index.html").is_file()

    def _serve_dist(self, route: str) -> None:
        """Serve the Vite build without allowing paths to escape its dist root."""
        decoded_route = unquote(route)
        relative_path = decoded_route.lstrip("/")
        url_parts = Path(relative_path.replace("\\", "/")).parts
        if "\x00" in decoded_route or ".." in url_parts:
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        # Vite emits immutable, content-hashed files under /assets. A missing
        # asset must remain a 404 instead of receiving the HTML app shell.
        if decoded_route.startswith("/assets/"):
            self._send_file(
                FRONTEND_DIST_DIR / relative_path,
                FRONTEND_DIST_DIR,
                "public, max-age=31536000, immutable",
            )
            return

        # Permit root-level build files such as favicon.svg or manifest.json.
        if relative_path and (FRONTEND_DIST_DIR / relative_path).is_file():
            self._send_file(FRONTEND_DIST_DIR / relative_path, FRONTEND_DIST_DIR)
            return

        # Client-side routes have no filename suffix. Requests for missing
        # files retain normal 404 behavior so bad script/style URLs are visible.
        if not relative_path or not Path(relative_path).suffix:
            self._send_file(FRONTEND_DIST_DIR / "index.html", FRONTEND_DIST_DIR)
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def _serve_no_build(self, route: str) -> None:
        """One self-contained page saying how to build the console.

        This used to be a second complete dashboard, kept from before the React
        app existed. Nothing maintained it, it loaded fonts from a CDN the design
        system does not use, and it only ever rendered when someone skipped the
        build step. Now it says so and stops.
        """
        if route == "/":
            self._send_file(NO_BUILD_DIR / "index.html", NO_BUILD_DIR)
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def _cookie(self, name: str) -> Optional[str]:
        header = self.headers.get("Cookie", "")
        for part in header.split(";"):
            part = part.strip()
            if part.startswith(name + "="):
                return part[len(name) + 1:]
        return None

    def _cookie_attributes(self) -> str:
        """HttpOnly and SameSite=Lax always; Secure too in production, where the
        app is only ever reached over HTTPS."""
        return "HttpOnly; Path=/; SameSite=Lax" + ("; Secure" if self._production() else "")

    def _set_session_cookie(self, token: str, max_age: int) -> None:
        self.send_header(
            "Set-Cookie",
            "%s=%s; %s; Max-Age=%d" % (SESSION_COOKIE, token, self._cookie_attributes(), max_age),
        )

    def _clear_session_cookie(self) -> None:
        self.send_header("Set-Cookie", "%s=; %s; Max-Age=0" % (SESSION_COOKIE, self._cookie_attributes()))

    def _session(self) -> Any:
        """Resolves (actor, org_id, token) from the session cookie.

        (None, None, None) means not signed in, or the session token is no
        longer valid.
        """
        token = self._cookie(SESSION_COOKIE)
        if not token:
            return None, None, None
        resolved = auth_api.resolve_session(self.state.app_store, token)
        if resolved is None:
            return None, None, None
        actor, org_id = resolved
        return actor, org_id, token

    def _handle_login(self) -> None:
        if not self._client_allowed():
            self._refuse_client()
            return
        if not self._check_rate_limit("auth_login"):
            return
        # A cross-site HTML form can send only these types, and only these
        # without a CORS preflight. The sign-in page sends JSON, so refusing
        # them stops a form elsewhere from signing a visitor into another
        # account (login CSRF), even in a browser without Sec-Fetch-Site.
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if content_type in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data"):
            self._send_json({"error": "unsupported_media_type", "message": "Send the sign-in as JSON."}, 415)
            return
        try:
            body = parse_body(self._read_body(SMALL_BODY_LIMIT))
            actor, token, _org_id = auth_api.login_with_password(
                self.state.app_store, str(body.get("email", "")), str(body.get("password", "")),
                self.headers.get("User-Agent", ""),
            )
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
            return
        payload = json.dumps({
            "actor": {
                "user_id": actor.user_id, "name": actor.name, "role": actor.role,
                "permissions": sorted(actor.permissions),
            }
        }, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self._set_session_cookie(token, SESSION_MAX_AGE)
        self.end_headers()
        self._write_body(payload)

    def _handle_logout(self) -> None:
        if not self._client_allowed():
            self._refuse_client()
            return
        _actor, _org_id, token = self._session()
        if token is not None:
            auth_api.revoke_session(self.state.app_store, token)
        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self._clear_session_cookie()
        self.end_headers()
        self._write_body(payload)

    def _refuse_cross_site_write(self) -> bool:
        """Refuses a state-changing request the browser itself marks as coming
        from another site, and answers 403. Returns True when it refused.

        The console and its API share one origin, so a real page sends
        `Sec-Fetch-Site: same-origin` (or nothing, from a script or the CLI).
        `cross-site` and `same-site` mean a page elsewhere made this browser
        send it: login CSRF, or a sibling subdomain posting into a session.
        The header is set by the browser and page code cannot forge it.
        """
        if self.headers.get("Sec-Fetch-Site", "").strip().lower() not in ("cross-site", "same-site"):
            return False
        self._send_json({
            "error": "forbidden",
            "message": "This request came from another site and was refused.",
        }, 403)
        return True

    def _looks_like_browser(self) -> bool:
        """Best-effort signal that this POST came from NullExpert's own page via
        `fetch()`, not a script or bot calling the API directly.

        `Sec-Fetch-Site` and `Origin` are attached by the browser itself for
        any state-changing fetch and cannot be set or suppressed by page
        JavaScript (they are forbidden request-header names), so a request
        missing either, or claiming a different site, did not come from this
        app running in a real browser. Vite's dev proxy and the one-server
        build both keep the frontend and `/api/*` on the same origin the
        browser sees, so a genuine sign-in page load always sends
        `Sec-Fetch-Site: same-origin` here. This is a best-effort gate, not
        cryptographic proof - a deliberately crafted raw HTTP request can
        still fake both headers - but it is exactly the bar a plain curl,
        `requests`, or other script does not clear by default, which is what
        KLR-058 asked this to catch.
        """
        return self.headers.get("Sec-Fetch-Site") == "same-origin" and bool(self.headers.get("Origin"))

    def _log_blocked_request(self, path: str, target: str) -> None:
        # No session exists yet for these pre-login routes, so there is no
        # resolved org to scope this write to.
        # resolved org to scope this write to, and AppStore.write records an
        # audit event only for an org, so it goes to the server log instead. The
        # target (an email address) is not logged.
        print("[security] blocked a %s request that did not look like it came from a browser "
              "(sec-fetch-site=%r, origin=%r)" % (
                  path, self.headers.get("Sec-Fetch-Site", "")[:40], self.headers.get("Origin", "")[:200]))

    def _handle_forgot_password(self) -> None:
        if not self._client_allowed():
            self._refuse_client()
            return
        if not self._check_rate_limit("auth_forgot_password"):
            return
        try:
            body = parse_body(self._read_body(SMALL_BODY_LIMIT))
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
            return
        email = str(body.get("email", ""))

        if not self._looks_like_browser():
            self._log_blocked_request("/api/v1/auth/forgot-password", email)
            self._send_json({
                "error": "forbidden",
                "message": "This request could not be verified as coming from the %s web app. "
                "Use the Forgot password link on the sign-in page." % PRODUCT_NAME,
            }, 403)
            return

        # The link's host comes from configuration (dashboard.public_url), never
        # from the request: an Origin or Host header is attacker-controlled, and
        # a link built from it would send the reset token to the attacker.
        reset_url_base = "%s/reset-password" % public_base_url(self._config())
        try:
            auth_api.request_password_reset(self.state.app_store, self.state.config, email, reset_url_base)
        except Exception as exc:  # Never let a failure here leak anything to the caller.
            print("[auth] forgot-password request failed: %s" % exc)
        self._send_json(
            {"ok": True, "message": "If that email has a %s account, a reset link is on its way." % PRODUCT_NAME},
            200,
        )

    def _handle_reset_password(self) -> None:
        if not self._client_allowed():
            self._refuse_client()
            return
        if not self._check_rate_limit("auth_reset_password"):
            return
        try:
            body = parse_body(self._read_body(SMALL_BODY_LIMIT))
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
            return
        token = str(body.get("token", ""))
        password = str(body.get("password", ""))

        if not self._looks_like_browser():
            self._log_blocked_request("/api/v1/auth/reset-password", "unknown")
            self._send_json({
                "error": "forbidden",
                "message": "This request could not be verified as coming from the %s web app." % PRODUCT_NAME,
            }, 403)
            return

        try:
            auth_api.redeem_password_reset(self.state.app_store, token, password)
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
            return
        self._send_json({"ok": True, "message": "Your password has been reset. Sign in with your new password."}, 200)

    def _bind_sso_state(self, redirect_url: str) -> None:
        state = (parse_qs(urlsplit(redirect_url).query).get("state") or [""])[0]
        if not state:
            return
        self._extra_headers = [("Set-Cookie", "%s=%s; HttpOnly; Path=/api/v1/auth/sso; SameSite=Lax; Max-Age=%d%s" % (
            SSO_STATE_COOKIE, state, SSO_STATE_MAX_AGE, "; Secure" if self._production() else ""))]

    def _handle_sso_callback(self, provider_id: str, query: Dict[str, List[str]]) -> None:
        if not self._client_allowed():
            self._refuse_client()
            return
        code = (query.get("code") or [""])[0]
        state = (query.get("state") or [""])[0]
        started_here = self._cookie(SSO_STATE_COOKIE) or ""
        try:
            if not state or not hmac.compare_digest(started_here.encode("utf-8"), state.encode("utf-8")):
                raise AuthenticationError("This sign-in was not started in this browser. Start it again.")
            actor, token, redirect_after = auth_api.complete_sso_login(
                self.state.app_store, self.state.config, provider_id, code, state,
                self.headers.get("User-Agent", ""),
            )
        except AppError as exc:
            print("[auth] sso callback failed for %s: %s" % (_UNPRINTABLE.sub("~", provider_id[:60]), exc.message))
            self.send_response(302)
            self.send_header("Location", "/?sso_error=1")
            self.end_headers()
            return
        self.send_response(302)
        # Checked again here: the stored value was validated on the way in, but
        # this is the one place a Location header is built from it.
        self.send_header("Location", auth_api.safe_redirect_path(redirect_after))
        self._set_session_cookie(token, SESSION_MAX_AGE)
        self.end_headers()

    def _permit(self, actor: Actor, permission: str) -> bool:
        """Authorization for the few /api routes that live outside the router
        (its strict table cannot cover them). Sends the 403 itself."""
        try:
            actor.require(permission)
        except PermissionError_ as exc:
            self._log_permission_denied(actor, exc)
            self._send_json(exc.as_dict(), exc.status)
            return False
        return True

    def _log_permission_denied(self, actor: Actor, exc: PermissionError_) -> None:
        """Every refusal is audited (KLR-080). The UI hides what a role cannot
        do, so a denial means a stale page or a probe. Written in its own
        transaction, because the refused request never opened one, and never
        allowed to turn the 403 into a 500."""
        split = urlsplit(self.path)
        try:
            with self.state.app_store.write(
                actor, "security.permission_denied", "security", split.path[:200], org_id=actor.org_id,
                summary="Refused %s %s" % (getattr(self, "command", "") or "", split.path[:200]),
                detail={
                    "method": getattr(self, "command", "") or "", "path": split.path[:200],
                    "permission": exc.detail.get("permission", ""), "role": actor.role,
                },
            ):
                pass
        except Exception as log_exc:
            print("[api] could not audit a permission denial: %s" % type(log_exc).__name__)

    def _send_download(self, response: FileResponse, status: int = 200) -> None:
        """Raw bytes as an attachment. The type is the stored, allowlisted one;
        `nosniff` and the sandbox policy stop a browser treating it as a page."""
        self.send_response(status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Content-Disposition", response.content_disposition())
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.end_headers()
        self._write_body(response.body)

    def _dispatch_api(self, method: str) -> bool:
        """Runs a versioned API route. Returns False when no route matches."""
        split = urlsplit(self.path)
        if split.path == "/api/v1/mcp" and method == "GET":
            if not self._client_allowed():
                self._refuse_client()
                return True
            self._send_json(
                {
                    "error": "method_not_allowed",
                    "message": "Server-initiated SSE streams are not offered on GET /api/v1/mcp; send JSON-RPC requests via POST.",
                },
                405,
                extra_headers=[("Allow", "POST"), ("MCP-Protocol-Version", "2025-03-26")],
            )
            return True
        try:
            resolved = self.state.router.resolve_route(method, split.path)
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
            return True
        if resolved is None:
            return False

        handler, params, max_body = resolved
        if not self._client_allowed():
            self._refuse_client()
            return True
        public_page = bool(_PUBLIC_PAGE_PATTERN.match(split.path))
        public_integration = bool(_PUBLIC_INTEGRATION_PATTERN.match(split.path))
        if public_page:
            if not self._check_rate_limit("public_trust"):
                return True
            actor: Optional[Actor] = _public_visitor()
        elif public_integration:
            if split.path == "/api/v1/mcp":
                if not self._check_rate_limit("mcp_rpc", jsonrpc_mcp=True):
                    return True
            else:
                if not self._check_rate_limit("webhook_ingest"):
                    return True
            actor = _public_visitor()
        elif _PUBLIC_API_PATTERN.match(split.path):
            # No session yet, so pre-login SSO discovery/start runs as system.
            actor = Actor.system()
        else:
            actor, _org_id, _token = self._session()
            if actor is None:
                self._send_json(AuthenticationError("Sign in to continue").as_dict(), 401)
                return True
        try:
            raw = self._read_body(max_body)
            if split.path == "/api/v1/mcp":
                try:
                    parsed_body = parse_body(raw, max_body)
                except ValidationError:
                    parsed_body = {}
            else:
                parsed_body = parse_body(raw, max_body)
            request = Request(
                method, split.path, params, parse_qs(split.query),
                parsed_body, actor, self.state.app_store,
                {
                    "registered": registered_modules(),
                    "config": self.state.config,
                    "headers": dict(self.headers),
                    "raw_body": raw,
                },
            )
            status, payload = handler(request)
            if status == 200 and _SSO_START_PATTERN.match(split.path) and isinstance(payload, dict):
                self._bind_sso_state(str(payload.get("redirect_url", "")))
            if isinstance(payload, FileResponse):
                self._send_download(payload, status)
            else:
                cacheable_public_page = (
                    method == "GET"
                    and status == 200
                    and bool(_PUBLIC_TRUST_PAGE_CACHE_PATTERN.match(split.path))
                )
                mcp_headers = [("MCP-Protocol-Version", "2025-03-26")] if split.path == "/api/v1/mcp" else None
                self._send_json(
                    payload,
                    status,
                    _PUBLIC_PAGE_CACHE if cacheable_public_page else "no-store",
                    extra_headers=mcp_headers,
                )
        except PermissionError_ as exc:
            self._log_permission_denied(actor, exc)
            self._send_json(exc.as_dict(), exc.status)
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
        except Exception as exc:
            # Never leak an internal message shape. Log locally, return a bounded error.
            print("[api] unhandled %s on %s: %s" % (type(exc).__name__, split.path, exc))
            self._send_json({"error": "internal_error", "message": "The request could not be completed"}, 500)
        return True

    def do_PATCH(self) -> None:
        if self._refuse_cross_site_write():
            return
        if not self._dispatch_api("PATCH"):
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:
        if self._refuse_cross_site_write():
            return
        # /admin/connectors and integration bookmarks are PUT routes. Without this
        # handler the standard library answered every PUT with 501.
        if not self._dispatch_api("PUT"):
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        if self._refuse_cross_site_write():
            return
        if not self._dispatch_api("DELETE"):
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_GET(self) -> None:
        split = urlsplit(self.path)
        route = split.path
        callback_match = _SSO_CALLBACK_PATTERN.match(route)
        if callback_match:
            self._handle_sso_callback(callback_match.group("provider_id"), parse_qs(split.query))
            return
        if route.startswith("/api/v1/") and self._dispatch_api("GET"):
            return
        if route == "/api/health":
            self._send_health()
            return
        if route in ("/api/dashboard", "/api/integrations"):
            if not self._client_allowed():
                self._refuse_client()
                return
            actor, org_id, _token = self._session()
            if actor is None:
                self._send_json(AuthenticationError("Sign in to continue").as_dict(), 401)
                return
            if not self._permit(actor, "evidence:read" if route == "/api/dashboard" else "integrations:read"):
                return
            if route == "/api/dashboard":
                framework_id = parse_qs(split.query).get("framework", ["pci-dss-4"])[0]
                try:
                    self._send_json(self.state.payload(org_id, framework_id))
                except AppError as exc:
                    self._send_json(exc.as_dict(), exc.status)
            else:
                self._send_json(self.state.integrations(org_id))
            return
        # Never turn an unknown API route into a successful SPA response.
        decoded_route = unquote(route)
        if decoded_route == "/api" or decoded_route.startswith("/api/"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if self._dist_is_available():
            self._serve_dist(route)
            return
        self._serve_no_build(route)

    def do_HEAD(self) -> None:
        """The headers GET would send, with no body: the health probe and the
        static console. API routes other than health answer 405."""
        route = urlsplit(self.path).path
        if route == "/api/health":
            self._send_health()
            return
        decoded_route = unquote(route)
        if decoded_route == "/api" or decoded_route.startswith("/api/"):
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)
            return
        if self._dist_is_available():
            self._serve_dist(route)
            return
        self._serve_no_build(route)

    def do_POST(self) -> None:
        if self._refuse_cross_site_write():
            return
        route = urlsplit(self.path).path
        if route == "/api/v1/auth/login":
            self._handle_login()
            return
        if route == "/api/v1/auth/logout":
            self._handle_logout()
            return
        if route == "/api/v1/auth/forgot-password":
            self._handle_forgot_password()
            return
        if route == "/api/v1/auth/reset-password":
            self._handle_reset_password()
            return
        if route.startswith("/api/v1/") and self._dispatch_api("POST"):
            return
        if route != "/api/checks/run":
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not self._client_allowed():
            self._refuse_client()
            return
        actor, org_id, _token = self._session()
        if actor is None:
            self._send_json(AuthenticationError("Sign in to continue").as_dict(), 401)
            return
        if not self._permit(actor, "evidence:write"):
            return
        try:
            body = self._read_body(SMALL_BODY_LIMIT) or b"{}"
        except AppError as exc:
            self._send_json(exc.as_dict(), exc.status)
            return
        try:
            request = json.loads(body.decode("utf-8"))
            demo_mode = isinstance(request, dict) and request.get("mode") == "demo"
            if demo_mode and self._production():
                # Demo evidence is deterministic fiction. A production database
                # must never hold it, so the request is refused, not run.
                self._send_json({
                    "error": "forbidden",
                    "message": "Demo check runs are disabled in production. Run the connectors for real instead.",
                }, 403)
                return
            outcome = run_checks(
                self.state.config,
                self.state.app_store,
                org_id,
                trigger="demo" if demo_mode else "manual",
                # One switch for the whole run. Every registered provider has a
                # demo client, so none of them reaches for a real credential here.
                demo=demo_mode,
            )
            self._send_json({"outcome": outcome, "dashboard": self.state.payload(org_id=org_id)})
        except Exception as exc:
            # A raw exception string can carry a local path or a provider detail.
            # Log it here and return a bounded message, as the /api/v1 handler does.
            print("[api] check run failed: %s: %s" % (type(exc).__name__, exc))
            self._send_json({"error": "The check run could not be completed"}, 500)


class NullExpertServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: Any, state: DashboardState) -> None:
        super().__init__(address, DashboardHandler)
        self.state = state


def main(argv: Optional[Any] = None) -> None:
    parser = argparse.ArgumentParser(description="Run the %s server" % PRODUCT_NAME)
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except (ConfigError, ValueError) as exc:
        print("%s cannot start: %s" % (PRODUCT_NAME, exc), file=sys.stderr)
        sys.exit(2)
    # In production this lists every problem and exits non-zero before any
    # migration runs or any port opens. It prints settings' names, never values.
    enforce_production(config)
    dashboard = config.get("dashboard", {})
    host = args.host or str(dashboard.get("host", "127.0.0.1"))
    port = args.port or int(dashboard.get("port", 5001))
    server = NullExpertServer((host, port), DashboardState(config))
    # Hash the index page's inline scripts now, so the first request is not the
    # one that pays for it (and a malformed page shows up at start, not later).
    index_page = _index_page()
    if index_page is not None:
        content_security_policy(index_page.read_bytes())
    print("%s (%s) is listening on %s:%d" % (PRODUCT_NAME, config.get("environment", "development"), host, port))
    # `docker compose stop` sends SIGTERM. Treat it like Ctrl-C so the
    # listening socket closes cleanly and the stop is logged, instead of the
    # process dying mid-write with no trace.
    signal.signal(signal.SIGTERM, _raise_keyboard_interrupt)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("%s is stopping" % PRODUCT_NAME)
    finally:
        server.server_close()
        try:
            wait_for_active_jobs(timeout=10.0)
        except Exception:
            pass
        try:
            auth_api.wait_for_password_reset_emails(timeout=5.0)
        except Exception:
            pass
        server.state.app_store.close()


def _raise_keyboard_interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    main()
