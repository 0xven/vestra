"""Shared JSON transport and SSRF validation for provider connectors.

Standard library only, to keep the deployment dependency-light. Every failure
mode becomes an `IntegrationError` with a bounded message so a connector cannot
leak a token into evidence, logs, or the API surface.
"""

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Tuple

from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError

#  Substrings that must never reach evidence or logs.
_SECRET_HINTS = (
    "token",
    "secret",
    "password",
    "authorization",
    "api_key",
    "apikey",
    "app_key",
    "application_key",
    "bearer",
    "fastly-key",
    "circle-token",
    "dd-api-key",
    "dd-application-key",
    "private-token",
    "x-api-key",
    "aws4-hmac-sha256",
)
_SECRET_LINE_PATTERNS = (
    re.compile(r"(?i)\b(?:Basic|SSWS|ApiToken)\s+\S+"),
    re.compile(r"(?i)\bAWS4-HMAC-SHA256\b"),
)
RETRYABLE_STATUS = (429, 500, 502, 503, 504)
#  A rate-limit answer is retried once, and only when the provider says to wait
#  no longer than this many seconds. Anything longer fails visibly.
# A provider page larger than this is refused rather than held in memory.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_RETRY_AFTER_SECONDS = 60
_LINK_NEXT = re.compile(r'<([^>]*)>\s*;[^,]*\brel="?next"?', re.IGNORECASE)
_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PUBLIC_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_DISALLOWED_TLDS = frozenset({"localhost", "local", "internal", "arpa", "localdomain", "home", "lan"})
_DISALLOWED_HOSTS = frozenset({"localhost", "metadata", "metadata.google.internal", "instance-data"})


class RateLimitError(IntegrationError):
    """The provider throttled the request. Distinct from a rejected credential."""

    def __init__(self, message: str, *, status: Optional[int] = None) -> None:
        super().__init__(message, kind="rate_limited", status=status)


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Never follows a 3xx: urllib would forward the Authorization header to the new host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise IntegrationError(
            "Provider answered with a redirect (HTTP %d); redirects are refused so the credential is never forwarded" % code,
            kind="redirect_refused", status=code,
        )


_OPENER = urllib.request.build_opener(_RefuseRedirects())


def open_url(request: urllib.request.Request, timeout: int):
    """Opens a request without following redirects. Tests patch this seam."""
    return _OPENER.open(request, timeout=timeout)


def _header(headers: Any, name: str) -> Optional[str]:
    if headers is None:
        return None
    try:
        for key in headers.keys():
            if str(key).lower() == name:
                return str(headers[key])
    except AttributeError:
        return None
    return None


def next_link(headers: Any) -> Optional[str]:
    """The rel="next" URL of an RFC 8288 Link header, if any."""
    value = _header(headers, "link")
    match = _LINK_NEXT.search(value) if value else None
    return match.group(1) if match else None


def redact(text: str) -> str:
    """Drops any line that looks like it carries a credential."""
    safe = []
    for line in str(text).splitlines():
        lowered = line.lower()
        has_secret = any(hint in lowered for hint in _SECRET_HINTS) or any(
            pattern.search(line) for pattern in _SECRET_LINE_PATTERNS
        )
        safe.append("[redacted]" if has_secret else line)
    return " ".join(safe)[:400]


def validate_public_https_host(host: str, *, label: str = "Provider host") -> str:
    """Validate and normalize a bare public FQDN hostname (SSRF guard).

    Rejects schemes, paths, queries, fragments, ports, userinfo, whitespace or
    control characters, IPv4/IPv6 literals (including loopback, RFC1918,
    link-local / cloud metadata 169.254.169.254, and ULA), and internal or
    non-public TLDs (localhost, local, internal, arpa, localdomain, home, lan).
    """
    if not isinstance(host, str):
        raise IntegrationError("%s must be a hostname string" % label, kind="invalid_config")
    cleaned = host.strip().lower()
    if not cleaned:
        raise ProviderNotConfiguredError("%s is not configured." % label)
    if len(cleaned) > 253:
        raise IntegrationError("%s exceeds maximum hostname length" % label, kind="invalid_config")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise IntegrationError("%s contains invalid whitespace or control characters" % label, kind="invalid_config")
    if (
        "://" in cleaned
        or "/" in cleaned
        or "?" in cleaned
        or "#" in cleaned
        or "@" in cleaned
        or ":" in cleaned
        or "\\" in cleaned
    ):
        raise IntegrationError(
            "%s must be a bare hostname without scheme, port, credentials, or path" % label,
            kind="invalid_config",
        )
    if cleaned.startswith(".") or cleaned.endswith(".") or ".." in cleaned:
        raise IntegrationError("%s is not a valid hostname" % label, kind="invalid_config")

    # Refuse IPv4/IPv6 literals (loopback, metadata, private, or public raw IPs),
    # including BSD/hex/octal/integer forms accepted by OS resolvers (e.g.
    # 0x7f.0.0.0x1, 169.254.169.0xfe, 0177.0.0.1, 2130706433).
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
    except ValueError:
        pass
    else:
        raise IntegrationError("%s must be a public DNS hostname, not an IP address" % label, kind="invalid_config")

    try:
        socket.inet_aton(cleaned)
    except OSError:
        pass
    else:
        raise IntegrationError("%s must be a public DNS hostname, not an IP address" % label, kind="invalid_config")

    if cleaned in _DISALLOWED_HOSTS:
        raise IntegrationError("%s uses a disallowed local or metadata hostname" % label, kind="invalid_config")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise IntegrationError("%s must be a fully qualified domain name" % label, kind="invalid_config")
    if any(not _FQDN_LABEL_RE.match(part) for part in labels):
        raise IntegrationError("%s contains invalid hostname labels" % label, kind="invalid_config")
    tld = labels[-1]
    if tld in _DISALLOWED_TLDS or not _PUBLIC_TLD_RE.match(tld):
        raise IntegrationError("%s uses a disallowed or non-public top-level domain" % label, kind="invalid_config")
    return cleaned


def validate_public_https_url(
    url: str,
    *,
    label: str = "Provider URL",
    allow_path: bool = True,
    allow_port: bool = True,
) -> str:
    """Validate and normalize an HTTPS URL targeting a public DNS host (SSRF guard)."""
    if not isinstance(url, str):
        raise IntegrationError("%s must be an HTTPS URL string" % label, kind="invalid_config")
    cleaned = url.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("%s is not configured." % label)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise IntegrationError("%s contains invalid whitespace or control characters" % label, kind="invalid_config")
    if not cleaned.lower().startswith("https://"):
        raise IntegrationError("%s must use HTTPS." % label, kind="insecure_transport")

    parts = urllib.parse.urlsplit(cleaned)
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        raise IntegrationError("%s must not include embedded credentials." % label, kind="invalid_config")
    if parts.query or parts.fragment:
        raise IntegrationError("%s must not include query strings or fragments." % label, kind="invalid_config")
    if "\\" in cleaned:
        raise IntegrationError("%s contains invalid backslash characters." % label, kind="invalid_config")

    try:
        port = parts.port
    except ValueError as exc:
        raise IntegrationError("%s specifies an invalid port." % label, kind="invalid_config") from exc
    if port is not None:
        if not allow_port:
            raise IntegrationError("%s must not include an explicit port." % label, kind="invalid_config")
        if not 1 <= port <= 65535:
            raise IntegrationError("%s specifies an out-of-range port." % label, kind="invalid_config")

    if not parts.hostname:
        raise IntegrationError("%s must include a valid hostname." % label, kind="invalid_config")
    host = validate_public_https_host(parts.hostname, label=label)

    raw_path = parts.path.rstrip("/")
    if raw_path and not allow_path:
        raise IntegrationError("%s must not include a URL path." % label, kind="invalid_config")
    netloc = host if (port is None or port == 443) else "%s:%d" % (host, port)
    return "https://%s%s" % (netloc, raw_path)


def parse_sse_json_events(body: bytes) -> List[Dict[str, Any]]:
    """Parse JSON payloads from a bounded Server-Sent Events (`text/event-stream`) body.

    Used by Streamable HTTP MCP clients when an upstream server streams JSON-RPC
    frames over SSE. Non-JSON event payloads raise `IntegrationError(kind="malformed_response")`.
    """
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrationError(
            "SSE stream was not valid UTF-8: %s" % redact(str(exc)),
            kind="malformed_response",
        ) from exc

    events: List[Dict[str, Any]] = []
    data_lines: List[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        joined = "\n".join(data_lines).strip()
        data_lines.clear()
        if not joined or joined == "[DONE]":
            return
        try:
            parsed = json.loads(joined)
        except json.JSONDecodeError as exc:
            raise IntegrationError(
                "SSE event payload was not valid JSON: %s" % redact(str(exc)),
                kind="malformed_response",
            ) from exc
        if isinstance(parsed, dict):
            events.append(parsed)
        elif isinstance(parsed, list) and all(isinstance(item, dict) for item in parsed):
            events.extend(parsed)
        else:
            raise IntegrationError(
                "Expected JSON object payload in SSE event",
                kind="malformed_response",
            )

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)
    _flush()
    return events


def _merge_headers(
    base: Mapping[str, str],
    *layers: Optional[Mapping[str, str]],
) -> Dict[str, str]:
    """Merge HTTP headers case-insensitively so later layers override earlier ones."""
    merged: Dict[str, str] = {}
    key_by_lower: Dict[str, str] = {}
    for layer in (base,) + layers:
        if not layer:
            continue
        for key, value in layer.items():
            lowered = str(key).lower()
            prev = key_by_lower.get(lowered)
            if prev is not None and prev != key:
                merged.pop(prev, None)
            merged[str(key)] = str(value)
            key_by_lower[lowered] = str(key)
    return merged


class JsonHttpClient:
    """HTTPS-only JSON client with a timeout, bounded retries, and no redirects (a 3xx is refused).

    Supports GET (`get`, `get_page`, `get_status`) and read-only JSON POST
    queries (`post_json`, `post_raw`) for GraphQL, SQL API, and MCP Streamable
    HTTP endpoints.
    """

    def __init__(
        self,
        api_root: str,
        headers: Mapping[str, str],
        *,
        auth: Optional[Any] = None,
        timeout: int = 30,
        max_attempts: int = 3,
        sleep=time.sleep,
    ) -> None:
        self.api_root = api_root.rstrip("/")
        self._headers = dict(headers)
        self._auth = auth
        self.timeout = timeout
        self.max_attempts = max(1, max_attempts)
        self._sleep = sleep

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        return self.get_page(path, params)[0]

    def get_page(self, path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[Any, Any]:
        """Like `get`, but also returns the response headers (for Link pagination).

        `path` may be an absolute URL under this client's own API root, which is how
        a Link rel="next" target is followed. Any other host is refused.
        """
        _status, body, headers = self._fetch(path, params, ())
        try:
            return json.loads(body.decode("utf-8")), headers
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrationError(
                "Response was not valid JSON: %s" % redact(str(exc)), kind="malformed_response"
            ) from exc

    def get_status(self, path: str, params: Optional[Dict[str, Any]] = None) -> int:
        """Returns the HTTP status for an endpoint whose answer is the status itself.

        Some read-only endpoints (GitHub's "are vulnerability alerts enabled"
        check is the first) answer 204 with no body when a setting is on and 404
        when it is off. `get` cannot express that: it parses a JSON body, and it
        reports a 404 as a failure. This returns the 2xx status that came back
        (204 has no body to parse) and returns 404 instead of raising it.

        Only 404 is reclassified, and only here. Rejected credentials (401, 403),
        throttling and server errors, non-HTTPS refusal, and network failures are
        handled exactly as `get` handles them, so a permission problem can never
        read as "the setting is off".
        """
        status, _body, _headers = self._fetch(path, params, (404,))
        return status

    def post_raw(
        self,
        path: str,
        body: Any,
        *,
        params: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        allow_statuses: Tuple[int, ...] = (),
    ) -> Tuple[int, bytes, Any]:
        """Send an HTTPS JSON POST request and return `(status, raw_bytes, headers)`."""
        if isinstance(body, (bytes, bytearray)):
            payload_bytes = bytes(body)
        else:
            payload_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
        post_headers = _merge_headers({"Content-Type": "application/json"}, extra_headers)
        return self._request(
            "POST",
            path,
            params=params,
            data=payload_bytes,
            extra_headers=post_headers,
            answer_statuses=allow_statuses,
        )

    def post_json(
        self,
        path: str,
        body: Any,
        *,
        params: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        allow_statuses: Tuple[int, ...] = (),
    ) -> Tuple[Any, Any]:
        """Send an HTTPS JSON POST query (GraphQL, SQL API, MCP RPC) and return `(parsed, headers)`.

        Returns `(None, headers)` when the upstream replies with an empty `202`
        or `204` body or a status listed in `allow_statuses`. Automatically
        parses `text/event-stream` SSE responses via `parse_sse_json_events`.
        """
        status, raw, headers = self.post_raw(
            path,
            body,
            params=params,
            extra_headers=extra_headers,
            allow_statuses=allow_statuses,
        )
        if status in allow_statuses or (status in (202, 204) and not raw.strip()):
            return None, headers
        content_type = (_header(headers, "content-type") or "").split(";", 1)[0].strip().lower()
        if content_type == "text/event-stream":
            events = parse_sse_json_events(raw)
            if not events:
                raise IntegrationError(
                    "Provider returned an empty text/event-stream response",
                    kind="malformed_response",
                )
            return (events[0] if len(events) == 1 else events), headers
        try:
            return json.loads(raw.decode("utf-8")), headers
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrationError(
                "Response was not valid JSON: %s" % redact(str(exc)), kind="malformed_response"
            ) from exc

    def _fetch(self, path: str, params: Optional[Dict[str, Any]], answer_statuses: Tuple[int, ...]) -> Tuple[int, bytes, Any]:
        return self._request("GET", path, params=params, answer_statuses=answer_statuses)

    def _build_url(self, path: str, params: Optional[Dict[str, Any]]) -> str:
        if path.lower().startswith("https://"):
            if not (
                path == self.api_root
                or path.startswith(self.api_root + "/")
                or path.startswith(self.api_root + "?")
            ):
                raise IntegrationError("Refusing a request outside the provider API root", kind="insecure_transport")
            url = path
        elif not path:
            url = self.api_root
        else:
            url = "%s%s" % (self.api_root, path if path.startswith("/") else "/" + path)
        if params and "?" not in url:
            url = "%s?%s" % (url, urllib.parse.urlencode(params))
        if not url.lower().startswith("https://"):
            raise IntegrationError("Refusing a non-HTTPS request", kind="insecure_transport")
        return url

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[bytes] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        answer_statuses: Tuple[int, ...] = (),
    ) -> Tuple[int, bytes, Any]:
        url = self._build_url(path, params)
        auth_headers = self._auth.headers() if self._auth is not None else None
        req_headers = _merge_headers(self._headers, auth_headers, extra_headers)

        last_error: Optional[IntegrationError] = None
        rate_limit_retried = False
        attempt = 0
        while attempt < self.max_attempts:
            attempt += 1
            try:
                request = urllib.request.Request(url, data=data, headers=req_headers, method=method)
                with open_url(request, self.timeout) as response:
                    body = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise IntegrationError("The provider response was larger than expected", kind="response_too_large")
                    return int(getattr(response, "status", 200)), body, getattr(response, "headers", None)
            except urllib.error.HTTPError as exc:
                if exc.code in answer_statuses:
                    return exc.code, b"", getattr(exc, "headers", None)
                if exc.code in (403, 429) and self._is_rate_limited(exc):
                    wait = self._retry_after(exc)
                    if wait is not None and wait <= MAX_RETRY_AFTER_SECONDS and not rate_limit_retried:
                        rate_limit_retried = True
                        self._sleep(wait)
                        attempt -= 1  # the one honored wait does not use up a retry
                        continue
                    raise RateLimitError(
                        "Provider rate limit reached (HTTP %d); this is not a credential problem. Retry later." % exc.code,
                        status=exc.code,
                    ) from exc
                if exc.code in (401, 403):
                    raise CredentialError(
                        "Provider rejected the credential with HTTP %d. Check the token and its scopes." % exc.code
                    ) from exc
                last_error = IntegrationError(
                    "Provider returned HTTP %d" % exc.code, kind="http_error", status=exc.code
                )
                if exc.code not in RETRYABLE_STATUS:
                    raise last_error from exc
            except urllib.error.URLError as exc:
                last_error = IntegrationError(
                    "Could not reach the provider: %s" % redact(str(exc.reason)), kind="network_error"
                )
            except TimeoutError:
                last_error = IntegrationError("Provider request timed out", kind="timeout")

            if attempt < self.max_attempts:
                self._sleep(min(2 ** attempt, 8))

        raise last_error or IntegrationError("Provider request failed", kind="unknown_error")

    @staticmethod
    def _retry_after(exc: urllib.error.HTTPError) -> Optional[int]:
        value = _header(exc.headers, "retry-after")
        try:
            return max(0, int(value)) if value is not None else None
        except ValueError:
            return None

    @staticmethod
    def _is_rate_limited(exc: urllib.error.HTTPError) -> bool:
        if _header(exc.headers, "retry-after") is not None:
            return True
        return (_header(exc.headers, "x-ratelimit-remaining") or "").strip() == "0"
