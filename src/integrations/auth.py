"""Credential resolution and auth header construction for provider connectors.

Standard library only. Secrets are never stored in config files or in this
repository. Configuration names an environment variable or supplies a decrypted
per-org secret via `src.integrations.registry.build_client`.
"""

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, Mapping, Optional, Tuple

from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError


def read_secret(env_var: str, provider: str) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        raise ProviderNotConfiguredError(
            "%s is not configured. Set the %s environment variable." % (provider, env_var)
        )
    return value


def _resolve_secret(env_var: Optional[str], provider: str, direct_value: Optional[str] = None) -> str:
    if direct_value is not None:
        cleaned = str(direct_value).strip()
        if not cleaned:
            raise ProviderNotConfiguredError("%s credential value is empty." % provider)
        return cleaned
    if not env_var:
        raise ProviderNotConfiguredError("%s has no credential source configured." % provider)
    return read_secret(env_var, provider)


def _reject_header_injection(value: str, label: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise CredentialError("%s contains invalid control characters." % label)
    return value


def parse_paired_secret(
    raw_secret: str,
    first_name: str,
    second_name: str,
    *,
    provider: str = "Provider",
) -> Tuple[str, str]:
    """Split a dual-key credential stored in a single encrypted secret field.

    Accepts either two non-empty lines (`first\\nsecond`) or a single
    colon-separated pair (`first:second`). Raises a bounded configuration or
    credential error when either component is missing or malformed.
    """
    if raw_secret is None:
        raise ProviderNotConfiguredError(
            "%s requires %s and %s separated by ':' or a newline." % (provider, first_name, second_name)
        )
    text = str(raw_secret).strip()
    if not text:
        raise ProviderNotConfiguredError(
            "%s requires %s and %s separated by ':' or a newline." % (provider, first_name, second_name)
        )
    if "\x00" in text:
        raise CredentialError("%s credential contains invalid control characters." % provider)

    if "\n" in text or "\r" in text:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) != 2:
            raise CredentialError(
                "%s requires exactly two lines (%s and %s)." % (provider, first_name, second_name)
            )
        first, second = lines[0], lines[1]
    elif ":" in text:
        first, second = [part.strip() for part in text.split(":", 1)]
    else:
        raise CredentialError(
            "%s requires both %s and %s separated by ':' or a newline." % (provider, first_name, second_name)
        )

    if not first or not second:
        raise CredentialError(
            "%s requires non-empty %s and %s values." % (provider, first_name, second_name)
        )
    _reject_header_injection(first, "%s %s" % (provider, first_name))
    _reject_header_injection(second, "%s %s" % (provider, second_name))
    return first, second


class BearerTokenAuth:
    """Static bearer token, either read from an environment variable or
    supplied directly (the per-org credential path - see
    src.integrations.registry.build_client)."""

    kind = "bearer_token"

    def __init__(self, env_var: Optional[str], provider: str, direct_value: Optional[str] = None) -> None:
        self.env_var = env_var
        self.provider = provider
        self.direct_value = direct_value

    def headers(self) -> Dict[str, str]:
        if self.direct_value:
            token = _reject_header_injection(str(self.direct_value).strip(), self.provider)
            return {"Authorization": "Bearer %s" % token}
        if not self.env_var:
            raise ProviderNotConfiguredError("%s has no credential source configured." % self.provider)
        token = _reject_header_injection(read_secret(self.env_var, self.provider), self.provider)
        return {"Authorization": "Bearer %s" % token}


class ApiKeyHeaderAuth:
    """API key sent in a named HTTP header with an optional prefix (e.g. `token `, `ApiToken `)."""

    kind = "api_key_header"

    def __init__(
        self,
        header_name: str,
        env_var: Optional[str],
        provider: str,
        direct_value: Optional[str] = None,
        *,
        prefix: str = "",
    ) -> None:
        clean_header = _reject_header_injection(str(header_name or "").strip(), "header_name")
        if not clean_header:
            raise IntegrationError("API key header_name must be non-empty", kind="invalid_config")
        self.header_name = clean_header
        self.env_var = env_var
        self.provider = provider
        self.direct_value = direct_value
        self.prefix = str(prefix or "")

    def headers(self) -> Dict[str, str]:
        secret = _reject_header_injection(
            _resolve_secret(self.env_var, self.provider, self.direct_value),
            self.provider,
        )
        return {self.header_name: "%s%s" % (self.prefix, secret)}


class BasicTokenAuth:
    """HTTPS-only HTTP Basic authentication (`base64(username:secret)`)."""

    kind = "basic_token"

    def __init__(
        self,
        username: str,
        env_var: Optional[str],
        provider: str,
        direct_value: Optional[str] = None,
    ) -> None:
        clean_user = str(username or "").strip()
        if not clean_user:
            raise ProviderNotConfiguredError("%s requires a username or account email." % provider)
        _reject_header_injection(clean_user, "%s username" % provider)
        if ":" in clean_user:
            raise CredentialError("%s username must not contain ':'." % provider)
        self.username = clean_user
        self.env_var = env_var
        self.provider = provider
        self.direct_value = direct_value

    def headers(self) -> Dict[str, str]:
        secret = _reject_header_injection(
            _resolve_secret(self.env_var, self.provider, self.direct_value),
            self.provider,
        )
        encoded = base64.b64encode(("%s:%s" % (self.username, secret)).encode("utf-8")).decode("ascii")
        return {"Authorization": "Basic %s" % encoded}


class OAuth2ClientCredentialsAuth:
    """Stdlib OAuth 2.0 client_credentials grant with in-memory token caching.

    All token requests execute through `src.integrations.http.open_url` so
    redirects are refused and unit tests can mock one transport seam.
    """

    kind = "oauth2_client_credentials"

    def __init__(
        self,
        token_url: str,
        client_id: str,
        env_var: Optional[str],
        provider: str,
        direct_value: Optional[str] = None,
        *,
        scope: Optional[str] = None,
        audience: Optional[str] = None,
        form_encoded: bool = True,
        use_basic_auth: bool = False,
        extra_params: Optional[Mapping[str, str]] = None,
        timeout: int = 30,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        clean_url = http_module.validate_public_https_url(token_url, label="%s token URL" % provider)
        clean_client_id = str(client_id or "").strip()
        if not clean_client_id:
            raise ProviderNotConfiguredError("%s requires a client_id." % provider)
        _reject_header_injection(clean_client_id, "%s client_id" % provider)

        self.token_url = clean_url
        self.client_id = clean_client_id
        self.env_var = env_var
        self.provider = provider
        self.direct_value = direct_value
        self.scope = str(scope).strip() if scope else None
        self.audience = str(audience).strip() if audience else None
        self.form_encoded = bool(form_encoded)
        self.use_basic_auth = bool(use_basic_auth)
        self.extra_params = dict(extra_params or {})
        self.timeout = int(timeout)
        self._clock = clock
        self._lock = threading.Lock()
        self._cached_token: Optional[str] = None
        self._expires_at: float = 0.0

    def invalidate(self) -> None:
        with self._lock:
            self._cached_token = None
            self._expires_at = 0.0

    def _scrub(self, text: str, secret: str) -> str:
        cleaned = str(text or "")
        for variant in (secret, urllib.parse.quote(secret, safe="")):
            if variant:
                cleaned = cleaned.replace(variant, "[redacted]")
        return http_module.redact(cleaned)

    def token(self) -> str:
        now = self._clock()
        with self._lock:
            if self._cached_token and now < self._expires_at:
                return self._cached_token

        secret = _reject_header_injection(
            _resolve_secret(self.env_var, self.provider, self.direct_value),
            self.provider,
        )
        payload: Dict[str, str] = {"grant_type": "client_credentials"}
        if not self.use_basic_auth:
            payload["client_id"] = self.client_id
            payload["client_secret"] = secret
        if self.scope:
            payload["scope"] = self.scope
        if self.audience:
            payload["audience"] = self.audience
        for key, value in self.extra_params.items():
            payload[str(key)] = str(value)

        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/2.0",
        }
        if self.use_basic_auth:
            encoded_basic = base64.b64encode(
                ("%s:%s" % (self.client_id, secret)).encode("utf-8")
            ).decode("ascii")
            headers["Authorization"] = "Basic %s" % encoded_basic

        if self.form_encoded:
            body_bytes = urllib.parse.urlencode(payload).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(self.token_url, data=body_bytes, headers=headers, method="POST")
        try:
            with http_module.open_url(request, self.timeout) as response:
                raw = response.read(http_module.MAX_RESPONSE_BYTES + 1)
                if len(raw) > http_module.MAX_RESPONSE_BYTES:
                    raise IntegrationError(
                        "%s OAuth2 token response exceeded size limit" % self.provider,
                        kind="response_too_large",
                    )
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403):
                raise CredentialError(
                    "%s OAuth2 token request rejected (HTTP %d). Check client_id, secret, and scopes."
                    % (self.provider, exc.code)
                ) from exc
            raise IntegrationError(
                "%s OAuth2 token endpoint returned HTTP %d" % (self.provider, exc.code),
                kind="http_error",
                status=exc.code,
            ) from exc
        except urllib.error.URLError as exc:
            raise IntegrationError(
                "Could not reach %s OAuth2 token endpoint: %s" % (self.provider, self._scrub(str(exc.reason), secret)),
                kind="network_error",
            ) from exc
        except TimeoutError as exc:
            raise IntegrationError(
                "%s OAuth2 token request timed out" % self.provider,
                kind="timeout",
            ) from exc

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrationError(
                "%s OAuth2 token response was not valid JSON" % self.provider,
                kind="malformed_response",
            ) from exc

        if not isinstance(parsed, dict) or not isinstance(parsed.get("access_token"), str) or not parsed["access_token"].strip():
            raise IntegrationError(
                "%s OAuth2 token response omitted access_token" % self.provider,
                kind="malformed_response",
            )

        access_token = _reject_header_injection(parsed["access_token"].strip(), "%s access_token" % self.provider)
        raw_expires = parsed.get("expires_in", 3600)
        try:
            expires_in = max(60, int(raw_expires))
        except (TypeError, ValueError):
            expires_in = 3600

        with self._lock:
            self._cached_token = access_token
            self._expires_at = self._clock() + max(0, expires_in - 60)
        return access_token

    def headers(self) -> Dict[str, str]:
        return {"Authorization": "Bearer %s" % self.token()}
