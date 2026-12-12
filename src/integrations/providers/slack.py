"""Slack Web API connector.

Written against the Slack Web API documentation:
https://api.slack.com/web

Read-only evidence endpoints:
  GET https://slack.com/api/auth.test
  GET https://slack.com/api/users.list

Explicit outbound alerting endpoint (optional chat:write scope):
  POST https://slack.com/api/chat.postMessage

Authentication uses an HTTPS-only bot Bearer token (`xoxb-...`). Slack wraps
responses in an `{ok, error, ...}` JSON envelope; `ok: false` is always treated
as a visible failure even on HTTP 200.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import (
    JsonHttpClient,
    MAX_RESPONSE_BYTES,
    RateLimitError,
    open_url,
    redact,
)

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_SLACK_BOT_TOKEN"
OPTIONAL_WRITE_SCOPES = ("chat:write",)
MAX_PAGES = 50

_CREDENTIAL_ERRORS = {
    "invalid_auth",
    "not_authed",
    "token_revoked",
    "token_expired",
    "account_inactive",
    "missing_scope",
    "not_allowed_token_type",
    "ekm_access_denied",
}
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+\S+")
_SLACK_TOKEN_PATTERN = re.compile(r"\bxox[abpr]-[A-Za-z0-9-]+\b")
_AUTH_HEADER_PATTERN = re.compile(r"(?i)(authorization\s*:\s*)[^\r\n]+")

SLACK_SPEC = ProviderSpec(
    id="slack",
    name="Slack",
    vendor="Slack Technologies",
    docs_url="https://api.slack.com/web",
    auth="bearer_token",
    api_root="https://slack.com/api",
    required_scopes=["team:read", "users:read"],
    capabilities=[
        "workspace authentication verification",
        "member two-factor authentication inventory",
        "compliance drift alerting",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["channel_id"],
)

# Alias matching sibling provider modules (`github.SPEC`, `cloudflare.SPEC`).
SPEC = SLACK_SPEC


def _redact_slack_error(text: str, secret: Optional[str] = None) -> str:
    cleaned = str(text or "")
    if secret:
        for variant in (secret, secret.strip(), urllib.parse.quote(secret, safe="")):
            if variant:
                cleaned = cleaned.replace(variant, "[redacted]")
    cleaned = _SLACK_TOKEN_PATTERN.sub("[redacted]", cleaned)
    cleaned = _BEARER_PATTERN.sub("Bearer [redacted]", cleaned)
    cleaned = _AUTH_HEADER_PATTERN.sub(r"\1[redacted]", cleaned)
    return redact(cleaned)


class SlackClient:
    """HTTPS-only Slack Web API client with Bearer token auth and secret redaction."""

    def __init__(
        self,
        channel_id: str = "",
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        api_root: str = SLACK_SPEC.api_root,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        normalized_root = str(api_root or SLACK_SPEC.api_root).strip().rstrip("/")
        if not normalized_root.lower().startswith("https://"):
            raise IntegrationError("Slack api_root must use HTTPS.", kind="insecure_transport")
        self.api_root = normalized_root
        self.channel_id = str(channel_id or "").strip()
        self.timeout = int(timeout)

        auth = BearerTokenAuth(
            None if (token_value is not None and str(token_value).strip()) else token_env_var,
            SLACK_SPEC.name,
            direct_value=str(token_value).strip() if token_value is not None and str(token_value).strip() else None,
        )
        auth_headers = auth.headers()
        raw_auth = auth_headers.get("Authorization", "")
        self._secret_value = raw_auth.split(" ", 1)[1].strip() if " " in raw_auth else ""
        self._headers = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/1.0",
        }
        self._headers.update(auth_headers)
        self._http = http or JsonHttpClient(self.api_root, self._headers, timeout=self.timeout)

    def _safe_message(self, text: str) -> str:
        return _redact_slack_error(text, self._secret_value)

    def _unwrap(self, payload: Any, endpoint: str) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise IntegrationError(
                "Expected a Slack response object from %s." % endpoint,
                kind="malformed_response",
            )
        if not payload.get("ok", False):
            err_code = str(payload.get("error") or "unspecified").strip()
            safe_code = self._safe_message(err_code)
            if err_code in _CREDENTIAL_ERRORS:
                raise CredentialError(
                    "Slack rejected the credential on %s (%s). Check the bot token and scopes."
                    % (endpoint, safe_code)
                )
            if err_code == "ratelimited":
                raise RateLimitError("Slack rate limit reached on %s. Retry later." % endpoint, status=429)
            raise IntegrationError(
                "Slack reported an error on %s: %s" % (endpoint, safe_code),
                kind="provider_error",
            )
        return payload

    def probe_auth(self) -> Dict[str, Any]:
        """Verify bot token identity via GET /auth.test."""
        try:
            payload = self._http.get("/auth.test")
        except IntegrationError as exc:
            raise type(exc)(self._safe_message(str(exc)), **self._error_kwargs(exc)) from exc
        return self._unwrap(payload, "/auth.test")

    def list_workspace_members(self, limit: int = 200) -> List[Dict[str, Any]]:
        """Paginate GET /users.list across the entire workspace.

        Refuses to return a partial list if pagination exceeds MAX_PAGES.
        """
        bounded_limit = max(1, min(int(limit), 1000))
        members: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = {"limit": bounded_limit}
            if cursor:
                params["cursor"] = cursor
            try:
                raw_payload = self._http.get("/users.list", params)
            except IntegrationError as exc:
                raise type(exc)(self._safe_message(str(exc)), **self._error_kwargs(exc)) from exc
            payload = self._unwrap(raw_payload, "/users.list")
            page_members = payload.get("members")
            if not isinstance(page_members, list):
                raise IntegrationError("Expected a members list from Slack users.list.", kind="malformed_response")
            members.extend(page_members)
            metadata = payload.get("response_metadata")
            next_cursor = str(metadata.get("next_cursor") or "").strip() if isinstance(metadata, dict) else ""
            if not next_cursor:
                return members
            cursor = next_cursor
        raise IntegrationError(
            "Slack users.list exceeded %d pages; refusing to evaluate a partial member directory." % MAX_PAGES,
            kind="pagination_limit",
        )

    def post_message(
        self,
        channel_id: str,
        text: str,
        blocks: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Post an outbound alert message via POST /chat.postMessage."""
        target_channel = str(channel_id or self.channel_id or "").strip()
        if not target_channel:
            raise IntegrationError("Slack channel_id must not be empty.", kind="validation_error")
        clean_text = str(text or "").strip()
        if not clean_text:
            raise IntegrationError("Slack message text must not be empty.", kind="validation_error")

        body: Dict[str, Any] = {
            "channel": target_channel,
            "text": clean_text,
        }
        if blocks:
            body["blocks"] = list(blocks)

        raw_payload = self._post_json("/chat.postMessage", body)
        payload = self._unwrap(raw_payload, "/chat.postMessage")
        return {
            "ok": True,
            "channel": str(payload.get("channel") or target_channel),
            "ts": str(payload.get("ts") or ""),
            "is_demo": False,
        }

    def _post_json(self, path: str, body: Mapping[str, Any]) -> Any:
        url = "%s%s" % (self.api_root, path if path.startswith("/") else "/" + path)
        if not url.lower().startswith("https://"):
            raise IntegrationError("Refusing a non-HTTPS Slack request.", kind="insecure_transport")
        encoded_body = json.dumps(body).encode("utf-8")
        headers = dict(self._headers)
        headers["Content-Type"] = "application/json; charset=utf-8"
        request = urllib.request.Request(url, data=encoded_body, headers=headers, method="POST")
        try:
            with open_url(request, self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise IntegrationError("Slack response exceeded maximum size.", kind="response_too_large")
        except urllib.error.HTTPError as exc:
            try:
                if exc.code in (401, 403):
                    raise CredentialError(
                        "Slack rejected the credential with HTTP %d. Check the bot token and scopes." % exc.code
                    ) from exc
                if exc.code == 429:
                    raise RateLimitError("Slack rate limit reached (HTTP 429). Retry later.", status=429) from exc
                raise IntegrationError(
                    "Slack returned HTTP %d" % exc.code,
                    kind="http_error",
                    status=exc.code,
                ) from exc
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            raise IntegrationError(
                "Could not reach Slack: %s" % self._safe_message(str(exc.reason)),
                kind="network_error",
            ) from exc
        except TimeoutError as exc:
            raise IntegrationError("Slack request timed out.", kind="timeout") from exc

        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrationError(
                "Slack response was not valid JSON: %s" % self._safe_message(str(exc)),
                kind="malformed_response",
            ) from exc

    @staticmethod
    def _error_kwargs(exc: IntegrationError) -> Dict[str, Any]:
        if isinstance(exc, CredentialError):
            return {}
        if isinstance(exc, RateLimitError):
            return {"status": exc.status}
        return {"kind": exc.kind, "status": exc.status}


class DemoSlackClient:
    """Deterministic Slack fixtures for demo runs. Never used as live proof."""

    channel_id = "C0VESTRADEMO"
    team = "Vestra Demo Workspace"
    team_id = "T0VESTRADEMO"

    def probe_auth(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "team": self.team,
            "team_id": self.team_id,
            "user": "vestra-bot",
            "user_id": "U0BOTDEMO",
            "url": "https://vestra-demo.slack.com/",
        }

    def list_workspace_members(self, limit: int = 200) -> List[Dict[str, Any]]:
        return [
            {
                "id": "U01PRIYA",
                "name": "priya.nair",
                "real_name": "Priya Nair",
                "deleted": False,
                "is_bot": False,
                "is_app_user": False,
                "is_admin": True,
                "has_2fa": True,
                "profile": {"email": "priya.nair@example.test", "real_name": "Priya Nair"},
            },
            {
                "id": "U02MARCUS",
                "name": "marcus.vance",
                "real_name": "Marcus Vance",
                "deleted": False,
                "is_bot": False,
                "is_app_user": False,
                "is_admin": False,
                "has_2fa": True,
                "profile": {"email": "marcus.vance@example.test", "real_name": "Marcus Vance"},
            },
            {
                "id": "U03ELENA",
                "name": "elena.rostova",
                "real_name": "Elena Rostova",
                "deleted": False,
                "is_bot": False,
                "is_app_user": False,
                "is_admin": False,
                "has_2fa": True,
                "profile": {"email": "elena.rostova@example.test", "real_name": "Elena Rostova"},
            },
            {
                "id": "U04ALEX",
                "name": "alex.mercer",
                "real_name": "Alex Mercer",
                "deleted": False,
                "is_bot": False,
                "is_app_user": False,
                "is_admin": False,
                "has_2fa": False,
                "profile": {"email": "alex.mercer@example.test", "real_name": "Alex Mercer"},
            },
            {
                "id": "U05BOT",
                "name": "deploy-bot",
                "real_name": "Deploy Bot",
                "deleted": False,
                "is_bot": True,
                "is_app_user": False,
                "is_admin": False,
                "has_2fa": False,
                "profile": {"real_name": "Deploy Bot"},
            },
            {
                "id": "U06FORMER",
                "name": "former.member",
                "real_name": "Former Member",
                "deleted": True,
                "is_bot": False,
                "is_app_user": False,
                "is_admin": False,
                "has_2fa": False,
                "profile": {"email": "former.member@example.test", "real_name": "Former Member"},
            },
            {
                "id": "USLACKBOT",
                "name": "slackbot",
                "real_name": "Slackbot",
                "deleted": False,
                "is_bot": False,
                "is_app_user": False,
                "is_admin": False,
                "profile": {"real_name": "Slackbot"},
            },
        ]

    def post_message(
        self,
        channel_id: str,
        text: str,
        blocks: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        target_channel = str(channel_id or self.channel_id).strip()
        clean_text = str(text or "").strip()
        if not target_channel:
            raise IntegrationError("Slack channel_id must not be empty.", kind="validation_error")
        if not clean_text:
            raise IntegrationError("Slack message text must not be empty.", kind="validation_error")
        return {
            "ok": True,
            "channel": target_channel,
            "ts": "1700000000.000100",
            "text": clean_text,
            "blocks": list(blocks or []),
            "is_demo": True,
        }


def build_slack_client(config: Mapping[str, Any], secret_value: Optional[str] = None) -> SlackClient:
    """Build a live SlackClient from either a provider settings dict or full app config."""
    settings: Mapping[str, Any] = config
    if isinstance(config.get("slack"), Mapping) and not config.get("channel_id") and not config.get("default_channel"):
        settings = config["slack"]

    channel_id = str(settings.get("channel_id") or settings.get("default_channel") or "").strip()
    if not channel_id:
        raise ProviderNotConfiguredError("Slack requires a configured channel_id.")

    token = secret_value if secret_value is not None else settings.get("_secret_value")
    if token is not None and str(token).strip():
        return SlackClient(channel_id=channel_id, token_value=str(token).strip())
    token_env_var = str(settings.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return SlackClient(channel_id=channel_id, token_env_var=token_env_var)
