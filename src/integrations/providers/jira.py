"""Jira Cloud REST API v3 connector.

Written against the Jira Cloud REST API v3 documentation:
https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/

Read-only evidence endpoints:
  GET /rest/api/3/project/{project_key}
  GET /rest/api/3/search/jql (fallback: GET /rest/api/3/search)

Explicit outbound remediation endpoint (invoked only by user action):
  POST /rest/api/3/issue

Authentication uses HTTPS-only HTTP Basic authentication (`email:api_token`).
Read-only scopes declared on JIRA_SPEC cover evidence collection only; outbound
ticket creation uses the same configured API token when explicitly invoked.
"""

import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional

from src.integrations.auth import read_secret
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import (
    JsonHttpClient,
    MAX_RESPONSE_BYTES,
    RateLimitError,
    open_url,
    redact,
)

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_JIRA_API_TOKEN"
OPTIONAL_WRITE_SCOPES = ("write:jira-work",)
_PROJECT_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_BASIC_HEADER_PATTERN = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]+")
_AUTH_HEADER_PATTERN = re.compile(r"(?i)(authorization\s*:\s*)[^\r\n]+")

JIRA_SPEC = ProviderSpec(
    id="jira",
    name="Jira",
    vendor="Atlassian",
    docs_url="https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/",
    auth="basic_token",
    api_root="https://api.atlassian.com",
    required_scopes=["read:jira-work", "read:jira-user"],
    capabilities=[
        "project metadata",
        "change management issue tracking",
        "remediation issue creation",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["site_url", "email", "project_key"],
)

# Alias matching sibling provider modules (`github.SPEC`, `cloudflare.SPEC`).
SPEC = JIRA_SPEC


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def _normalize_site_url(raw_url: str) -> str:
    text = str(raw_url or "").strip().rstrip("/")
    if not text:
        raise ProviderNotConfiguredError("Jira requires a configured site_url.")
    if not text.lower().startswith("https://"):
        raise IntegrationError("Jira site_url must use HTTPS.", kind="insecure_transport")
    parts = urllib.parse.urlsplit(text)
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise IntegrationError(
            "Jira site_url must be an HTTPS base URL without embedded credentials or query strings.",
            kind="credential_error",
        )
    if any(ch.isspace() for ch in text):
        raise IntegrationError("Jira site_url must not contain whitespace.", kind="credential_error")
    path = parts.path.rstrip("/")
    netloc = parts.hostname if parts.port is None else "%s:%d" % (parts.hostname, parts.port)
    return "https://%s%s" % (netloc, path)


def _validate_project_key(project_key: str) -> str:
    cleaned = str(project_key or "").strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Jira requires a configured project_key.")
    if not _PROJECT_KEY_PATTERN.match(cleaned):
        raise IntegrationError(
            "Jira project_key contains unsupported characters.",
            kind="credential_error",
        )
    return cleaned


def _redact_jira_error(text: str, secret: Optional[str] = None, encoded_auth: Optional[str] = None) -> str:
    cleaned = str(text or "")
    for sensitive in (secret, encoded_auth):
        if not sensitive:
            continue
        for variant in (sensitive, sensitive.strip(), urllib.parse.quote(sensitive, safe="")):
            if variant:
                cleaned = cleaned.replace(variant, "[redacted]")
    cleaned = _BASIC_HEADER_PATTERN.sub("Basic [redacted]", cleaned)
    cleaned = _AUTH_HEADER_PATTERN.sub(r"\1[redacted]", cleaned)
    return redact(cleaned)


def _adf_document(text: str) -> Dict[str, Any]:
    lines = str(text or "").splitlines() or [""]
    return {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": line or " "}],
            }
            for line in lines
        ],
    }


class JiraClient:
    """HTTPS-only Jira Cloud REST API v3 client with Basic Auth and secret redaction."""

    def __init__(
        self,
        site_url: str,
        email: str,
        project_key: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.site_url = _normalize_site_url(site_url)
        self.email = str(email or "").strip()
        if not self.email:
            raise ProviderNotConfiguredError("Jira requires a configured email address.")
        self.project_key = _validate_project_key(project_key)
        self.timeout = int(timeout)

        raw_token = str(token_value).strip() if token_value is not None else ""
        if not raw_token:
            raw_token = read_secret(token_env_var, JIRA_SPEC.name)
        self._secret_value = raw_token
        encoded = base64.b64encode(("%s:%s" % (self.email, raw_token)).encode("utf-8")).decode("ascii")
        self._encoded_auth = encoded
        self._headers = {
            "Accept": "application/json",
            "Authorization": "Basic %s" % encoded,
            "User-Agent": "Vestra-Compliance/1.0",
        }
        self._http = http or JsonHttpClient(self.site_url, self._headers, timeout=self.timeout)

    def _safe_message(self, text: str) -> str:
        return _redact_jira_error(text, self._secret_value, self._encoded_auth)

    def probe_project(self) -> Dict[str, Any]:
        """Verify read access to the configured Jira project."""
        try:
            payload = self._http.get("/rest/api/3/project/%s" % _q(self.project_key))
        except IntegrationError as exc:
            raise type(exc)(self._safe_message(str(exc)), **self._error_kwargs(exc)) from exc
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a Jira project object.", kind="malformed_response")
        return payload

    def list_recent_change_issues(self, max_results: int = 50) -> List[Dict[str, Any]]:
        """Return recent change and release issues from the configured Jira project."""
        bounded_limit = max(1, min(int(max_results), 100))
        params = {
            "jql": 'project = "%s" ORDER BY updated DESC' % self.project_key,
            "maxResults": bounded_limit,
            "fields": "summary,status,assignee,issuetype,labels,created,updated,resolution",
        }
        try:
            payload = self._http.get("/rest/api/3/search/jql", params)
        except IntegrationError as exc:
            if exc.status == 404:
                try:
                    payload = self._http.get("/rest/api/3/search", params)
                except IntegrationError as fallback_exc:
                    raise type(fallback_exc)(
                        self._safe_message(str(fallback_exc)),
                        **self._error_kwargs(fallback_exc),
                    ) from fallback_exc
            else:
                raise type(exc)(self._safe_message(str(exc)), **self._error_kwargs(exc)) from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("issues"), list):
            raise IntegrationError("Expected a Jira search result with an issues list.", kind="malformed_response")
        return list(payload["issues"])

    def create_issue(
        self,
        summary: str,
        description: str,
        issue_type: str = "Task",
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Create a Jira remediation issue via POST /rest/api/3/issue."""
        clean_summary = str(summary or "").strip()[:255]
        if not clean_summary:
            raise IntegrationError("Jira issue summary must not be empty.", kind="validation_error")
        clean_type = str(issue_type or "Task").strip() or "Task"
        fields: Dict[str, Any] = {
            "project": {"key": self.project_key},
            "summary": clean_summary,
            "description": _adf_document(description),
            "issuetype": {"name": clean_type},
        }
        if labels:
            clean_labels = [str(label).strip() for label in labels if str(label).strip()]
            if clean_labels:
                fields["labels"] = clean_labels

        payload = self._post_json("/rest/api/3/issue", {"fields": fields})
        if not isinstance(payload, dict) or not payload.get("key"):
            raise IntegrationError("Jira did not return an issue key after creation.", kind="malformed_response")
        issue_key = str(payload["key"])
        issue_id = str(payload.get("id") or "")
        return {
            "key": issue_key,
            "id": issue_id,
            "url": "%s/browse/%s" % (self.site_url, _q(issue_key)),
            "is_demo": False,
        }

    def _post_json(self, path: str, body: Mapping[str, Any]) -> Any:
        url = "%s%s" % (self.site_url, path if path.startswith("/") else "/" + path)
        if not url.lower().startswith("https://"):
            raise IntegrationError("Refusing a non-HTTPS Jira request.", kind="insecure_transport")
        encoded_body = json.dumps(body).encode("utf-8")
        headers = dict(self._headers)
        headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=encoded_body, headers=headers, method="POST")
        try:
            with open_url(request, self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise IntegrationError("Jira response exceeded maximum size.", kind="response_too_large")
        except urllib.error.HTTPError as exc:
            try:
                if exc.code in (401, 403):
                    raise CredentialError(
                        "Jira rejected the credential with HTTP %d. Check the API token and permissions." % exc.code
                    ) from exc
                if exc.code == 429:
                    raise RateLimitError("Jira rate limit reached (HTTP 429). Retry later.", status=429) from exc
                detail = ""
                try:
                    err_body = exc.read(4096).decode("utf-8", errors="replace")
                    detail = self._safe_message(err_body)
                except Exception:
                    detail = ""
                msg = "Jira returned HTTP %d" % exc.code
                if detail:
                    msg = "%s: %s" % (msg, detail)
                raise IntegrationError(self._safe_message(msg), kind="http_error", status=exc.code) from exc
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            raise IntegrationError(
                "Could not reach Jira: %s" % self._safe_message(str(exc.reason)),
                kind="network_error",
            ) from exc
        except TimeoutError as exc:
            raise IntegrationError("Jira request timed out.", kind="timeout") from exc

        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrationError(
                "Jira response was not valid JSON: %s" % self._safe_message(str(exc)),
                kind="malformed_response",
            ) from exc

    @staticmethod
    def _error_kwargs(exc: IntegrationError) -> Dict[str, Any]:
        if isinstance(exc, CredentialError):
            return {}
        if isinstance(exc, RateLimitError):
            return {"status": exc.status}
        return {"kind": exc.kind, "status": exc.status}


class DemoJiraClient:
    """Deterministic Jira fixtures for demo runs. Never used as live proof."""

    site_url = "https://demo-vestra.atlassian.net"
    email = "compliance-bot@example.test"
    project_key = "CHG"

    def probe_project(self) -> Dict[str, Any]:
        return {
            "id": "10001",
            "key": self.project_key,
            "name": "Production Changes",
            "projectTypeKey": "software",
        }

    def list_recent_change_issues(self, max_results: int = 50) -> List[Dict[str, Any]]:
        issues = [
            {
                "id": "20001",
                "key": "CHG-101",
                "fields": {
                    "summary": "Rotate payment gateway TLS 1.3 certificate",
                    "status": {"name": "Approved", "statusCategory": {"key": "done"}},
                    "assignee": {"accountId": "acc-101", "displayName": "Priya Nair"},
                    "issuetype": {"name": "Change"},
                    "labels": ["production", "cab-approved"],
                    "updated": "2026-11-28T14:20:00Z",
                },
            },
            {
                "id": "20002",
                "key": "CHG-102",
                "fields": {
                    "summary": "Apply PostgreSQL 16 security patch",
                    "status": {"name": "Released", "statusCategory": {"key": "done"}},
                    "assignee": {"accountId": "acc-102", "displayName": "Marcus Vance"},
                    "issuetype": {"name": "Release"},
                    "labels": ["production", "change-approved"],
                    "updated": "2026-11-27T19:05:00Z",
                },
            },
            {
                "id": "20003",
                "key": "CHG-103",
                "fields": {
                    "summary": "Update edge WAF managed ruleset exclusions",
                    "status": {"name": "In Review", "statusCategory": {"key": "indeterminate"}},
                    "assignee": {"accountId": "acc-103", "displayName": "Elena Rostova"},
                    "issuetype": {"name": "Change"},
                    "labels": ["production", "peer-reviewed"],
                    "updated": "2026-11-26T11:45:00Z",
                },
            },
            {
                "id": "20004",
                "key": "CHG-104",
                "fields": {
                    "summary": "Hotfix webhook retry timeout configuration",
                    "status": {"name": "Open", "statusCategory": {"key": "new"}},
                    "assignee": {"accountId": "acc-102", "displayName": "Marcus Vance"},
                    "issuetype": {"name": "Change"},
                    "labels": ["production"],
                    "updated": "2026-11-25T08:15:00Z",
                },
            },
        ]
        return issues[: max(1, min(int(max_results), 100))]

    def create_issue(
        self,
        summary: str,
        description: str,
        issue_type: str = "Task",
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        clean_summary = str(summary or "").strip()[:255]
        if not clean_summary:
            raise IntegrationError("Jira issue summary must not be empty.", kind="validation_error")
        issue_key = "%s-999" % self.project_key
        return {
            "key": issue_key,
            "id": "demo-issue-999",
            "url": "%s/browse/%s" % (self.site_url, issue_key),
            "summary": clean_summary,
            "description": str(description or ""),
            "issue_type": str(issue_type or "Task"),
            "labels": list(labels or []),
            "is_demo": True,
        }


def build_jira_client(config: Mapping[str, Any], secret_value: Optional[str] = None) -> JiraClient:
    """Build a live JiraClient from either a provider settings dict or full app config."""
    settings: Mapping[str, Any] = config
    if isinstance(config.get("jira"), Mapping) and not config.get("site_url") and not config.get("site_domain"):
        settings = config["jira"]

    site_url = str(settings.get("site_url") or "").strip()
    if not site_url:
        site_domain = str(settings.get("site_domain") or "").strip()
        if site_domain:
            site_url = site_domain if "://" in site_domain else "https://%s" % site_domain
    email = str(settings.get("email") or "").strip()
    project_key = str(settings.get("project_key") or "").strip()

    if not site_url or not email or not project_key:
        raise ProviderNotConfiguredError("Jira requires site_url, email, and project_key.")

    token = secret_value if secret_value is not None else settings.get("_secret_value")
    if token is not None and str(token).strip():
        return JiraClient(site_url, email, project_key, token_value=str(token).strip())
    token_env_var = str(settings.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return JiraClient(site_url, email, project_key, token_env_var=token_env_var)
