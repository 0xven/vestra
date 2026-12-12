"""Linear GraphQL API connector.

Written against the Linear GraphQL API documentation:
https://developers.linear.app/docs/graphql/working-with-the-graphql-api

Endpoints used, strictly read-only GraphQL queries over POST /graphql:
  - viewer + organization probe
  - issues filtered by team key (assignee, workflow state, labels)

Authentication uses `Authorization: <api_key>` via `ApiKeyHeaderAuth`.
Vestra never sends mutations and refuses redirects.
"""

import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, redact, validate_public_https_url

T = TypeVar("T")

API_ROOT = "https://api.linear.app"
USER_AGENT = "Vestra-Compliance/0.3"
DEFAULT_API_KEY_ENV_VAR = "NULLEXPERT_LINEAR_API_KEY"
MAX_PAGES = 20
DEFAULT_PAGE_SIZE = 50

_TEAM_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")

_PROBE_QUERY = """
query VestraLinearProbe {
  viewer {
    id
    name
    email
    active
  }
  organization {
    id
    name
    urlKey
  }
}
""".strip()

_TEAM_ISSUES_QUERY = """
query VestraLinearTeamIssues($teamKey: String!, $first: Int!, $after: String) {
  issues(
    filter: { team: { key: { eq: $teamKey } } }
    first: $first
    after: $after
    orderBy: updatedAt
  ) {
    nodes {
      id
      identifier
      title
      url
      createdAt
      updatedAt
      completedAt
      assignee {
        id
        name
        email
      }
      state {
        id
        name
        type
      }
      labels {
        nodes {
          id
          name
        }
      }
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
""".strip()

SPEC = ProviderSpec(
    id="linear",
    name="Linear",
    vendor="Linear Orbit, Inc.",
    docs_url="https://developers.linear.app/docs/graphql/working-with-the-graphql-api",
    auth="api_key_header",
    api_root=API_ROOT,
    required_scopes=["read"],
    capabilities=[
        "workspace and viewer verification",
        "team issue inventory",
        "change management workflow tracking",
    ],
    required_env=[DEFAULT_API_KEY_ENV_VAR],
    required_config=["team_key"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Change Management & Ticketing",
    "summary": (
        "Reads Linear workspace details and recent team change issues over GraphQL to verify "
        "assignee ownership and reviewed or completed workflow states."
    ),
    "setup_steps": [
        "Open Linear Settings > Account > Security & Access > Personal API keys.",
        "Create a read-only API key scoped to the workspace containing your engineering or change team.",
        "Note the target Linear team key prefix shown on issue identifiers (for example ENG or CHG).",
        "Enter the team key and API key below, then run Test connection in Vestra to verify GraphQL read access.",
    ],
    "config_fields": [
        {
            "name": "team_key",
            "label": "Team key",
            "placeholder": "ENG",
            "required": True,
            "help_text": "Linear team key prefix for change and release issues (for example ENG or CHG).",
        },
    ],
    "secret_fields": [
        {
            "name": "api_key",
            "label": "API key",
            "placeholder": "Paste Linear read-only API key",
            "help_text": "Write-only Linear API key with read access. Stored encrypted with pgcrypto and never returned after save.",
        },
    ],
}


def validate_team_key(team_key: str) -> str:
    """Validate a Linear team key identifier."""
    if not isinstance(team_key, str):
        raise IntegrationError("Linear team_key must be a string", kind="invalid_config")
    cleaned = team_key.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Linear requires a configured team_key.")
    if not _TEAM_KEY_RE.match(cleaned):
        raise IntegrationError(
            "Linear team_key must start with a letter and contain only letters, digits, underscores, or hyphens",
            kind="invalid_config",
        )
    return cleaned.upper()


def _is_auth_graphql_error(errors: List[Any]) -> bool:
    for err in errors:
        if not isinstance(err, dict):
            continue
        extensions = err.get("extensions") if isinstance(err.get("extensions"), dict) else {}
        code = str(extensions.get("code") or "").strip().upper()
        message = str(err.get("message") or "").strip().lower()
        if code in ("AUTHENTICATION_ERROR", "UNAUTHENTICATED", "FORBIDDEN"):
            return True
        if any(token in message for token in ("authentication", "unauthorized", "invalid api key", "forbidden")):
            return True
    return False


class LinearClient:
    """Strictly read-only HTTPS GraphQL client for Linear."""

    def __init__(
        self,
        team_key: str,
        api_key_env_var: str = DEFAULT_API_KEY_ENV_VAR,
        api_key_value: Optional[str] = None,
        *,
        api_root: str = API_ROOT,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.team_key = validate_team_key(team_key)
        self.api_root = validate_public_https_url(api_root, label="Linear API URL")
        self._cache = cache

        if http is not None and api_key_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "Authorization",
            None if api_key_value is not None else api_key_env_var,
            SPEC.name,
            direct_value=api_key_value,
            prefix="",
        )
        # Validate credential presence and header safety eagerly without making a network call.
        auth.headers()
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Optional[Any]) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], T]) -> T:
        if self._cache is not None and hasattr(self._cache, "get_or_fetch"):
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def graphql(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a strictly read-only Linear GraphQL query against POST /graphql."""
        stripped = str(query or "").lstrip()
        if stripped.lower().startswith("mutation"):
            raise IntegrationError("Linear connector only permits read-only GraphQL queries", kind="invalid_request")
        body: Dict[str, Any] = {"query": stripped}
        if variables:
            body["variables"] = dict(variables)
        payload, _headers = self._http.post_json("/graphql", body)
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a JSON object from Linear GraphQL API", kind="malformed_response")
        errors = payload.get("errors")
        if isinstance(errors, list) and errors:
            if _is_auth_graphql_error(errors):
                raise CredentialError("Linear rejected the API key or lacks required read permissions.")
            first = errors[0]
            detail = first.get("message") if isinstance(first, dict) else str(first)
            raise IntegrationError(
                "Linear GraphQL query failed: %s" % redact(str(detail or "unknown error")),
                kind="provider_error",
            )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise IntegrationError("Linear GraphQL response omitted a valid data object", kind="malformed_response")
        return data

    def probe_workspace(self) -> Dict[str, Any]:
        """Verify GraphQL access by querying viewer and organization metadata."""
        data = self.graphql(_PROBE_QUERY)
        viewer = data.get("viewer")
        organization = data.get("organization")
        if not isinstance(viewer, dict) or not isinstance(organization, dict):
            raise IntegrationError(
                "Linear probe response omitted viewer or organization metadata",
                kind="malformed_response",
            )
        return {"viewer": viewer, "organization": organization}

    def list_team_issues(self, max_issues: int = 100) -> List[Dict[str, Any]]:
        """Return recent issues for the configured Linear team."""
        bounded = max(1, min(int(max_issues), 500))

        def _load() -> List[Dict[str, Any]]:
            collected: List[Dict[str, Any]] = []
            cursor: Optional[str] = None
            seen_cursors = set()
            for _page in range(MAX_PAGES):
                remaining = bounded - len(collected)
                if remaining <= 0:
                    return collected
                page_size = min(DEFAULT_PAGE_SIZE, remaining)
                variables: Dict[str, Any] = {"teamKey": self.team_key, "first": page_size}
                if cursor:
                    variables["after"] = cursor
                data = self.graphql(_TEAM_ISSUES_QUERY, variables)
                issues_block = data.get("issues")
                if not isinstance(issues_block, dict):
                    raise IntegrationError("Linear GraphQL response omitted issues container", kind="malformed_response")
                nodes = issues_block.get("nodes")
                if not isinstance(nodes, list):
                    raise IntegrationError("Linear issues response omitted nodes list", kind="malformed_response")
                for node in nodes:
                    if not isinstance(node, dict):
                        raise IntegrationError("Linear issue entry must be an object", kind="malformed_response")
                    collected.append(node)
                if len(collected) >= bounded:
                    return collected[:bounded]
                page_info = issues_block.get("pageInfo") if isinstance(issues_block.get("pageInfo"), dict) else {}
                has_next = bool(page_info.get("hasNextPage"))
                end_cursor = page_info.get("endCursor")
                if not has_next or not end_cursor:
                    return collected
                if end_cursor in seen_cursors:
                    raise IntegrationError("Linear pagination returned a duplicate cursor", kind="malformed_response")
                seen_cursors.add(end_cursor)
                cursor = str(end_cursor)
            raise IntegrationError(
                "Linear issue list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("team_issues:%s:%d" % (self.team_key, bounded), _load)


class DemoClient:
    """Deterministic Linear fixtures for demo runs. Never used as live proof."""

    team_key = "ENG"

    def probe_workspace(self) -> Dict[str, Any]:
        return {
            "viewer": {
                "id": "lin-usr-demo-1",
                "name": "Vestra Compliance Bot",
                "email": "compliance-bot@example.test",
                "active": True,
            },
            "organization": {
                "id": "lin-org-demo-1",
                "name": "Vestra Demo Workspace",
                "urlKey": "vestra-demo",
            },
        }

    def list_team_issues(self, max_issues: int = 100) -> List[Dict[str, Any]]:
        issues = [
            {
                "id": "lin-iss-101",
                "identifier": "ENG-101",
                "title": "Enforce TLS 1.3 cipher policy on checkout gateway",
                "url": "https://linear.app/vestra-demo/issue/ENG-101",
                "createdAt": "2026-11-20T10:00:00Z",
                "updatedAt": "2026-11-22T15:30:00Z",
                "completedAt": "2026-11-22T15:30:00Z",
                "assignee": {"id": "usr-1", "name": "Priya Nair", "email": "priya.nair@example.test"},
                "state": {"id": "st-done", "name": "Done", "type": "completed"},
                "labels": {"nodes": [{"id": "lbl-1", "name": "change-approved"}]},
            },
            {
                "id": "lin-iss-102",
                "identifier": "ENG-102",
                "title": "Upgrade PostgreSQL read replica minor version",
                "url": "https://linear.app/vestra-demo/issue/ENG-102",
                "createdAt": "2026-11-21T09:15:00Z",
                "updatedAt": "2026-11-23T11:00:00Z",
                "completedAt": None,
                "assignee": {"id": "usr-2", "name": "Marcus Vance", "email": "marcus.vance@example.test"},
                "state": {"id": "st-review", "name": "In Review", "type": "started"},
                "labels": {"nodes": [{"id": "lbl-2", "name": "peer-reviewed"}]},
            },
            {
                "id": "lin-iss-103",
                "identifier": "ENG-103",
                "title": "Rotate webhook signing verification keys",
                "url": "https://linear.app/vestra-demo/issue/ENG-103",
                "createdAt": "2026-11-23T08:00:00Z",
                "updatedAt": "2026-11-24T17:45:00Z",
                "completedAt": "2026-11-24T17:45:00Z",
                "assignee": {"id": "usr-3", "name": "Elena Rostova", "email": "elena.rostova@example.test"},
                "state": {"id": "st-done", "name": "Approved", "type": "completed"},
                "labels": {"nodes": [{"id": "lbl-3", "name": "cab-approved"}]},
            },
            {
                "id": "lin-iss-104",
                "identifier": "ENG-104",
                "title": "Patch payment retry worker timeout in production",
                "url": "https://linear.app/vestra-demo/issue/ENG-104",
                "createdAt": "2026-11-25T13:10:00Z",
                "updatedAt": "2026-11-25T13:10:00Z",
                "completedAt": None,
                "assignee": None,
                "state": {"id": "st-triage", "name": "Triage", "type": "triage"},
                "labels": {"nodes": [{"id": "lbl-4", "name": "production"}]},
            },
        ]
        return issues[: max(1, min(int(max_issues), 500))]


DemoLinearClient = DemoClient


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Minimal read-only connection probe for Linear."""
    result = client.probe_workspace()
    org = result.get("organization") if isinstance(result, dict) else {}
    viewer = result.get("viewer") if isinstance(result, dict) else {}
    org_name = str((org or {}).get("name") or "")
    url_key = str((org or {}).get("urlKey") or "")
    viewer_name = str((viewer or {}).get("name") or "")
    viewer_email = str((viewer or {}).get("email") or "")
    team_key = str(getattr(client, "team_key", "") or "")
    details = {
        "organization": org_name,
        "url_key": url_key,
        "viewer": viewer_name or viewer_email,
        "team_key": team_key,
    }
    message = "Connected to Linear workspace '%s' as %s (team %s)." % (
        org_name or url_key or "unknown",
        viewer_name or viewer_email or "authenticated user",
        team_key or "default",
    )
    return message, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> LinearClient:
    """Build a live LinearClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "team_key" not in cfg and isinstance(cfg.get("linear"), Mapping):
        cfg = cfg["linear"]

    team_key = str(cfg.get("team_key") or "").strip()
    if not team_key:
        raise ProviderNotConfiguredError("Linear requires team_key.")

    api_root = str(cfg.get("api_root") or API_ROOT).strip()
    cache = cfg.get("_cache")
    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        return LinearClient(
            team_key,
            api_key_value=str(resolved_secret),
            api_root=api_root,
            cache=cache,
        )
    env_var = str(cfg.get("api_key_env_var") or DEFAULT_API_KEY_ENV_VAR)
    return LinearClient(
        team_key,
        api_key_env_var=env_var,
        api_root=api_root,
        cache=cache,
    )
