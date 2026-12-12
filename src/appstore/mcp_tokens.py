"""Scoped, revocable, RLS-enforced Bearer tokens for the Vestra MCP server.

Security invariants:
- Raw tokens use the `vst_mcp_` prefix and 256 bits of CSPRNG entropy.
- Only `token_prefix` (first 14 chars) and lowercase hex `token_sha256` are stored.
- `raw_token` is returned once at creation time and never persisted or logged.
- `list_tokens` and `_shape_token` never expose `token_sha256`.
- `authenticate_token` verifies prefix, hash, revocation, and expiry under the
  `nullexpert_app` role and synthesizes a strictly scoped `Actor`.
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

TOKEN_MARKER = "vst_mcp_"
TOKEN_PREFIX_LEN = 14
VALID_SCOPES = ("read_only", "compliance_ops")
DEFAULT_EXPIRES_DAYS = 90
MIN_EXPIRES_DAYS = 1
MAX_EXPIRES_DAYS = 365
MAX_NAME_LEN = 120

READ_ONLY_PERMISSIONS: FrozenSet[str] = frozenset({
    "frameworks:read",
    "controls:read",
    "evidence:read",
    "monitors:read",
    "soc2:read",
    "integrations:read",
    "documents:read",
    "policies:read",
    "answers:read",
    "audits:read",
    "requests:read",
    "people:read",
    "tasks:read",
    "reports:read",
    "history:read",
})

COMPLIANCE_OPS_PERMISSIONS: FrozenSet[str] = READ_ONLY_PERMISSIONS | frozenset({
    "evidence:write",
    "connectors:manage",
    "tasks:write",
})

_SELECT_PUBLIC_COLUMNS = (
    "id, org_id, name, token_prefix, scope, expires_at, last_used_at, "
    "revoked_at, created_by_user_id, created_by_name, created_at"
)


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _parse_utc(stamp: str) -> datetime:
    text = str(stamp or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _add_days(stamp: str, days: int) -> str:
    target = _parse_utc(stamp) + timedelta(days=days)
    return target.isoformat(timespec="seconds").replace("+00:00", "Z")


def permissions_for_scope(scope: str) -> FrozenSet[str]:
    if scope == "read_only":
        return READ_ONLY_PERMISSIONS
    if scope == "compliance_ops":
        return COMPLIANCE_OPS_PERMISSIONS
    raise ValidationError(
        "Invalid MCP token scope '%s'" % str(scope)[:40],
        detail={"field": "scope", "allowed": list(VALID_SCOPES)},
    )


def build_scoped_actor(
    org_id: str,
    scope: str,
    *,
    name: str = "Vestra MCP",
    user_id: Optional[str] = None,
) -> Actor:
    """Create a synthetic Actor whose permissions match the MCP token scope."""
    perms = permissions_for_scope(scope)
    return Actor(
        user_id,
        name,
        "mcp_%s" % scope,
        org_id=str(org_id),
        permissions=perms,
    )


def _token_status(row: Any, now: Optional[datetime] = None) -> str:
    if row["revoked_at"] is not None:
        return "revoked"
    moment = now or datetime.now(timezone.utc)
    try:
        if _parse_utc(str(row["expires_at"])) <= moment:
            return "expired"
    except ValueError:
        return "expired"
    return "active"


def _shape_token(row: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Return safe token metadata. Never includes token_sha256 or raw token."""
    return {
        "id": str(row["id"]),
        "org_id": str(row["org_id"]),
        "name": str(row["name"]),
        "token_prefix": str(row["token_prefix"]),
        "scope": str(row["scope"]),
        "status": _token_status(row, now),
        "expires_at": row["expires_at"],
        "last_used_at": row["last_used_at"],
        "revoked_at": row["revoked_at"],
        "created_by_user_id": row["created_by_user_id"],
        "created_by_name": str(row["created_by_name"]),
        "created_at": row["created_at"],
    }


def create_token(
    store: AppStore,
    actor: Actor,
    org_id: str,
    *,
    name: str,
    scope: str = "read_only",
    expires_days: int = DEFAULT_EXPIRES_DAYS,
) -> Dict[str, Any]:
    """Mint a new per-org MCP Bearer token. Returns `{token, raw_token}` once."""
    actor.require("connectors:manage")

    if not isinstance(name, str) or not 1 <= len(name.strip()) <= MAX_NAME_LEN:
        raise ValidationError(
            "Token name must be between 1 and %d characters" % MAX_NAME_LEN,
            detail={"field": "name"},
        )
    clean_name = name.strip()

    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        raise ValidationError(
            "Invalid scope '%s'" % str(scope)[:40],
            detail={"field": "scope", "allowed": list(VALID_SCOPES)},
        )

    if isinstance(expires_days, bool) or not isinstance(expires_days, int):
        raise ValidationError("'expires_days' must be a whole number", detail={"field": "expires_days"})
    if not MIN_EXPIRES_DAYS <= expires_days <= MAX_EXPIRES_DAYS:
        raise ValidationError(
            "'expires_days' must be between %d and %d" % (MIN_EXPIRES_DAYS, MAX_EXPIRES_DAYS),
            detail={"field": "expires_days"},
        )

    now = utc_now()
    expires_at = _add_days(now, expires_days)
    token_id = "mcptok_%s" % secrets.token_hex(12)
    raw_token = TOKEN_MARKER + secrets.token_urlsafe(32)
    token_prefix = raw_token[:TOKEN_PREFIX_LEN]
    token_sha256 = _sha256_hex(raw_token)
    creator_name = str(actor.name or "Admin")

    with store.write(
        actor,
        "mcp.token_created",
        "mcp_token",
        token_id,
        org_id=org_id,
        summary="Created MCP token '%s' (%s)" % (clean_name[:80], scope),
        detail={
            "scope": scope,
            "token_prefix": token_prefix,
            "expires_at": expires_at,
        },
    ) as connection:
        row = connection.execute(
            "INSERT INTO mcp_tokens ("
            "  id, org_id, name, token_prefix, token_sha256, scope, expires_at,"
            "  created_by_user_id, created_by_name, created_at"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "RETURNING " + _SELECT_PUBLIC_COLUMNS,
            (
                token_id,
                org_id,
                clean_name,
                token_prefix,
                token_sha256,
                scope,
                expires_at,
                actor.user_id,
                creator_name,
                now,
            ),
        ).fetchone()

    return {
        "token": _shape_token(row),
        "raw_token": raw_token,
    }


def list_tokens(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    """List non-secret metadata for all MCP tokens in an organization."""
    actor.require("connectors:manage")
    now = datetime.now(timezone.utc)
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT " + _SELECT_PUBLIC_COLUMNS + " FROM mcp_tokens "
            "WHERE org_id = %s ORDER BY created_at DESC, id DESC",
            (org_id,),
        ).fetchall()
    return [_shape_token(row, now) for row in rows]


def revoke_token(store: AppStore, actor: Actor, org_id: str, token_id: str) -> Dict[str, Any]:
    """Revoke an org's MCP token so it can no longer authenticate."""
    actor.require("connectors:manage")
    clean_id = str(token_id or "").strip()
    if not clean_id:
        raise NotFoundError("Unknown MCP token")

    revoked_at = utc_now()
    with store.write(
        actor,
        "mcp.token_revoked",
        "mcp_token",
        clean_id,
        org_id=org_id,
        summary="Revoked MCP token %s" % clean_id[:80],
    ) as connection:
        existing = connection.execute(
            "SELECT " + _SELECT_PUBLIC_COLUMNS + " FROM mcp_tokens WHERE id = %s AND org_id = %s",
            (clean_id, org_id),
        ).fetchone()
        if existing is None:
            raise NotFoundError("Unknown MCP token '%s'" % clean_id[:80])
        if existing["revoked_at"] is not None:
            raise ConflictError("MCP token '%s' is already revoked" % clean_id[:80])
        row = connection.execute(
            "UPDATE mcp_tokens SET revoked_at = %s WHERE id = %s AND org_id = %s "
            "RETURNING " + _SELECT_PUBLIC_COLUMNS,
            (revoked_at, clean_id, org_id),
        ).fetchone()

    return _shape_token(row)


_LAST_USED_THROTTLE_SECONDS = 60


def authenticate_token(store: AppStore, raw_token: Optional[str]) -> Optional[Dict[str, Any]]:
    """Resolve and validate a Bearer `vst_mcp_...` token under RLS.

    Throttles `last_used_at` updates (at most once every 60 seconds) and writes
    under the resolved tenant's RLS context (`org_id=org_id`), returning
    `{id, org_id, name, token_prefix, scope, expires_at, last_used_at, actor}`
    or `None`.
    """
    if not isinstance(raw_token, str):
        return None
    candidate = raw_token.strip()
    if not candidate.startswith(TOKEN_MARKER) or len(candidate) <= len(TOKEN_MARKER) + 8 or len(candidate) > 256:
        return None

    digest = _sha256_hex(candidate)
    now_dt = datetime.now(timezone.utc)
    now_iso = utc_now()

    with store.read(org_id=None) as connection:
        row = connection.execute(
            "SELECT " + _SELECT_PUBLIC_COLUMNS + " FROM mcp_tokens WHERE token_sha256 = %s",
            (digest,),
        ).fetchone()
    if row is None:
        return None
    if row["revoked_at"] is not None:
        return None
    try:
        if _parse_utc(str(row["expires_at"])) <= now_dt:
            return None
    except ValueError:
        return None

    org_id = str(row["org_id"])
    token_id = str(row["id"])
    existing_last_used = row["last_used_at"]
    should_update = existing_last_used is None
    if not should_update:
        try:
            elapsed = (now_dt - _parse_utc(str(existing_last_used))).total_seconds()
            should_update = elapsed >= _LAST_USED_THROTTLE_SECONDS
        except ValueError:
            should_update = True

    effective_last_used = existing_last_used
    if should_update:
        with store.read(org_id=org_id) as org_connection:
            org_connection.execute(
                "UPDATE mcp_tokens SET last_used_at = %s WHERE id = %s AND org_id = %s",
                (now_iso, token_id, org_id),
            )
            org_connection.commit()
        effective_last_used = now_iso

    scope = str(row["scope"])
    token_name = str(row["name"])
    actor = build_scoped_actor(
        org_id,
        scope,
        name="MCP: %s" % token_name,
        user_id=row["created_by_user_id"],
    )
    return {
        "id": token_id,
        "org_id": org_id,
        "name": token_name,
        "token_prefix": str(row["token_prefix"]),
        "scope": scope,
        "expires_at": row["expires_at"],
        "last_used_at": effective_last_used,
        "actor": actor,
    }
