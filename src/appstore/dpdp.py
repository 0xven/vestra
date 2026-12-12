"""DPDP operations (India pack, first slice): notices, consent ledger, rights inbox.

These are operating records. Nothing here claims an organization complies with
the Digital Personal Data Protection Act.

Privacy notices keep their text in versions. A version is frozen when it is
created: the body, its language, and a SHA-256 of both
(`sha256(language_code + "\\n" + body)`, UTF-8, lowercase hex) are written once,
and the runtime role has no UPDATE or DELETE on the table.

The consent ledger is append-only. A person is named by `principal_ref`, an
HMAC-SHA256 of the subject id the caller supplies, under a random per-org key.
The key is generated here, stored encrypted with pgcrypto under the same
server-side passphrase as connector credentials (`src/appstore/connectors.py`,
`src.config.resolve_connector_passphrase`), and never returned. The raw subject
id is used in memory to compute the reference and goes nowhere else: not to the
database, the audit log, a log line, or a response. Current consent for a notice
is its latest event.

A rights request (access, correction, erasure, grievance, nomination) moves

    received -> verifying -> in_progress -> fulfilled | rejected

and may be rejected from any open step. Fulfilling needs a proof note and
rejecting needs a reason; the server enforces both. `due_at` is the received
time plus the organization's own response window (`privacy_settings`, default
30 days). That window is organization policy, not the legal maximum, which is
unconfirmed. Whether a request is overdue is derived on every read.

Every mutation goes through `AppStore.write()`, so each one leaves an audit event.
"""

import hashlib
import hmac
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import psycopg

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.incidents import parse_stamp
from src.appstore.store import Actor, AppStore

READ, MANAGE = "privacy_rights:read", "privacy_rights:manage"

CONSENT_KINDS = ("granted", "withdrawn")
REQUEST_KINDS = ("access", "correction", "erasure", "grievance", "nomination")
STATUSES = ("received", "verifying", "in_progress", "fulfilled", "rejected")
OPEN_STATUSES = ("received", "verifying", "in_progress")
TRANSITIONS = {
    "received": ("verifying", "rejected"),
    "verifying": ("in_progress", "rejected"),
    "in_progress": ("fulfilled", "rejected"),
}

#  Organization policy for answering a rights request, not the legal maximum,
#  which has not been confirmed. An org may change it in privacy settings.
DEFAULT_RESPONSE_DAYS = 30
MAX_RESPONSE_DAYS = 365

REFERENCE_PREFIX = "DSR-"
FUTURE_TOLERANCE = timedelta(minutes=1)
_LANGUAGE = re.compile(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$")
_PRINCIPAL_REF = re.compile(r"^[0-9a-f]{64}$")
MAX_BODY = 100000


# ------------------------------------------------------------------- helpers


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _require(actor: Actor, permission: str) -> None:
    if not actor.can(permission):
        raise PermissionError_(
            "Role '%s' lacks permission '%s'" % (actor.role, permission), detail={"permission": permission}
        )


def reference(seq: int) -> str:
    return "%s%04d" % (REFERENCE_PREFIX, seq)


def _text(payload: Dict[str, Any], key: str, label: str, limit: int, required: bool = False) -> str:
    value = payload.get(key)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError("'%s' must be text" % key, detail={"field": key})
    text = value.strip()
    if required and not text:
        raise ValidationError("%s is required" % label, detail={"field": key})
    if len(text) > limit:
        raise ValidationError("%s must be %d characters or fewer" % (label, limit), detail={"field": key})
    return text


def body_hash(language_code: str, body: str) -> str:
    return hashlib.sha256(("%s\n%s" % (language_code, body)).encode("utf-8")).hexdigest()


def _subject(payload: Dict[str, Any]) -> str:
    value = payload.get("subject_id")
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("A subject id is required", detail={"field": "subject_id"})
    subject = unicodedata.normalize("NFC", value.strip())
    if len(subject) > 256:
        raise ValidationError("The subject id must be 256 characters or fewer", detail={"field": "subject_id"})
    return subject


def _passphrase(passphrase: Optional[str]) -> str:
    if not passphrase:
        raise ValidationError(
            "A privacy key passphrase is required (set NULLEXPERT_CONNECTOR_SECRET_KEY or the configured env var)"
        )
    return passphrase


def derive_principal_ref(connection, org_id: str, passphrase: str, subject_id: str, now: str) -> str:
    """The HMAC-SHA256 reference for `subject_id` under this org's key, creating
    the key on first use. The subject id stays in memory; the key is decrypted
    by Postgres and used only for this call."""
    connection.execute(
        "INSERT INTO privacy_principal_keys (org_id, secret, created_at) "
        "VALUES (%s, pgp_sym_encrypt(encode(gen_random_bytes(32), 'hex'), %s), %s) ON CONFLICT (org_id) DO NOTHING",
        (org_id, passphrase, now),
    )
    try:
        row = connection.execute(
            "SELECT pgp_sym_decrypt(secret, %s) AS key FROM privacy_principal_keys WHERE org_id = %s",
            (passphrase, org_id),
        ).fetchone()
    except psycopg.Error:
        raise ValidationError("The privacy key passphrase does not match the stored key") from None
    return hmac.new(row["key"].encode("utf-8"), subject_id.encode("utf-8"), hashlib.sha256).hexdigest()


def _principal_ref_arg(value: Any) -> str:
    ref = str(value or "").strip().lower()
    if not _PRINCIPAL_REF.match(ref):
        raise ValidationError("A principal reference is 64 hexadecimal characters", detail={"field": "principal_ref"})
    return ref


def _names(connection, org_id: str) -> Dict[str, str]:
    return {
        row["id"]: row["name"]
        for row in connection.execute("SELECT id, name FROM users WHERE org_id = %s", (org_id,)).fetchall()
    }


# -------------------------------------------------------------------- notices


def _version_shape(row, names: Dict[str, str], with_body: bool) -> Dict[str, Any]:
    version = {
        "id": row["id"], "notice_id": row["notice_id"], "version": row["version"],
        "language_code": row["language_code"], "body_sha256": row["body_sha256"],
        "created_by": row["created_by"], "created_by_name": names.get(row["created_by"]),
        "created_at": row["created_at"],
    }
    if with_body:
        version["body"] = row["body"]
    return version


def _notice_shape(connection, org_id: str, row, names: Dict[str, str], with_versions: bool) -> Dict[str, Any]:
    versions = connection.execute(
        "SELECT * FROM privacy_notice_versions WHERE notice_id = %s AND org_id = %s ORDER BY version DESC",
        (row["id"], org_id),
    ).fetchall()
    notice = {
        "id": row["id"], "title": row["title"], "description": row["description"],
        "created_by": row["created_by"], "created_by_name": names.get(row["created_by"]),
        "created_at": row["created_at"], "version_count": len(versions),
        "latest_version": _version_shape(versions[0], names, False) if versions else None,
    }
    if with_versions:
        notice["versions"] = [_version_shape(item, names, True) for item in versions]
    return notice


def list_notices(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    _require(actor, READ)
    with store.read(org_id=org_id) as connection:
        names = _names(connection, org_id)
        rows = connection.execute(
            "SELECT * FROM privacy_notices WHERE org_id = %s ORDER BY id DESC", (org_id,)
        ).fetchall()
        return [_notice_shape(connection, org_id, row, names, False) for row in rows]


def get_notice(store: AppStore, actor: Actor, org_id: str, notice_id: int) -> Dict[str, Any]:
    _require(actor, READ)
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT * FROM privacy_notices WHERE id = %s AND org_id = %s", (notice_id, org_id)
        ).fetchone()
        if row is None:
            raise NotFoundError("No privacy notice with id %s" % notice_id)
        return _notice_shape(connection, org_id, row, _names(connection, org_id), True)


def create_notice(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, MANAGE)
    title = _text(payload, "title", "The title", 200, required=True)
    description = _text(payload, "description", "The description", 2000)
    now = _fmt(_now())
    with store.write(
        actor, "privacy_notice.create", "privacy_notice", "new", org_id=org_id,
        summary="Created privacy notice: %s" % title[:120],
    ) as connection:
        notice_id = connection.execute(
            "INSERT INTO privacy_notices (org_id, title, description, created_by, created_at) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (org_id, title, description, actor.user_id, now),
        ).fetchone()["id"]
    return get_notice(store, actor, org_id, notice_id)


def add_version(
    store: AppStore, actor: Actor, org_id: str, notice_id: int, payload: Dict[str, Any]
) -> Dict[str, Any]:
    """A new, frozen version of a notice. Versions number from 1 per notice."""
    _require(actor, MANAGE)
    language = payload.get("language_code")
    if not isinstance(language, str) or not _LANGUAGE.match(language.strip()):
        raise ValidationError(
            "The language code must look like 'en' or 'hi-IN'", detail={"field": "language_code"}
        )
    language = language.strip()
    body = payload.get("body")
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("The notice text is required", detail={"field": "body"})
    if len(body) > MAX_BODY:
        raise ValidationError("The notice text must be %d characters or fewer" % MAX_BODY, detail={"field": "body"})
    digest = body_hash(language, body)
    now = _fmt(_now())
    with store.write(
        actor, "privacy_notice.add_version", "privacy_notice", str(notice_id), org_id=org_id,
        summary="Added a notice version", detail={"language_code": language, "body_sha256": digest},
    ) as connection:
        notice = connection.execute(
            "SELECT id FROM privacy_notices WHERE id = %s AND org_id = %s", (notice_id, org_id)
        ).fetchone()
        if notice is None:
            raise NotFoundError("No privacy notice with id %s" % notice_id)
        # Notices have no UPDATE grant, so serialise version numbering with an
        # advisory lock; UNIQUE (notice_id, version) is the backstop.
        connection.execute("SELECT pg_advisory_xact_lock(hashtext('privacy_notice_version'), %s)", (int(notice_id) % 2147483647,))
        number = connection.execute(
            "SELECT COALESCE(MAX(version), 0) + 1 AS n FROM privacy_notice_versions WHERE notice_id = %s AND org_id = %s",
            (notice_id, org_id),
        ).fetchone()["n"]
        row = connection.execute(
            "INSERT INTO privacy_notice_versions (org_id, notice_id, version, language_code, body, body_sha256, "
            "created_by, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (org_id, notice_id, number, language, body, digest, actor.user_id, now),
        ).fetchone()
        names = _names(connection, org_id)
    return _version_shape(row, names, True)


# -------------------------------------------------------------------- consent


def _event_shape(row) -> Dict[str, Any]:
    return {
        "id": row["id"], "notice_id": row["notice_id"], "notice_version": row["version"],
        "principal_ref": row["principal_ref"], "kind": row["kind"], "purpose": row["purpose"],
        "consent_manager_id": row["consent_manager_id"], "recorded_at": row["recorded_at"],
    }


_EVENT_SELECT = (
    "SELECT e.*, v.version FROM consent_events e JOIN privacy_notice_versions v ON v.id = e.notice_version_id "
    "WHERE e.org_id = %s AND e.principal_ref = %s"
)


def consent_state(connection, org_id: str, principal_ref: str) -> Dict[str, Any]:
    rows = connection.execute(_EVENT_SELECT + " ORDER BY e.id", (org_id, principal_ref)).fetchall()
    titles = {
        row["id"]: row["title"]
        for row in connection.execute("SELECT id, title FROM privacy_notices WHERE org_id = %s", (org_id,)).fetchall()
    }
    latest: Dict[int, Any] = {}
    for row in rows:
        latest[row["notice_id"]] = row
    current = [
        {
            "notice_id": notice_id, "notice_title": titles.get(notice_id, ""), "state": row["kind"],
            "since": row["recorded_at"], "notice_version": row["version"], "purpose": row["purpose"],
            "consent_manager_id": row["consent_manager_id"],
        }
        for notice_id, row in sorted(latest.items())
    ]
    return {
        "principal_ref": principal_ref, "notices": current,
        "history": [_event_shape(row) for row in reversed(rows)],
    }


def record_consent(
    store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any], passphrase: Optional[str],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Appends a granted or withdrawn event. The subject id is hashed here and
    is not kept."""
    _require(actor, MANAGE)
    notice_id = payload.get("notice_id")
    if isinstance(notice_id, bool) or not isinstance(notice_id, int):
        raise ValidationError("A notice id is required", detail={"field": "notice_id"})
    kind = payload.get("kind")
    if kind not in CONSENT_KINDS:
        raise ValidationError("The kind must be one of %s" % ", ".join(CONSENT_KINDS), detail={"field": "kind"})
    subject = _subject(payload)
    purpose = _text(payload, "purpose", "The purpose", 500)
    manager = _text(payload, "consent_manager_id", "The consent manager id", 200)
    version_number = payload.get("notice_version")
    if version_number is not None and (isinstance(version_number, bool) or not isinstance(version_number, int)):
        raise ValidationError("The notice version must be a number", detail={"field": "notice_version"})
    passphrase = _passphrase(passphrase)
    stamp = _fmt(now or _now())
    with store.write(
        actor, "consent.record", "consent_event", str(notice_id), org_id=org_id,
        summary="Recorded a consent %s event" % kind, detail={"notice_id": notice_id, "kind": kind},
    ) as connection:
        if connection.execute(
            "SELECT 1 FROM privacy_notices WHERE id = %s AND org_id = %s", (notice_id, org_id)
        ).fetchone() is None:
            raise NotFoundError("No privacy notice with id %s" % notice_id)
        query = "SELECT id, version FROM privacy_notice_versions WHERE notice_id = %s AND org_id = %s"
        params: List[Any] = [notice_id, org_id]
        if version_number is not None:
            query += " AND version = %s"
            params.append(version_number)
        version = connection.execute(query + " ORDER BY version DESC LIMIT 1", params).fetchone()
        if version is None:
            raise ValidationError(
                "That notice has no such version; publish a version first", detail={"field": "notice_version"}
            )
        ref = derive_principal_ref(connection, org_id, passphrase, subject, stamp)
        row = connection.execute(
            "INSERT INTO consent_events (org_id, notice_id, notice_version_id, principal_ref, kind, purpose, "
            "consent_manager_id, recorded_by, recorded_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (org_id, notice_id, version["id"], ref, kind, purpose, manager, actor.user_id, stamp),
        ).fetchone()
        event = _event_shape({**row, "version": version["version"]})
        state = consent_state(connection, org_id, ref)
    return {"event": event, "consent": state}


def get_consent(store: AppStore, actor: Actor, org_id: str, principal_ref: str) -> Dict[str, Any]:
    _require(actor, READ)
    ref = _principal_ref_arg(principal_ref)
    with store.read(org_id=org_id) as connection:
        return consent_state(connection, org_id, ref)


# ------------------------------------------------------------------- settings


def _days(connection, org_id: str) -> int:
    row = connection.execute(
        "SELECT rights_response_days FROM privacy_settings WHERE org_id = %s", (org_id,)
    ).fetchone()
    return int(row["rights_response_days"]) if row else DEFAULT_RESPONSE_DAYS


def get_settings(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    _require(actor, READ)
    with store.read(org_id=org_id) as connection:
        row = connection.execute("SELECT * FROM privacy_settings WHERE org_id = %s", (org_id,)).fetchone()
        return {
            "rights_response_days": _days(connection, org_id),
            "basis": "Organization policy, not the legal maximum",
            "updated_at": row["updated_at"] if row else None,
        }


def set_settings(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, MANAGE)
    days = payload.get("rights_response_days")
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_RESPONSE_DAYS:
        raise ValidationError(
            "The response window must be a whole number of days from 1 to %d" % MAX_RESPONSE_DAYS,
            detail={"field": "rights_response_days"},
        )
    now = _fmt(_now())
    with store.write(
        actor, "privacy_settings.update", "privacy_settings", org_id, org_id=org_id,
        summary="Set the rights request response window to %d days" % days, detail={"rights_response_days": days},
    ) as connection:
        connection.execute(
            "INSERT INTO privacy_settings (org_id, rights_response_days, updated_at, updated_by) "
            "VALUES (%s, %s, %s, %s) ON CONFLICT (org_id) DO UPDATE SET rights_response_days = EXCLUDED.rights_response_days, "
            "updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by",
            (org_id, days, now, actor.user_id),
        )
    return get_settings(store, actor, org_id)


# -------------------------------------------------------------- rights requests


def _request_shape(row, names: Dict[str, str], now: datetime) -> Dict[str, Any]:
    due = parse_stamp(row["due_at"])
    closed = parse_stamp(row["closed_at"])
    is_open = row["status"] in OPEN_STATUSES
    overdue = bool(is_open and due is not None and now > due)
    return {
        "id": row["id"], "reference": reference(row["seq"]), "kind": row["kind"], "status": row["status"],
        "principal_ref": row["principal_ref"], "summary": row["summary"],
        "received_at": row["received_at"], "due_at": row["due_at"],
        "due_basis": "Organization policy window, not the legal maximum",
        "is_overdue": overdue,
        "days_until_due": round((due - now).total_seconds() / 86400, 1) if is_open and due is not None else None,
        "closed_late": bool(not is_open and closed is not None and due is not None and closed > due),
        "owner_user_id": row["owner_user_id"], "owner_name": names.get(row["owner_user_id"]),
        "verifying_at": row["verifying_at"], "in_progress_at": row["in_progress_at"], "closed_at": row["closed_at"],
        "proof_note": row["proof_note"], "rejection_reason": row["rejection_reason"],
        "allowed_next": list(TRANSITIONS.get(row["status"], ())),
        "created_by": row["created_by"], "created_at": row["created_at"], "updated_at": row["updated_at"],
    }


def _next_seq(connection, org_id: str) -> int:
    return int(connection.execute(
        "INSERT INTO rights_request_counters (org_id, last_seq) VALUES (%s, "
        "(SELECT COALESCE(MAX(seq), 0) FROM rights_requests WHERE org_id = %s) + 1) "
        "ON CONFLICT (org_id) DO UPDATE SET last_seq = rights_request_counters.last_seq + 1 RETURNING last_seq",
        (org_id, org_id),
    ).fetchone()["last_seq"])


def create_request(
    store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any], passphrase: Optional[str],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _require(actor, MANAGE)
    now = now or _now()
    kind = payload.get("kind")
    if kind not in REQUEST_KINDS:
        raise ValidationError("The kind must be one of %s" % ", ".join(REQUEST_KINDS), detail={"field": "kind"})
    subject = _subject(payload)
    summary = _text(payload, "summary", "The summary", 4000)
    received = now
    if payload.get("received_at") not in (None, ""):
        received = parse_stamp(payload.get("received_at"))
        if received is None:
            raise ValidationError("The received time is not a valid date and time", detail={"field": "received_at"})
        if received > now + FUTURE_TOLERANCE:
            raise ValidationError("The received time cannot be in the future", detail={"field": "received_at"})
    passphrase = _passphrase(passphrase)
    stamp = _fmt(now)
    assigned: Dict[str, str] = {"ref": ""}
    with store.write(
        actor,
        "rights_request.create",
        "rights_request",
        lambda: assigned["ref"],
        org_id=org_id,
        summary=lambda: "Logged %s: %s request" % (assigned["ref"], kind),
        detail={"kind": kind},
    ) as connection:
        ref = derive_principal_ref(connection, org_id, passphrase, subject, stamp)
        seq = _next_seq(connection, org_id)
        assigned["ref"] = reference(seq)
        due = received + timedelta(days=_days(connection, org_id))
        row = connection.execute(
            "INSERT INTO rights_requests (org_id, seq, kind, status, principal_ref, summary, received_at, due_at, "
            "created_by, created_at, updated_at) VALUES (%s, %s, %s, 'received', %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (org_id, seq, kind, ref, summary, _fmt(received), _fmt(due), actor.user_id, stamp, stamp),
        ).fetchone()
        names = _names(connection, org_id)
    return _request_shape(row, names, now)


def list_requests(
    store: AppStore, actor: Actor, org_id: str, status: Optional[str] = None, kind: Optional[str] = None,
    overdue: Optional[bool] = None, now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _require(actor, READ)
    now = now or _now()
    wanted = [item.strip() for item in (status or "").split(",") if item.strip()]
    for item in wanted:
        if item not in STATUSES:
            raise ValidationError("Status must be one of %s" % ", ".join(STATUSES), detail={"field": "status"})
    if kind and kind not in REQUEST_KINDS:
        raise ValidationError("The kind must be one of %s" % ", ".join(REQUEST_KINDS), detail={"field": "kind"})
    with store.read(org_id=org_id) as connection:
        names = _names(connection, org_id)
        rows = connection.execute(
            "SELECT * FROM rights_requests WHERE org_id = %s ORDER BY seq DESC", (org_id,)
        ).fetchall()
    shaped = [_request_shape(row, names, now) for row in rows]
    summary = {
        "open": sum(1 for item in shaped if item["status"] in OPEN_STATUSES),
        "overdue": sum(1 for item in shaped if item["is_overdue"]),
    }
    selected = [
        item for item in shaped
        if (not wanted or item["status"] in wanted) and (not kind or item["kind"] == kind)
        and (overdue is None or item["is_overdue"] == overdue)
    ]
    return {"requests": selected, "summary": summary}


def get_request(
    store: AppStore, actor: Actor, org_id: str, request_id: int, now: Optional[datetime] = None
) -> Dict[str, Any]:
    _require(actor, READ)
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT * FROM rights_requests WHERE id = %s AND org_id = %s", (request_id, org_id)
        ).fetchone()
        if row is None:
            raise NotFoundError("No rights request with id %s" % request_id)
        return _request_shape(row, _names(connection, org_id), now or _now())


def update_request(
    store: AppStore, actor: Actor, org_id: str, request_id: int, patch: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Moves a request along its flow and edits its owner and summary. Fulfilling
    needs a proof note and rejecting needs a reason; a closed request is final."""
    _require(actor, MANAGE)
    now = now or _now()
    stamp = _fmt(now)
    with store.read(org_id=org_id) as connection:
        found = connection.execute(
            "SELECT seq FROM rights_requests WHERE id = %s AND org_id = %s", (request_id, org_id)
        ).fetchone()
    if found is None:
        raise NotFoundError("No rights request with id %s" % request_id)
    ref = reference(found["seq"])
    detail: Dict[str, Any] = {}
    with store.write(
        actor, "rights_request.update", "rights_request", ref, org_id=org_id,
        summary="Updated %s" % ref, detail=detail,
    ) as connection:
        row = connection.execute(
            "SELECT * FROM rights_requests WHERE id = %s AND org_id = %s FOR UPDATE", (request_id, org_id)
        ).fetchone()
        if row["status"] not in OPEN_STATUSES:
            raise ConflictError("%s is %s and cannot be changed" % (ref, row["status"]))
        changes: Dict[str, Any] = {}
        if "summary" in patch:
            changes["summary"] = _text(patch, "summary", "The summary", 4000)
        if "owner_user_id" in patch:
            owner = patch["owner_user_id"]
            if owner in (None, ""):
                changes["owner_user_id"] = None
            elif not isinstance(owner, str) or not connection.execute(
                "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (owner, org_id)
            ).fetchone():
                raise ValidationError(
                    "The owner must be an active person in this workspace", detail={"field": "owner_user_id"}
                )
            else:
                changes["owner_user_id"] = owner
        target = patch.get("status")
        if target is not None:
            if target not in STATUSES:
                raise ValidationError("Status must be one of %s" % ", ".join(STATUSES), detail={"field": "status"})
            if target not in TRANSITIONS.get(row["status"], ()):
                allowed = ", ".join(TRANSITIONS[row["status"]])
                raise ConflictError(
                    "%s is %s; it can move to %s" % (ref, row["status"], allowed),
                    detail={"status": row["status"], "allowed_next": list(TRANSITIONS[row["status"]])},
                )
            if target == "fulfilled":
                proof = _text(patch, "proof_note", "The proof note", 4000)
                if not proof:
                    raise ValidationError(
                        "Record what was done and where the proof is before fulfilling the request",
                        detail={"field": "proof_note"},
                    )
                changes["proof_note"] = proof
            if target == "rejected":
                reason = _text(patch, "rejection_reason", "The rejection reason", 4000)
                if not reason:
                    raise ValidationError(
                        "Give the reason before rejecting the request", detail={"field": "rejection_reason"}
                    )
                changes["rejection_reason"] = reason
            changes["status"] = target
            if target == "verifying":
                changes["verifying_at"] = stamp
            elif target == "in_progress":
                changes["in_progress_at"] = stamp
            else:
                changes["closed_at"] = stamp
            detail["from"], detail["to"] = row["status"], target
        if not changes:
            raise ValidationError("Nothing to change", detail={"field": "status"})
        changes["updated_at"] = stamp
        assignments = ", ".join("%s = %%s" % key for key in changes)
        updated = connection.execute(
            "UPDATE rights_requests SET %s WHERE id = %%s AND org_id = %%s RETURNING *" % assignments,
            list(changes.values()) + [request_id, org_id],
        ).fetchone()
        detail["fields"] = sorted(key for key in changes if key not in ("updated_at",))
        names = _names(connection, org_id)
    return _request_shape(updated, names, now)
