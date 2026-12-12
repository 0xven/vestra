"""Vendor documents: a vendor's own assurance and contract files.

Each document is a file (a SOC 2 report, an ISO 27001 certificate, a pen test
letter, the contract, the DPA, an insurance certificate) with a kind, a title,
and an optional date it is valid until. The bytes are stored and checked the way
evidence files are (`uploads.py`, `file_store.py`); the `vendor_files` row
(migration 0031) holds the digest, size, type, a sanitized display name, and
who attached it, and never a filesystem path.

This is separate from `vendor_documents`, which links a vendor to an evidence
document in the Documents register.

Rules:
    - attaching, changing the validity date, and removing need `vendors:write`,
      and a terminated vendor refuses all three: its documents stay as they were
    - reading needs `vendors:read`, and the bytes are checked against the
      recorded digest before they are served
    - a SOC 2 or ISO 27001 report must carry its valid-until date
    - only `valid_until` ever changes after the insert (the database grants
      the runtime role that one column), and each change is audited with the
      old and new value

Derived on read, never stored:
    - each document's validity: `no_expiry`, `current`, `expiring` (within
      EXPIRY_WARNING_DAYS), or `expired`, and whether a newer document of the
      same kind has superseded it
    - the vendor's assurance: the SOC 2 or ISO 27001 report valid the longest,
      and whether it is `current`, `expiring`, `expired`, or `missing`
The Vendors page and the notification center both read these helpers, so the
bell cannot disagree with the page.
"""

import re
import unicodedata
from datetime import date, datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.appstore import uploads
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.file_store import FileStore
from src.appstore.store import Actor, AppStore, utc_now

# Kind to the label used in summaries and notifications. The order is the
# order the Vendors page lists them in.
KINDS: Dict[str, str] = {
    "soc2_type2": "SOC 2 Type II report",
    "soc2_type1": "SOC 2 Type I report",
    "iso27001": "ISO 27001 certificate",
    "pen_test": "Penetration test letter",
    "contract": "Contract",
    "dpa": "Data processing agreement",
    "insurance": "Insurance certificate",
    "other": "Other document",
}
# The independent reports the assurance status is derived from.
ASSURANCE_KINDS = ("soc2_type2", "soc2_type1", "iso27001")
# A vendor document is flagged this many days before it lapses. Longer than
# the 30 days evidence documents get: a new vendor report takes weeks to obtain.
EXPIRY_WARNING_DAYS = 60
MAX_TITLE_LENGTH = 200
# A typo guard, not a policy: no report is valid before 2000 or past 2099.
_EARLIEST = date(2000, 1, 1)
_LATEST = date(2099, 12, 31)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_KIND_ORDER = {kind: index for index, kind in enumerate(KINDS)}


def today() -> date:
    return datetime.now(timezone.utc).date()


# ------------------------------------------------------------ derivations


def expiry_state(valid_until: Optional[date], on: Optional[date] = None) -> Tuple[str, Optional[int]]:
    """(validity, days until expiry) for one vendor document.

    `valid_until` is the last day the document is valid, so on that day it is
    still `expiring` with 0 days left, and the next day it is `expired`.
    """
    if valid_until is None:
        return "no_expiry", None
    days = (valid_until - (on or today())).days
    if days < 0:
        return "expired", days
    if days <= EXPIRY_WARNING_DAYS:
        return "expiring", days
    return "current", days


def superseded_ids(rows: Iterable[Any]) -> Set[int]:
    """Dated documents that a document of the same kind for the same vendor
    outlasts. Last year's SOC 2 report is kept, but it no longer needs renewing
    once this year's is on file. `other` documents are unrelated to one
    another, so none supersedes another."""
    rows = [row for row in rows if row["valid_until"] is not None and row["kind"] != "other"]
    latest: Dict[Tuple[str, str], date] = {}
    for row in rows:
        key = (row["vendor_id"], row["kind"])
        if key not in latest or row["valid_until"] > latest[key]:
            latest[key] = row["valid_until"]
    return {row["id"] for row in rows if row["valid_until"] < latest[(row["vendor_id"], row["kind"])]}


def needing_renewal(rows: Iterable[Any], on: Optional[date] = None) -> List[Tuple[Any, str, int]]:
    """(row, validity, days) for each document that is expired or expiring and
    not superseded: what the notification center shows a vendor's owners."""
    rows = list(rows)
    superseded = superseded_ids(rows)
    found = []
    for row in rows:
        if row["id"] in superseded:
            continue
        validity, days = expiry_state(row["valid_until"], on)
        if validity in {"expired", "expiring"} and days is not None:
            found.append((row, validity, days))
    return found


def assurance(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The vendor's independent assurance, from its shaped documents: the SOC 2
    or ISO 27001 report valid the longest (the newest valid one when any is
    still valid), and its state. `missing` when there is no such report."""
    reports = [item for item in files if item["kind"] in ASSURANCE_KINDS and item["valid_until"]]
    if not reports:
        return {"status": "missing", "file_id": None, "kind": None, "title": None,
                "valid_until": None, "days_until_expiry": None}
    best = max(reports, key=lambda item: (item["valid_until"], item["uploaded_at"], item["id"]))
    return {
        "status": best["validity"],
        "file_id": best["id"],
        "kind": best["kind"],
        "title": best["title"],
        "valid_until": best["valid_until"],
        "days_until_expiry": best["days_until_expiry"],
    }


def has_current_assurance(connection, org_id: str, vendor_id: str, on: Optional[date] = None) -> bool:
    """A SOC 2 or ISO 27001 report on file that is still valid today."""
    return connection.execute(
        "SELECT 1 FROM vendor_files WHERE org_id = %s AND vendor_id = %s AND kind = ANY(%s) AND valid_until >= %s "
        "LIMIT 1",
        (org_id, vendor_id, list(ASSURANCE_KINDS), on or today()),
    ).fetchone() is not None


# ------------------------------------------------------------------ shape

_SELECT = (
    "SELECT f.id, f.vendor_id, f.kind, f.title, f.filename, f.content_type, f.size_bytes, f.sha256, "
    "f.valid_until, f.uploaded_by_user_id, f.uploaded_at, u.name AS uploaded_by_name FROM vendor_files f "
    "LEFT JOIN users u ON u.id = f.uploaded_by_user_id AND u.org_id = f.org_id "
)


def _shape(row: Any, superseded: Set[int], on: Optional[date] = None) -> Dict[str, Any]:
    validity, days = expiry_state(row["valid_until"], on)
    return {
        "id": row["id"],
        "vendor_id": row["vendor_id"],
        "kind": row["kind"],
        "title": row["title"],
        "filename": row["filename"],
        "content_type": row["content_type"],
        "size_bytes": row["size_bytes"],
        "sha256": row["sha256"],
        "valid_until": row["valid_until"].isoformat() if row["valid_until"] else None,
        "validity": validity,
        "days_until_expiry": days,
        "superseded": row["id"] in superseded,
        "uploaded_by_user_id": row["uploaded_by_user_id"],
        "uploaded_by_name": row["uploaded_by_name"],
        "uploaded_at": row["uploaded_at"],
    }


def _order(item: Dict[str, Any]) -> Tuple[Any, ...]:
    # By kind, then the document valid the longest first, undated last.
    return (_KIND_ORDER.get(item["kind"], len(KINDS)), item["valid_until"] is None,
            0 if item["valid_until"] is None else _negate(item["valid_until"]), -item["id"])


def _negate(iso_date: str) -> int:
    return -date.fromisoformat(iso_date).toordinal()


def files_for(connection, org_id: str, vendor_id: str, on: Optional[date] = None) -> List[Dict[str, Any]]:
    """Every document on one vendor, shaped for the vendor payload."""
    rows = connection.execute(_SELECT + "WHERE f.vendor_id = %s AND f.org_id = %s", (vendor_id, org_id)).fetchall()
    superseded = superseded_ids(rows)
    return sorted((_shape(row, superseded, on) for row in rows), key=_order)


def _one(connection, org_id: str, vendor_id: str, file_id: int) -> Dict[str, Any]:
    for item in files_for(connection, org_id, vendor_id):
        if item["id"] == file_id:
            return item
    raise NotFoundError("No document %d on vendor '%s'" % (file_id, vendor_id))


# ------------------------------------------------------------- validation


def parse_valid_until(raw: Any, kind: str) -> Optional[date]:
    """A calendar date, `YYYY-MM-DD`. Blank or null means no expiry, which a
    SOC 2 or ISO 27001 report may not have."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if kind in ASSURANCE_KINDS:
            raise ValidationError(
                "A %s needs the date it is valid until" % KINDS[kind], detail={"field": "valid_until"},
            )
        return None
    text = raw.strip() if isinstance(raw, str) else ""
    if not _DATE.fullmatch(text):
        raise ValidationError("Valid until must be a date such as 2027-03-31", detail={"field": "valid_until"})
    try:
        value = date.fromisoformat(text)
    except ValueError:
        raise ValidationError("Valid until is not a real date", detail={"field": "valid_until"})
    if not _EARLIEST <= value <= _LATEST:
        raise ValidationError("Valid until must fall between 2000 and 2099", detail={"field": "valid_until"})
    return value


def _kind(raw: Any) -> str:
    kind = str(raw or "").strip()
    if kind not in KINDS:
        raise ValidationError("Choose what kind of document this is", detail={"field": "kind", "allowed": list(KINDS)})
    return kind


def _title(raw: Any, filename: str) -> str:
    """A display title; the file name when none is given."""
    text = "".join(ch for ch in str(raw or "") if not unicodedata.category(ch).startswith("C"))
    text = " ".join(text.split())[:MAX_TITLE_LENGTH].rstrip()
    return text or filename


def _vendor_for_change(connection, org_id: str, vendor_id: str) -> Any:
    # FOR UPDATE: a termination cannot slip in between this check and the
    # write that depends on it.
    row = connection.execute(
        "SELECT id, name, status FROM vendors WHERE id = %s AND org_id = %s FOR UPDATE", (vendor_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No vendor with id '%s'" % vendor_id)
    if row["status"] == "terminated":
        raise ConflictError(
            "Vendor '%s' is terminated. Its documents are kept as they were." % vendor_id,
            detail={"status": "terminated"},
        )
    return row


def _touch(connection, org_id: str, vendor_id: str) -> None:
    connection.execute("UPDATE vendors SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), vendor_id, org_id))


def _existing(store: AppStore, org_id: str, vendor_id: str, file_id: int) -> Any:
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT id, kind, title, filename, sha256, valid_until FROM vendor_files "
            "WHERE id = %s AND vendor_id = %s AND org_id = %s",
            (file_id, vendor_id, org_id),
        ).fetchone()
    if row is None:
        raise NotFoundError("No document %d on vendor '%s'" % (file_id, vendor_id))
    return row


# -------------------------------------------------------------- mutations


def attach(
    store: AppStore, files: FileStore, actor: Actor, org_id: str, vendor_id: str, payload: Dict[str, Any],
) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot attach vendor documents" % actor.role)
    kind = _kind(payload.get("kind"))
    valid_until = parse_valid_until(payload.get("valid_until"), kind)
    upload = uploads.accept(payload)
    title = _title(payload.get("title"), upload.filename)

    with store.write(
        actor, "vendor.file_attach", "vendor", vendor_id, org_id=org_id,
        summary="Attached %s '%s'" % (KINDS[kind], title),
        # Metadata only. The bytes are named by their digest, never copied here.
        detail={
            "kind": kind, "title": title, "filename": upload.filename, "content_type": upload.content_type,
            "size_bytes": len(upload.data), "sha256": upload.sha256,
            "valid_until": valid_until.isoformat() if valid_until else None,
        },
    ) as connection:
        _vendor_for_change(connection, org_id, vendor_id)
        if connection.execute(
            "SELECT 1 FROM vendor_files WHERE org_id = %s AND vendor_id = %s AND sha256 = %s",
            (org_id, vendor_id, upload.sha256),
        ).fetchone():
            raise ConflictError("This file is already on file for the vendor", detail={"sha256": upload.sha256})
        uploads.store_bytes(files, org_id, upload)
        file_id = connection.execute(
            "INSERT INTO vendor_files (org_id, vendor_id, kind, title, sha256, size_bytes, content_type, filename, "
            "valid_until, uploaded_by_user_id, uploaded_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "RETURNING id",
            (org_id, vendor_id, kind, title, upload.sha256, len(upload.data), upload.content_type, upload.filename,
             valid_until, actor.user_id, utc_now()),
        ).fetchone()["id"]
        _touch(connection, org_id, vendor_id)
        shaped = _one(connection, org_id, vendor_id, file_id)
    return shaped


def update_validity(
    store: AppStore, actor: Actor, org_id: str, vendor_id: str, file_id: int, payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Corrects the valid-until date. The one field that ever changes."""
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot edit vendor documents" % actor.role)
    if "valid_until" not in payload:
        raise ValidationError("Send the new valid until date, or null for no expiry", detail={"field": "valid_until"})
    existing = _existing(store, org_id, vendor_id, file_id)
    new = parse_valid_until(payload.get("valid_until"), existing["kind"])
    old = existing["valid_until"]
    if new == old:
        with store.read(org_id=org_id) as connection:
            return _one(connection, org_id, vendor_id, file_id)

    with store.write(
        actor, "vendor.file_update", "vendor", vendor_id, org_id=org_id,
        summary="Changed '%s' to valid until %s" % (existing["title"], new.isoformat() if new else "no expiry"),
        detail={"file_id": file_id, "field": "valid_until",
                "from": old.isoformat() if old else None, "to": new.isoformat() if new else None},
    ) as connection:
        _vendor_for_change(connection, org_id, vendor_id)
        row = connection.execute(
            "SELECT valid_until FROM vendor_files WHERE id = %s AND vendor_id = %s AND org_id = %s FOR UPDATE",
            (file_id, vendor_id, org_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("No document %d on vendor '%s'" % (file_id, vendor_id))
        if row["valid_until"] != old:
            # The audit event above names the old value; refuse rather than record a wrong one.
            raise ConflictError("The date changed while you were editing it. Reload and try again.")
        connection.execute(
            "UPDATE vendor_files SET valid_until = %s WHERE id = %s AND org_id = %s", (new, file_id, org_id)
        )
        _touch(connection, org_id, vendor_id)
        shaped = _one(connection, org_id, vendor_id, file_id)
    return shaped


def remove(store: AppStore, actor: Actor, org_id: str, vendor_id: str, file_id: int) -> Dict[str, Any]:
    """The row goes; the stored bytes stay, since another row may share them."""
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot remove vendor documents" % actor.role)
    existing = _existing(store, org_id, vendor_id, file_id)
    with store.write(
        actor, "vendor.file_remove", "vendor", vendor_id, org_id=org_id,
        summary="Removed %s '%s'" % (KINDS.get(existing["kind"], "document"), existing["title"]),
        detail={"file_id": file_id, "kind": existing["kind"], "title": existing["title"],
                "filename": existing["filename"], "sha256": existing["sha256"]},
    ) as connection:
        _vendor_for_change(connection, org_id, vendor_id)
        deleted = connection.execute(
            "DELETE FROM vendor_files WHERE id = %s AND vendor_id = %s AND org_id = %s RETURNING id",
            (file_id, vendor_id, org_id),
        ).fetchone()
        if deleted is None:
            raise NotFoundError("No document %d on vendor '%s'" % (file_id, vendor_id))
        _touch(connection, org_id, vendor_id)
    return {"deleted": file_id}


# ------------------------------------------------------------------ reads


def read(
    store: AppStore, files: FileStore, actor: Actor, org_id: str, vendor_id: str, file_id: int,
) -> Tuple[Dict[str, Any], bytes]:
    """The document's record and its bytes, verified against the recorded digest."""
    if not actor.can("vendors:read"):
        raise PermissionError_("Role '%s' cannot read vendors" % actor.role)
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            _SELECT + "WHERE f.id = %s AND f.vendor_id = %s AND f.org_id = %s", (file_id, vendor_id, org_id)
        ).fetchone()
    if row is None:
        raise NotFoundError("No document %d on vendor '%s'" % (file_id, vendor_id))
    data = uploads.read_verified(files, org_id, row["sha256"], row["size_bytes"])
    return _shape(row, set()), data
