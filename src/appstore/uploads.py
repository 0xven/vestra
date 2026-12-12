"""The rules every uploaded file passes, whatever record it is attached to.

Evidence documents (`document_files.py`) and vendor documents
(`vendor_files.py`) accept files the same way: base64 inside a JSON body, one
type allowlist, the first bytes checked against the declared type, one size
limit, and a sanitized display name. Downloads are checked against the
recorded digest before they are served. Bytes live in a `FileStore`
(`file_store.py`), named by their sha256; nothing here builds a path.
"""

import base64
import binascii
import hashlib
import re
import unicodedata
from typing import Any, Dict, NamedTuple, Tuple

from src.appstore.errors import AppError, NotFoundError, ValidationError
from src.appstore.file_store import FileStore

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_FILENAME_LENGTH = 200

# Declared type to a short label. The upload's declared type must be one of these.
ALLOWED_TYPES: Dict[str, str] = {
    "application/pdf": "PDF",
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/gif": "GIF",
    "image/webp": "WebP",
    "text/csv": "CSV",
    "text/plain": "text",
    "application/json": "JSON",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "XLSX",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "DOCX",
}

_ZIP = (b"PK\x03\x04",)
# How the bytes of a binary type must begin. Text types have no signature.
_SIGNATURES: Dict[str, Tuple[bytes, ...]] = {
    "application/pdf": (b"%PDF-",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/gif": (b"GIF87a", b"GIF89a"),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": _ZIP,
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": _ZIP,
}

_UNSAFE_NAME_CHARACTERS = re.compile(r'[<>:"|?*\x00-\x1f\x7f]')


class StoredFileUnavailable(AppError):
    """The row exists but its bytes are missing or no longer match the digest."""

    status = 500
    code = "stored_file_unavailable"


class Upload(NamedTuple):
    """An upload that passed every rule: safe name, allowlisted type, and bytes
    that match that type."""

    filename: str
    content_type: str
    data: bytes
    sha256: str


def sanitize_filename(raw: Any) -> str:
    """A display name only. Never used to build a path, but still made safe to
    show and to put in a header: no directories, no control characters, no
    quoting characters, no leading dots, bounded length."""
    name = unicodedata.normalize("NFC", str(raw or ""))
    name = re.split(r"[/\\]", name)[-1]
    name = "".join(ch for ch in name if not unicodedata.category(ch).startswith("C"))
    name = _UNSAFE_NAME_CHARACTERS.sub("_", name)
    name = re.sub(r"\s+", " ", name).strip().lstrip(".").strip()
    if len(name) > MAX_FILENAME_LENGTH:
        stem, dot, extension = name.rpartition(".")
        if dot and 0 < len(extension) <= 10:
            name = stem[:MAX_FILENAME_LENGTH - len(extension) - 1].rstrip() + "." + extension
        else:
            name = name[:MAX_FILENAME_LENGTH].rstrip()
    return name or "file"


def normalize_content_type(raw: Any) -> str:
    return str(raw or "").split(";", 1)[0].strip().lower()


def matches_signature(content_type: str, data: bytes) -> bool:
    if content_type == "image/webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    signatures = _SIGNATURES.get(content_type)
    return signatures is None or any(data.startswith(signature) for signature in signatures)


def _too_large() -> ValidationError:
    return ValidationError(
        "A file can be at most %d MiB" % (MAX_FILE_BYTES // (1024 * 1024)),
        detail={"field": "data_base64", "max_bytes": MAX_FILE_BYTES},
    )


def decode(data_base64: Any) -> bytes:
    if not isinstance(data_base64, str) or not data_base64.strip():
        raise ValidationError("Attach a file", detail={"field": "data_base64"})
    compact = "".join(data_base64.split())
    # Refuse an oversized upload before decoding it.
    if len(compact) > 4 * -(-MAX_FILE_BYTES // 3):
        raise _too_large()
    try:
        data = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise ValidationError("The file must be sent as base64", detail={"field": "data_base64"})
    if not data:
        raise ValidationError("The file is empty", detail={"field": "data_base64"})
    if len(data) > MAX_FILE_BYTES:
        raise _too_large()
    return data


def accept(payload: Dict[str, Any]) -> Upload:
    """`filename`, `content_type`, and `data_base64` from a request body, checked."""
    filename = sanitize_filename(payload.get("filename"))
    content_type = normalize_content_type(payload.get("content_type"))
    if content_type not in ALLOWED_TYPES:
        raise ValidationError(
            "Attach a PDF, PNG, JPEG, GIF, WebP, CSV, text, JSON, XLSX, or DOCX file",
            detail={"field": "content_type", "allowed": sorted(ALLOWED_TYPES)},
        )
    data = decode(payload.get("data_base64"))
    if not matches_signature(content_type, data):
        raise ValidationError(
            "The file's contents are not a %s file" % ALLOWED_TYPES[content_type],
            detail={"field": "data_base64", "content_type": content_type},
        )
    return Upload(filename, content_type, data, hashlib.sha256(data).hexdigest())


def store_bytes(files: FileStore, org_id: str, upload: Upload) -> None:
    """Put the bytes before the row that names them commits, so a row never
    points at missing bytes. A failed commit can leave an unreferenced blob,
    which is harmless."""
    if files.put(org_id, upload.data) != upload.sha256:
        raise StoredFileUnavailable("The file could not be stored")


def read_verified(files: FileStore, org_id: str, sha256: str, size_bytes: int) -> bytes:
    """The stored bytes, only if they still match the recorded size and digest."""
    try:
        with files.open(org_id, sha256) as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except NotFoundError:
        raise StoredFileUnavailable("The stored file is missing")
    if len(data) != size_bytes or hashlib.sha256(data).hexdigest() != sha256:
        raise StoredFileUnavailable("The stored file does not match its recorded digest")
    return data
