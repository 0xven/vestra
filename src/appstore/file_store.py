"""Content-addressed storage for the files attached to evidence documents.

The core interface keeps callers independent of the backing store:

    put(org_id, data) -> sha256
    open(org_id, sha256) -> a readable binary file
    exists(org_id, sha256) -> bool
    presigned_get(org_id, sha256, ...) -> optional presigned URL

`LocalFileStore` keeps each file at `<files_dir>/<org_id>/<sha256[:2]>/<sha256>`.
`S3FileStore` stores the same content-addressed layout in AWS S3, Cloudflare R2,
or MinIO using the zero-dependency SigV4 helper in `src/integrations/sigv4.py`.
Nothing a client sends ever becomes part of a path or object key: `org_id`
comes from the session and must parse as a UUID, and the digest is computed
here from the bytes (and checked to be 64 lowercase hex characters when read
back from the database). A display filename is stored in the database only.

Files are never deleted here. Two rows may share one blob, and evidence
retention is a decision this module does not make.
"""

import hashlib
import io
import os
import re
import tempfile
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, Mapping, Optional, Protocol, Tuple
from urllib.parse import quote

from src.appstore.errors import AppError, NotFoundError
from src.integrations import sigv4
from src.integrations.http import _RefuseRedirects, redact

DEFAULT_FILES_DIR = "data/files"
DEFAULT_STORAGE_BACKEND = "local"
MAX_OBJECT_BYTES = 10 * 1024 * 1024
PROJECT_ROOT = Path(__file__).resolve().parents[2]
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ASCII_FILENAME = re.compile(r"[^A-Za-z0-9._ ()-]")
_STORAGE_OPENER = urllib.request.build_opener(_RefuseRedirects())


class StorageError(AppError):
    """The configured object store failed to complete a storage operation."""

    status = 502
    code = "storage_error"


class ChecksumMismatchError(StorageError):
    """Bytes retrieved from storage did not match their expected SHA-256 digest."""

    status = 500
    code = "stored_file_unavailable"


def open_url(request: urllib.request.Request, timeout: int) -> Any:
    """Opens an object storage HTTP request without following redirects."""
    return _STORAGE_OPENER.open(request, timeout=timeout)


def _validate_key_parts(org_id: str, sha256: str) -> Tuple[str, str]:
    org = str(uuid.UUID(str(org_id)))  # ValueError for anything that is not a UUID
    digest = str(sha256)
    if not _SHA256.fullmatch(digest):
        raise ValueError("Not a sha256 digest")
    return org, digest


def _content_disposition(filename: str) -> str:
    clean = str(filename).replace("\r", "").replace("\n", "")
    fallback = _ASCII_FILENAME.sub("_", clean).strip() or "file"
    encoded = quote(clean, safe="")
    return 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (fallback, encoded)


class FileStore(Protocol):
    def put(self, org_id: str, data: bytes) -> str: ...

    def open(self, org_id: str, sha256: str) -> BinaryIO: ...

    def exists(self, org_id: str, sha256: str) -> bool: ...

    def presigned_get(
        self,
        org_id: str,
        sha256: str,
        *,
        filename: Optional[str] = None,
        content_type: Optional[str] = None,
        expires_seconds: int = 300,
    ) -> Optional[str]: ...


class LocalFileStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def _path(self, org_id: str, sha256: str) -> Path:
        org, digest = _validate_key_parts(org_id, sha256)
        path = self.root / org / digest[:2] / digest
        # Belt and braces: both parts are validated above, so this cannot fail.
        path.resolve().relative_to(self.root.resolve())
        return path

    @staticmethod
    def _digest_of(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def put(self, org_id: str, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        target = self._path(org_id, digest)
        # Same bytes, same file. A damaged copy is rewritten rather than kept.
        if target.is_file() and self._digest_of(target) == digest:
            return digest
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Written beside the target and renamed into place, so a reader never
        # sees a partial file and a crash leaves at most a stray temp file.
        descriptor, temporary = tempfile.mkstemp(dir=str(target.parent), prefix=".upload-")
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        return digest

    def open(self, org_id: str, sha256: str) -> BinaryIO:
        path = self._path(org_id, sha256)
        try:
            return path.open("rb")
        except FileNotFoundError:
            raise NotFoundError("The stored file is missing")

    def exists(self, org_id: str, sha256: str) -> bool:
        path = self._path(org_id, sha256)
        return path.is_file()

    def presigned_get(
        self,
        org_id: str,
        sha256: str,
        *,
        filename: Optional[str] = None,
        content_type: Optional[str] = None,
        expires_seconds: int = 300,
    ) -> Optional[str]:
        _validate_key_parts(org_id, sha256)
        return None


class S3FileStore:
    """Content-addressed object store backed by AWS S3, Cloudflare R2, or MinIO."""

    def __init__(
        self,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        *,
        endpoint: str = "",
        prefix: str = "",
        path_style: Optional[bool] = None,
        session_token: Optional[str] = None,
        timeout: int = 30,
        max_bytes: int = MAX_OBJECT_BYTES,
        opener: Optional[Callable[[urllib.request.Request, int], Any]] = None,
    ) -> None:
        self.bucket = str(bucket or "").strip()
        self.region = str(region or "").strip()
        self.access_key_id = str(access_key_id or "").strip()
        self.secret_access_key = str(secret_access_key or "").strip()
        self.endpoint = str(endpoint or "").strip().rstrip("/")
        clean_prefix = str(prefix or "").strip().strip("/")
        self.prefix = (clean_prefix + "/") if clean_prefix else ""
        self.path_style = bool(self.endpoint) if path_style is None else bool(path_style)
        self.session_token = str(session_token).strip() if session_token else None
        self.timeout = max(1, int(timeout))
        self.max_bytes = max(1, int(max_bytes))
        self._opener = opener

        if not self.bucket:
            raise ValueError("S3 bucket is required")
        if not self.region:
            raise ValueError("S3 region is required")
        if not self.access_key_id or not self.secret_access_key:
            raise ValueError("S3 access_key_id and secret_access_key are required")

    def _key(self, org_id: str, sha256: str) -> str:
        org, digest = _validate_key_parts(org_id, sha256)
        return "%s%s/%s/%s" % (self.prefix, org, digest[:2], digest)

    def _url(self, org_id: str, sha256: str) -> str:
        return sigv4.object_url(
            bucket=self.bucket,
            region=self.region,
            key=self._key(org_id, sha256),
            endpoint=self.endpoint,
            force_path_style=self.path_style,
        )

    def _request(
        self,
        method: str,
        url: str,
        *,
        payload: bytes = b"",
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, bytes]:
        signed_headers = sigv4.sign_aws_request(
            method,
            url,
            access_key=self.access_key_id,
            secret_key=self.secret_access_key,
            region=self.region,
            service="s3",
            headers=headers,
            payload=payload,
            session_token=self.session_token,
        )
        data = payload if method in ("PUT", "POST") else None
        request = urllib.request.Request(url, data=data, headers=signed_headers, method=method)
        opener = self._opener or open_url
        try:
            with opener(request, self.timeout) as response:
                status = int(getattr(response, "status", 200))
                if method == "HEAD":
                    return status, b""
                body = response.read(self.max_bytes + 1)
                if len(body) > self.max_bytes:
                    raise StorageError("The stored file exceeds the maximum allowed size")
                return status, body
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            if code == 404:
                raise NotFoundError("The stored file is missing")
            raise StorageError("Object store returned HTTP %d" % code) from exc
        except urllib.error.URLError as exc:
            raise StorageError("Could not reach object store: %s" % redact(str(exc.reason))) from exc
        except TimeoutError as exc:
            raise StorageError("Object store request timed out") from exc

    def exists(self, org_id: str, sha256: str) -> bool:
        url = self._url(org_id, sha256)
        try:
            status, _body = self._request("HEAD", url)
        except NotFoundError:
            return False
        return 200 <= status < 300

    def put(self, org_id: str, data: bytes) -> str:
        raw = bytes(data)
        digest = hashlib.sha256(raw).hexdigest()
        url = self._url(org_id, digest)
        if self.exists(org_id, digest):
            return digest
        status, _body = self._request(
            "PUT",
            url,
            payload=raw,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(raw)),
            },
        )
        if not (200 <= status < 300):
            raise StorageError("Object store rejected upload with HTTP %d" % status)
        return digest

    def open(self, org_id: str, sha256: str) -> BinaryIO:
        url = self._url(org_id, sha256)
        status, body = self._request("GET", url)
        if not (200 <= status < 300):
            raise StorageError("Object store returned HTTP %d on read" % status)
        if hashlib.sha256(body).hexdigest() != sha256:
            raise ChecksumMismatchError("The stored file does not match its recorded digest")
        return io.BytesIO(body)

    def presigned_get(
        self,
        org_id: str,
        sha256: str,
        *,
        filename: Optional[str] = None,
        content_type: Optional[str] = None,
        expires_seconds: int = 300,
    ) -> str:
        key = self._key(org_id, sha256)
        disposition = _content_disposition(filename) if filename else None
        return sigv4.presign_s3_get_url(
            self.endpoint,
            self.bucket,
            key,
            access_key=self.access_key_id,
            secret_key=self.secret_access_key,
            region=self.region,
            expires_seconds=expires_seconds,
            path_style=self.path_style,
            session_token=self.session_token,
            response_content_disposition=disposition,
            response_content_type=content_type,
        )


def files_dir(config: Dict[str, Any]) -> Path:
    """`storage.files_dir` from config; a relative path is under the project root."""
    configured = str((config.get("storage") or {}).get("files_dir") or DEFAULT_FILES_DIR)
    path = Path(configured).expanduser()
    return path if path.is_absolute() else PROJECT_ROOT / path


def _env_or_cfg(env: Mapping[str, str], env_name: str, cfg: Mapping[str, Any], cfg_key: str, default: str = "") -> str:
    env_val = env.get(env_name)
    if env_val is not None and env_val.strip():
        return env_val.strip()
    cfg_val = cfg.get(cfg_key)
    if cfg_val is not None and str(cfg_val).strip():
        return str(cfg_val).strip()
    return default


def build_file_store(
    config: Optional[Dict[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> FileStore:
    """Builds the configured `FileStore` (`local` by default, or `s3`)."""
    cfg = config or {}
    environ = os.environ if env is None else env
    storage_cfg = cfg.get("storage") or {}

    backend = _env_or_cfg(
        environ,
        "NULLEXPERT_STORAGE_BACKEND",
        storage_cfg,
        "backend",
        DEFAULT_STORAGE_BACKEND,
    ).lower()

    if backend == "local":
        return LocalFileStore(files_dir(cfg))

    if backend == "s3":
        s3_cfg = storage_cfg.get("s3") or {}
        bucket = _env_or_cfg(environ, "NULLEXPERT_S3_BUCKET", s3_cfg, "bucket")
        region = _env_or_cfg(environ, "NULLEXPERT_S3_REGION", s3_cfg, "region")
        endpoint = _env_or_cfg(environ, "NULLEXPERT_S3_ENDPOINT", s3_cfg, "endpoint")
        access_key_id = _env_or_cfg(environ, "NULLEXPERT_S3_ACCESS_KEY_ID", s3_cfg, "access_key_id")
        secret_env_var = str(s3_cfg.get("secret_access_key_env_var") or "NULLEXPERT_S3_SECRET_ACCESS_KEY").strip()
        secret_access_key = (
            (environ.get(secret_env_var) or "").strip()
            or (environ.get("NULLEXPERT_S3_SECRET_ACCESS_KEY") or "").strip()
        )
        session_token = _env_or_cfg(environ, "NULLEXPERT_S3_SESSION_TOKEN", s3_cfg, "session_token") or None
        prefix = _env_or_cfg(environ, "NULLEXPERT_S3_PREFIX", s3_cfg, "prefix")
        raw_path_style = _env_or_cfg(environ, "NULLEXPERT_S3_PATH_STYLE", s3_cfg, "path_style")
        path_style: Optional[bool]
        if not raw_path_style:
            path_style = None
        else:
            path_style = raw_path_style.lower() in ("1", "true", "yes")
        return S3FileStore(
            bucket=bucket,
            region=region,
            access_key_id=access_key_id,
            secret_access_key=secret_access_key,
            endpoint=endpoint,
            prefix=prefix,
            path_style=path_style,
            session_token=session_token,
        )

    raise ValueError("Unsupported storage backend '%s'. Expected 'local' or 's3'." % backend)


def from_config(config: Dict[str, Any]) -> FileStore:
    return build_file_store(config)
