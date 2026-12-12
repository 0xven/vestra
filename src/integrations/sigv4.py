"""Zero-dependency AWS Signature Version 4 (SigV4) request and presign helper.

Standard library only (`datetime`, `hashlib`, `hmac`, `re`, `urllib.parse`).
Shared by the AWS compliance connector and the S3 / Cloudflare R2 / MinIO
content-addressed file store.
"""

import hashlib
import hmac
import re
from datetime import datetime, timezone
from typing import Dict, List, Mapping, Optional, Tuple, Union
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

ALGORITHM = "AWS4-HMAC-SHA256"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
MAX_PRESIGN_SECONDS = 7 * 24 * 3600

_AMZ_DATE_RE = re.compile(r"^\d{8}T\d{6}Z$")
_WHITESPACE_RE = re.compile(r"\s+")


def _uri_encode(text: str, safe: str = "-_.~") -> str:
    """RFC 3986 percent-encoding with uppercase hex escapes."""
    return quote(str(text), safe=safe)


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    """Derives the 4-step AWS4 signing key."""
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _format_amz_date(value: Optional[Union[str, datetime]]) -> str:
    if value is None:
        return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if isinstance(value, datetime):
        dt = value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.strftime("%Y%m%dT%H%M%SZ")
    text = str(value).strip()
    if not _AMZ_DATE_RE.fullmatch(text):
        raise ValueError("amz_date must match YYYYMMDDTHHMMSSZ")
    return text


def _canonical_host(scheme: str, netloc: str) -> str:
    host = netloc.strip()
    if not host:
        raise ValueError("URL must include a host")
    lower_scheme = scheme.lower()
    if lower_scheme == "https" and host.endswith(":443"):
        host = host[:-4]
    elif lower_scheme == "http" and host.endswith(":80"):
        host = host[:-3]
    return host


def _canonical_uri(raw_path: str) -> str:
    if not raw_path:
        return "/"
    segments = raw_path.split("/")
    encoded = [_uri_encode(unquote(segment), safe="-_.~") for segment in segments]
    canonical = "/".join(encoded)
    return canonical if canonical.startswith("/") else "/" + canonical


def _canonical_query(pairs: List[Tuple[str, str]]) -> str:
    encoded = [(_uri_encode(key), _uri_encode(value)) for key, value in pairs]
    encoded.sort(key=lambda item: (item[0], item[1]))
    return "&".join("%s=%s" % (key, value) for key, value in encoded)


def _normalize_header_value(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", str(value).strip())


def _canonical_headers(header_map: Mapping[str, str]) -> Tuple[str, str]:
    merged: Dict[str, List[str]] = {}
    for key, value in header_map.items():
        lowered = str(key).strip().lower()
        if not lowered or lowered == "authorization":
            continue
        merged.setdefault(lowered, []).append(_normalize_header_value(value))
    sorted_keys = sorted(merged.keys())
    canonical = "".join("%s:%s\n" % (key, ",".join(merged[key])) for key in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    return canonical, signed_headers


def _payload_bytes(payload: Union[bytes, bytearray, str, None]) -> bytes:
    if payload is None:
        return b""
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return bytes(payload)


def sign_aws_request(
    method: str,
    url: str,
    *,
    access_key: str,
    secret_key: str,
    region: str,
    service: str,
    headers: Optional[Mapping[str, str]] = None,
    payload: Union[bytes, bytearray, str] = b"",
    session_token: Optional[str] = None,
    amz_date: Optional[Union[str, datetime]] = None,
) -> Dict[str, str]:
    """Signs an HTTP request with AWS Signature Version 4.

    Returns a new headers mapping containing the caller headers along with
    `Host`, `X-Amz-Date`, `X-Amz-Content-Sha256`, optional
    `X-Amz-Security-Token`, and `Authorization`.
    """
    if not access_key or not secret_key:
        raise ValueError("access_key and secret_key are required")
    if not region or not service:
        raise ValueError("region and service are required")

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("URL must use http or https")

    http_method = str(method).strip().upper()
    if not http_method:
        raise ValueError("HTTP method is required")

    host = _canonical_host(parsed.scheme, parsed.netloc)
    formatted_date = _format_amz_date(amz_date)
    date_stamp = formatted_date[:8]

    # Preserve caller headers while avoiding duplicate case-insensitive keys
    # for headers managed by SigV4.
    managed_lower = {
        "host",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
        "authorization",
    }
    explicit_payload_hash: Optional[str] = None
    output_headers: Dict[str, str] = {}
    if headers:
        for key, value in headers.items():
            lowered = str(key).strip().lower()
            if lowered == "x-amz-content-sha256":
                explicit_payload_hash = str(value).strip()
            elif lowered not in managed_lower:
                output_headers[str(key)] = str(value)

    payload_hash = explicit_payload_hash or hashlib.sha256(_payload_bytes(payload)).hexdigest()

    output_headers["Host"] = host
    output_headers["X-Amz-Date"] = formatted_date
    output_headers["X-Amz-Content-Sha256"] = payload_hash
    if session_token:
        output_headers["X-Amz-Security-Token"] = session_token

    canonical_uri = _canonical_uri(parsed.path)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    canonical_query = _canonical_query(query_pairs)
    canonical_headers, signed_headers = _canonical_headers(output_headers)

    canonical_request = "\n".join([
        http_method,
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = "%s/%s/%s/aws4_request" % (date_stamp, region, service)
    string_to_sign = "\n".join([
        ALGORITHM,
        formatted_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _signing_key(secret_key, date_stamp, region, service)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    output_headers["Authorization"] = (
        "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s"
        % (ALGORITHM, access_key, credential_scope, signed_headers, signature)
    )
    return output_headers


def sign_headers(
    method: str,
    url: str,
    headers: Optional[Mapping[str, str]] = None,
    payload: Union[bytes, bytearray, str] = b"",
    *,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    service: str = "s3",
    session_token: Optional[str] = None,
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, str]:
    """Alias for `sign_aws_request` using AWS credential parameter names."""
    return sign_aws_request(
        method,
        url,
        access_key=access_key_id,
        secret_key=secret_access_key,
        region=region,
        service=service,
        headers=headers,
        payload=payload,
        session_token=session_token,
        amz_date=now,
    )


def sign_request(
    method: str,
    url: str,
    headers: Optional[Mapping[str, str]] = None,
    payload: Union[bytes, bytearray, str] = b"",
    *,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    service: str = "s3",
    session_token: Optional[str] = None,
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, str]:
    """Compatibility wrapper over `sign_headers` for AWS service clients."""
    return sign_headers(
        method,
        url,
        headers=headers,
        payload=payload,
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        region=region,
        service=service,
        session_token=session_token,
        now=now,
    )


def object_url(
    bucket: str,
    region: str,
    key: str,
    endpoint: str = "",
    force_path_style: bool = True,
) -> str:
    """Constructs an S3, Cloudflare R2, or MinIO object URL.

    Uses path-style addressing (`{endpoint}/{bucket}/{key}`) when `endpoint` is
    set and `force_path_style` is True, or virtual-hosted addressing
    (`https://{bucket}.s3.{region}.amazonaws.com/{key}`) on standard AWS S3.
    """
    clean_bucket = str(bucket).strip().strip("/")
    if not clean_bucket:
        raise ValueError("bucket is required")
    clean_key = str(key).lstrip("/")
    if not clean_key:
        raise ValueError("key is required")
    encoded_key = "/".join(_uri_encode(segment) for segment in clean_key.split("/"))
    encoded_bucket = _uri_encode(clean_bucket)

    base = str(endpoint or "").strip().rstrip("/")
    if base:
        if "://" not in base:
            base = "https://" + base
        parsed = urlsplit(base)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError("endpoint must be a valid http or https URL")
        base_path = parsed.path.rstrip("/")
        if force_path_style:
            path = "%s/%s/%s" % (base_path, encoded_bucket, encoded_key)
            return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        netloc = "%s.%s" % (clean_bucket, parsed.netloc)
        path = "%s/%s" % (base_path, encoded_key)
        return urlunsplit((parsed.scheme, netloc, path, "", ""))

    clean_region = str(region or "").strip()
    if not clean_region:
        raise ValueError("region is required when endpoint is not provided")
    if force_path_style:
        return "https://s3.%s.amazonaws.com/%s/%s" % (clean_region, encoded_bucket, encoded_key)
    return "https://%s.s3.%s.amazonaws.com/%s" % (clean_bucket, clean_region, encoded_key)


def presign_get(
    url: str,
    *,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    service: str = "s3",
    expires_seconds: int = 300,
    response_content_disposition: Optional[str] = None,
    response_content_type: Optional[str] = None,
    session_token: Optional[str] = None,
    now: Optional[Union[str, datetime]] = None,
) -> str:
    """Produces a SigV4 query-authenticated presigned GET URL."""
    if not access_key_id or not secret_access_key:
        raise ValueError("access_key_id and secret_access_key are required")
    if not region or not service:
        raise ValueError("region and service are required")
    expires = int(expires_seconds)
    if expires < 1 or expires > MAX_PRESIGN_SECONDS:
        raise ValueError("expires_seconds must be between 1 and %d" % MAX_PRESIGN_SECONDS)

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("URL must use http or https")

    host = _canonical_host(parsed.scheme, parsed.netloc)
    formatted_date = _format_amz_date(now)
    date_stamp = formatted_date[:8]
    credential_scope = "%s/%s/%s/aws4_request" % (date_stamp, region, service)

    query_pairs = list(parse_qsl(parsed.query, keep_blank_values=True))
    query_pairs.extend([
        ("X-Amz-Algorithm", ALGORITHM),
        ("X-Amz-Credential", "%s/%s" % (access_key_id, credential_scope)),
        ("X-Amz-Date", formatted_date),
        ("X-Amz-Expires", str(expires)),
        ("X-Amz-SignedHeaders", "host"),
    ])
    if session_token:
        query_pairs.append(("X-Amz-Security-Token", session_token))
    if response_content_disposition:
        query_pairs.append(("response-content-disposition", response_content_disposition))
    if response_content_type:
        query_pairs.append(("response-content-type", response_content_type))

    canonical_uri = _canonical_uri(parsed.path)
    canonical_query = _canonical_query(query_pairs)
    canonical_headers = "host:%s\n" % host.lower()
    canonical_request = "\n".join([
        "GET",
        canonical_uri,
        canonical_query,
        canonical_headers,
        "host",
        UNSIGNED_PAYLOAD,
    ])
    string_to_sign = "\n".join([
        ALGORITHM,
        formatted_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _signing_key(secret_access_key, date_stamp, region, service)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    final_query = "%s&X-Amz-Signature=%s" % (canonical_query, signature)
    return urlunsplit((parsed.scheme, parsed.netloc, canonical_uri, final_query, ""))


def presign_s3_get_url(
    endpoint_url: str,
    bucket: str,
    key: str,
    *,
    access_key: str,
    secret_key: str,
    region: str,
    expires_seconds: int = 300,
    path_style: bool = True,
    session_token: Optional[str] = None,
    response_content_disposition: Optional[str] = None,
    response_content_type: Optional[str] = None,
    amz_date: Optional[Union[str, datetime]] = None,
) -> str:
    """Builds an S3/R2/MinIO object URL and signs it as a presigned GET URL."""
    target_url = object_url(
        bucket=bucket,
        region=region,
        key=key,
        endpoint=endpoint_url,
        force_path_style=path_style,
    )
    return presign_get(
        target_url,
        access_key_id=access_key,
        secret_access_key=secret_key,
        region=region,
        service="s3",
        expires_seconds=expires_seconds,
        response_content_disposition=response_content_disposition,
        response_content_type=response_content_type,
        session_token=session_token,
        now=amz_date,
    )
