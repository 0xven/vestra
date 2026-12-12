"""Amazon Web Services (AWS) read-only compliance connector.

Uses Python standard library only (urllib.request, xml.etree.ElementTree,
hmac, hashlib) with AWS Signature Version 4 (SigV4) request signing.

Read-only AWS API actions used:
  STS:        GetCallerIdentity (connection probe)
  IAM:        GetAccountSummary, ListUsers, ListMFADevices
  S3:         ListAllMyBuckets, GetPublicAccessBlock
  CloudTrail: DescribeTrails, GetTrailStatus
  RDS:        DescribeDBInstances

Every HTTP request executes through `src.integrations.http.open_url`, which
refuses 3xx redirects so signed Authorization headers are never forwarded,
enforces HTTPS, bounds response size to 32 MiB, and scrubs credential material
from every error message.
"""

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from src.integrations import http as http_module
from src.integrations.base import (
    CredentialError,
    IntegrationError,
    ProviderNotConfiguredError,
    ProviderSpec,
)
from src.integrations.http import (
    MAX_RESPONSE_BYTES,
    MAX_RETRY_AFTER_SECONDS,
    RETRYABLE_STATUS,
    RateLimitError,
    redact,
)

AWS_SPEC = ProviderSpec(
    id="aws",
    name="AWS",
    vendor="Amazon Web Services, Inc.",
    docs_url="https://docs.aws.amazon.com/IAM/latest/APIReference/welcome.html",
    auth="aws_sigv4",
    api_root="https://sts.amazonaws.com",
    required_scopes=[
        "iam:GetAccountSummary",
        "iam:ListUsers",
        "iam:ListMFADevices",
        "s3:ListAllMyBuckets",
        "s3:GetPublicAccessBlock",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "rds:DescribeDBInstances",
    ],
    capabilities=[
        "IAM root and console user MFA posture",
        "S3 bucket Block Public Access configuration",
        "CloudTrail multi-region audit logging status",
        "RDS storage encryption posture",
    ],
    required_env=["NULLEXPERT_AWS_SECRET_ACCESS_KEY"],
    required_config=["region", "access_key_id"],
)

# Registry alias matching sibling provider modules (cloudflare.SPEC, github.SPEC).
SPEC = AWS_SPEC
SECRET_FIELD = "secret_access_key"
DEFAULT_SECRET_ENV_VAR = "NULLEXPERT_AWS_SECRET_ACCESS_KEY"
USER_AGENT = "Vestra-Compliance/2.0"

# Hard ceiling on paginated AWS responses. Exceeding it fails visibly instead of
# evaluating a partial inventory.
MAX_PAGES = 50
# S3 virtual-hosted bucket labels must be lowercase alphanumeric and hyphens.
_DNS_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
_SAFE_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
_ACCESS_KEY_RE = re.compile(r"^[A-Z0-9]{16,128}$")

_AWS_AUTH_ERROR_CODES = frozenset({
    "AccessDenied",
    "AccessDeniedException",
    "AuthFailure",
    "ExpiredToken",
    "ExpiredTokenException",
    "IncompleteSignature",
    "InvalidAccessKeyId",
    "InvalidClientTokenId",
    "InvalidSignatureException",
    "MissingAuthenticationToken",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
})
_AWS_THROTTLE_ERROR_CODES = frozenset({
    "RequestLimitExceeded",
    "SlowDown",
    "ThrottledException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
})

_SIGV4_REDACT_PATTERNS = (
    re.compile(r"(?i)AWS4-HMAC-SHA256\s+[^\r\n]+"),
    re.compile(r"(?i)(Signature=)[^\s,&]+"),
    re.compile(r"(?i)(Credential=)[^\s,&]+"),
    re.compile(r"(?i)(X-Amz-Security-Token\s*[:=]\s*)[^\s,&\r\n]+"),
    re.compile(r"(?i)(X-Amz-Signature=)[^\s,&]+"),
)


def _uri_encode(value: str, safe: str = "-_.~") -> str:
    """RFC 3986 percent-encoding required by AWS Signature Version 4."""
    return urllib.parse.quote(str(value), safe=safe)


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_access_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def sign_aws_request(
    method: str,
    url: str,
    *,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    service: str,
    headers: Optional[Mapping[str, str]] = None,
    payload: bytes = b"",
    session_token: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, str]:
    """Compute AWS Signature Version 4 headers for an HTTPS request.

    Returns a header dictionary suitable for `urllib.request.Request`.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise IntegrationError("Refusing a non-HTTPS AWS request", kind="insecure_transport")

    timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = timestamp.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = timestamp.strftime("%Y%m%d")

    body_bytes = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    raw_path = parsed.path or "/"
    canonical_uri = "/".join(_uri_encode(urllib.parse.unquote(seg), safe="-_.~") for seg in raw_path.split("/"))
    if not canonical_uri.startswith("/"):
        canonical_uri = "/" + canonical_uri

    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    encoded_pairs = sorted(
        (_uri_encode(k, safe="-_.~"), _uri_encode(v, safe="-_.~"))
        for k, v in query_pairs
    )
    canonical_querystring = "&".join("%s=%s" % (k, v) for k, v in encoded_pairs)

    out_headers: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        if v is not None:
            out_headers[str(k)] = str(v)

    lowered: Dict[str, str] = {k.lower(): re.sub(r"\s+", " ", v.strip()) for k, v in out_headers.items()}
    lowered["host"] = parsed.netloc.lower()
    lowered["x-amz-content-sha256"] = payload_hash
    lowered["x-amz-date"] = amz_date
    if session_token:
        lowered["x-amz-security-token"] = session_token.strip()

    sorted_headers = sorted(lowered.items())
    canonical_headers = "".join("%s:%s\n" % (k, v) for k, v in sorted_headers)
    signed_headers = ";".join(k for k, _ in sorted_headers)

    canonical_request = "\n".join([
        method.upper(),
        canonical_uri,
        canonical_querystring,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = "%s/%s/%s/aws4_request" % (date_stamp, region, service)
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _signing_key(secret_access_key, date_stamp, region, service)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    final_headers = dict(out_headers)
    final_headers["Host"] = parsed.netloc
    final_headers["X-Amz-Date"] = amz_date
    final_headers["X-Amz-Content-Sha256"] = payload_hash
    if session_token:
        final_headers["X-Amz-Security-Token"] = session_token.strip()
    final_headers["Authorization"] = (
        "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"
        % (access_key_id, credential_scope, signed_headers, signature)
    )
    return final_headers


def _redact_aws(
    text: str,
    secret_access_key: Optional[str] = None,
    session_token: Optional[str] = None,
) -> str:
    """Scrub exact AWS secrets, session tokens, and SigV4 headers from errors."""
    cleaned = str(text or "")
    for secret in (secret_access_key, session_token):
        if secret:
            variants = {secret, secret.strip(), urllib.parse.quote(secret, safe="")}
            for variant in sorted((v for v in variants if v), key=len, reverse=True):
                cleaned = cleaned.replace(variant, "[redacted]")
    for pattern in _SIGV4_REDACT_PATTERNS:
        if pattern.groups:
            cleaned = pattern.sub(r"\1[redacted]", cleaned)
        else:
            cleaned = pattern.sub("[redacted]", cleaned)
    return redact(cleaned)


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _parse_xml(body: bytes, *, context: str) -> ET.Element:
    """Parse an AWS XML body safely, refusing DTD declarations."""
    if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
        raise IntegrationError(
            "Refusing XML response with DTD or entity declarations from AWS %s" % context,
            kind="malformed_response",
        )
    try:
        return ET.fromstring(body)
    except ET.ParseError as exc:
        raise IntegrationError(
            "AWS %s returned invalid XML: %s" % (context, redact(str(exc))),
            kind="malformed_response",
        ) from exc


def _find_child(elem: ET.Element, name: str) -> Optional[ET.Element]:
    for child in elem:
        if _local_tag(child.tag) == name:
            return child
    return None


def _find_descendant(elem: ET.Element, name: str) -> Optional[ET.Element]:
    for node in elem.iter():
        if _local_tag(node.tag) == name:
            return node
    return None


def _descendant_or(elem: ET.Element, name: str) -> ET.Element:
    found = _find_descendant(elem, name)
    return found if found is not None else elem


def _find_all_descendants(elem: ET.Element, name: str) -> List[ET.Element]:
    return [node for node in elem.iter() if _local_tag(node.tag) == name]


def _child_text(elem: ET.Element, name: str) -> Optional[str]:
    child = _find_child(elem, name)
    if child is None or child.text is None:
        return None
    text = child.text.strip()
    return text if text else None


def _parse_xml_bool(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() == "true"


def _extract_aws_error(body: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Extract (code, message) from either an AWS XML or JSON error body."""
    if not body:
        return None, None
    stripped = body.lstrip()
    if stripped.startswith(b"{"):
        try:
            payload = json.loads(stripped.decode("utf-8", errors="replace"))
        except ValueError:
            return None, None
        if isinstance(payload, dict):
            raw_code = str(payload.get("__type") or payload.get("code") or payload.get("Code") or "")
            if "#" in raw_code:
                raw_code = raw_code.rsplit("#", 1)[1]
            message = payload.get("message") or payload.get("Message")
            return (raw_code or None), (str(message) if message else None)
        return None, None

    if stripped.startswith(b"<") and b"<!DOCTYPE" not in stripped and b"<!ENTITY" not in stripped:
        try:
            root = ET.fromstring(stripped)
        except ET.ParseError:
            return None, None
        code_el = _find_descendant(root, "Code")
        msg_el = _find_descendant(root, "Message")
        code = code_el.text.strip() if code_el is not None and code_el.text else None
        msg = msg_el.text.strip() if msg_el is not None and msg_el.text else None
        return code, msg

    return None, None


def _validate_region(region: str) -> str:
    cleaned = str(region or "").strip().lower()
    if not _REGION_RE.match(cleaned):
        raise ProviderNotConfiguredError(
            "AWS region must be a valid region code such as us-east-1."
        )
    return cleaned


def _validate_access_key_id(access_key_id: str) -> str:
    cleaned = str(access_key_id or "").strip()
    if not cleaned or not _ACCESS_KEY_RE.match(cleaned):
        raise ProviderNotConfiguredError(
            "AWS access_key_id must be a valid IAM access key identifier."
        )
    return cleaned


def _validate_account_id(account_id: Optional[str]) -> Optional[str]:
    if account_id is None or not str(account_id).strip():
        return None
    cleaned = str(account_id).strip()
    if not _ACCOUNT_ID_RE.match(cleaned):
        raise ProviderNotConfiguredError("AWS account_id must be a 12-digit numeric identifier.")
    return cleaned


class AwsClient:
    """Strictly read-only AWS compliance API client using SigV4 over stdlib urllib."""

    def __init__(
        self,
        *,
        region: str,
        access_key_id: str,
        secret_access_key: Optional[str] = None,
        secret_env_var: str = DEFAULT_SECRET_ENV_VAR,
        session_token: Optional[str] = None,
        account_id: Optional[str] = None,
        timeout: int = 30,
        max_attempts: int = 3,
        sleep: Callable[[float], None] = time.sleep,
        clock: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.region = _validate_region(region)
        self.access_key_id = _validate_access_key_id(access_key_id)
        self.account_id = _validate_account_id(account_id)

        resolved_secret = secret_access_key
        resolved_session = session_token.strip() if isinstance(session_token, str) and session_token.strip() else None

        if resolved_secret is None:
            resolved_secret = os.environ.get(secret_env_var, "")
        resolved_secret_str = str(resolved_secret or "").strip()
        if "\n" in resolved_secret_str:
            parts = [part.strip() for part in resolved_secret_str.splitlines() if part.strip()]
            resolved_secret_str = parts[0] if parts else ""
            if len(parts) > 1 and not resolved_session:
                resolved_session = parts[1]

        if not resolved_secret_str:
            raise ProviderNotConfiguredError(
                "AWS is not configured. Provide a credential or set %s." % secret_env_var
            )

        self._secret_access_key = resolved_secret_str
        self._session_token = resolved_session
        self.timeout = timeout
        self.max_attempts = max(1, int(max_attempts))
        self._sleep = sleep
        self._clock = clock

    def _safe_error(self, text: str) -> str:
        return _redact_aws(text, self._secret_access_key, self._session_token)

    def _request(
        self,
        method: str,
        url: str,
        *,
        service: str,
        signing_region: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        payload: bytes = b"",
        allow_404_codes: Tuple[str, ...] = (),
    ) -> Tuple[int, bytes, Any]:
        if not url.lower().startswith("https://"):
            raise IntegrationError("Refusing a non-HTTPS AWS request", kind="insecure_transport")

        base_headers = {"User-Agent": USER_AGENT}
        if headers:
            base_headers.update(headers)

        sig_region = signing_region or self.region
        last_error: Optional[IntegrationError] = None
        rate_limit_retried = False
        attempt = 0

        while attempt < self.max_attempts:
            attempt += 1
            now = self._clock() if self._clock else None
            signed_headers = sign_aws_request(
                method,
                url,
                access_key_id=self.access_key_id,
                secret_access_key=self._secret_access_key,
                region=sig_region,
                service=service,
                headers=base_headers,
                payload=payload,
                session_token=self._session_token,
                now=now,
            )
            request = urllib.request.Request(
                url,
                data=payload if method.upper() == "POST" else None,
                headers=signed_headers,
                method=method.upper(),
            )
            try:
                with http_module.open_url(request, self.timeout) as response:
                    body = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise IntegrationError(
                            "AWS %s response exceeded the 32 MiB safety limit" % service,
                            kind="response_too_large",
                        )
                    return int(getattr(response, "status", 200)), body, getattr(response, "headers", None)
            except urllib.error.HTTPError as exc:
                err_body = b""
                try:
                    err_body = exc.read(65536) if hasattr(exc, "read") else b""
                except Exception:
                    err_body = b""
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
                err_code, err_msg = _extract_aws_error(err_body)

                if exc.code == 404 and err_code in allow_404_codes:
                    return 404, err_body, getattr(exc, "headers", None)

                if exc.code == 429 or err_code in _AWS_THROTTLE_ERROR_CODES:
                    wait = self._retry_after(exc)
                    if wait is not None and wait <= MAX_RETRY_AFTER_SECONDS and not rate_limit_retried:
                        rate_limit_retried = True
                        self._sleep(wait)
                        attempt -= 1
                        continue
                    raise RateLimitError(
                        "AWS %s rate limit reached (HTTP %d); retry later." % (service, exc.code),
                        status=exc.code,
                    ) from exc

                if exc.code in (401, 403) or err_code in _AWS_AUTH_ERROR_CODES:
                    detail = "%s: %s" % (err_code, err_msg) if err_code and err_msg else (err_code or err_msg or "access denied")
                    raise CredentialError(
                        "AWS %s rejected the credential (HTTP %d): %s"
                        % (service, exc.code, self._safe_error(detail))
                    ) from exc

                detail = "%s: %s" % (err_code, err_msg) if err_code and err_msg else (err_code or err_msg or "HTTP %d" % exc.code)
                last_error = IntegrationError(
                    "AWS %s returned HTTP %d: %s" % (service, exc.code, self._safe_error(detail)),
                    kind="http_error",
                    status=exc.code,
                )
                if exc.code not in RETRYABLE_STATUS:
                    raise last_error from exc
            except urllib.error.URLError as exc:
                last_error = IntegrationError(
                    "Could not reach AWS %s: %s" % (service, self._safe_error(str(exc.reason))),
                    kind="network_error",
                )
            except TimeoutError:
                last_error = IntegrationError("AWS %s request timed out" % service, kind="timeout")

            if attempt < self.max_attempts:
                self._sleep(min(2 ** attempt, 8))

        raise last_error or IntegrationError("AWS %s request failed" % service, kind="unknown_error")

    @staticmethod
    def _retry_after(exc: urllib.error.HTTPError) -> Optional[int]:
        headers = getattr(exc, "headers", None)
        if headers is None:
            return None
        try:
            for key in headers.keys():
                if str(key).lower() == "retry-after":
                    return max(0, int(str(headers[key]).strip()))
        except (AttributeError, ValueError):
            return None
        return None

    def _query_xml(
        self,
        *,
        endpoint: str,
        service: str,
        signing_region: str,
        params: Mapping[str, str],
    ) -> ET.Element:
        query = urllib.parse.urlencode(sorted((str(k), str(v)) for k, v in params.items()))
        url = "%s/?%s" % (endpoint.rstrip("/"), query)
        _status, body, _headers = self._request(
            "GET",
            url,
            service=service,
            signing_region=signing_region,
            headers={"Accept": "application/xml"},
        )
        return _parse_xml(body, context=service)

    def _json_rpc(
        self,
        *,
        endpoint: str,
        service: str,
        target: str,
        body: Dict[str, Any],
    ) -> Dict[str, Any]:
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        _status, raw, _headers = self._request(
            "POST",
            endpoint.rstrip("/") + "/",
            service=service,
            signing_region=self.region,
            headers={
                "Content-Type": "application/x-amz-json-1.1",
                "Accept": "application/json",
                "X-Amz-Target": target,
            },
            payload=encoded,
        )
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrationError(
                "AWS %s returned invalid JSON: %s" % (service, self._safe_error(str(exc))),
                kind="malformed_response",
            ) from exc
        if not isinstance(parsed, dict):
            raise IntegrationError(
                "Expected a JSON object from AWS %s" % service,
                kind="malformed_response",
            )
        return parsed

    def probe_identity(self) -> Dict[str, Any]:
        """Read-only connection probe via STS GetCallerIdentity."""
        root = self._query_xml(
            endpoint="https://sts.%s.amazonaws.com" % self.region,
            service="sts",
            signing_region=self.region,
            params={"Action": "GetCallerIdentity", "Version": "2011-06-15"},
        )
        result = _descendant_or(root, "GetCallerIdentityResult")
        account = _child_text(result, "Account")
        arn = _child_text(result, "Arn")
        user_id = _child_text(result, "UserId")
        if not account or not arn:
            raise IntegrationError(
                "AWS STS GetCallerIdentity returned an incomplete identity response",
                kind="malformed_response",
            )
        return {
            "account": account,
            "arn": arn,
            "user_id": user_id or "",
            "region": self.region,
        }

    def _iam_get_account_summary(self) -> Dict[str, int]:
        root = self._query_xml(
            endpoint="https://iam.amazonaws.com",
            service="iam",
            signing_region="us-east-1",
            params={"Action": "GetAccountSummary", "Version": "2010-05-08"},
        )
        summary: Dict[str, int] = {}
        for entry in _find_all_descendants(root, "entry"):
            key = _child_text(entry, "key")
            raw_val = _child_text(entry, "value")
            if key is not None and raw_val is not None:
                try:
                    summary[key] = int(raw_val)
                except ValueError:
                    continue
        if "AccountMFAEnabled" not in summary:
            raise IntegrationError(
                "AWS IAM GetAccountSummary did not include AccountMFAEnabled",
                kind="malformed_response",
            )
        return summary

    def _iam_list_users(self) -> List[Dict[str, Any]]:
        users: List[Dict[str, Any]] = []
        marker: Optional[str] = None
        for _page in range(MAX_PAGES):
            params: Dict[str, str] = {"Action": "ListUsers", "Version": "2010-05-08", "MaxItems": "100"}
            if marker:
                params["Marker"] = marker
            root = self._query_xml(
                endpoint="https://iam.amazonaws.com",
                service="iam",
                signing_region="us-east-1",
                params=params,
            )
            users_container = _find_descendant(root, "Users")
            if users_container is not None:
                for member in users_container:
                    if _local_tag(member.tag) != "member":
                        continue
                    user_name = _child_text(member, "UserName")
                    if not user_name:
                        continue
                    password_last_used = _child_text(member, "PasswordLastUsed")
                    users.append({
                        "user_name": user_name,
                        "user_id": _child_text(member, "UserId") or "",
                        "arn": _child_text(member, "Arn") or "",
                        "password_last_used": password_last_used,
                        "console_access": bool(password_last_used),
                    })
            result_el = _descendant_or(root, "ListUsersResult")
            truncated = _parse_xml_bool(_child_text(result_el, "IsTruncated"))
            next_marker = _child_text(result_el, "Marker")
            if not truncated:
                return users
            if not next_marker:
                raise IntegrationError(
                    "AWS IAM ListUsers reported truncation without a pagination marker",
                    kind="malformed_response",
                )
            marker = next_marker
        raise IntegrationError(
            "AWS IAM ListUsers exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def _iam_list_mfa_devices(self, user_name: str) -> List[str]:
        devices: List[str] = []
        marker: Optional[str] = None
        for _page in range(MAX_PAGES):
            params: Dict[str, str] = {
                "Action": "ListMFADevices",
                "Version": "2010-05-08",
                "UserName": user_name,
            }
            if marker:
                params["Marker"] = marker
            root = self._query_xml(
                endpoint="https://iam.amazonaws.com",
                service="iam",
                signing_region="us-east-1",
                params=params,
            )
            mfa_container = _find_descendant(root, "MFADevices")
            if mfa_container is not None:
                for member in mfa_container:
                    if _local_tag(member.tag) != "member":
                        continue
                    serial = _child_text(member, "SerialNumber")
                    if serial:
                        devices.append(serial)
            result_el = _descendant_or(root, "ListMFADevicesResult")
            truncated = _parse_xml_bool(_child_text(result_el, "IsTruncated"))
            next_marker = _child_text(result_el, "Marker")
            if not truncated:
                return devices
            if not next_marker:
                raise IntegrationError(
                    "AWS IAM ListMFADevices reported truncation without a marker",
                    kind="malformed_response",
                )
            marker = next_marker
        raise IntegrationError(
            "AWS IAM ListMFADevices exceeded %d pages for user %s" % (MAX_PAGES, user_name),
            kind="pagination_limit",
        )

    def get_iam_mfa_summary(self) -> Dict[str, Any]:
        """Return root MFA posture plus IAM user console access and MFA status."""
        summary = self._iam_get_account_summary()
        raw_users = self._iam_list_users()
        users: List[Dict[str, Any]] = []
        for user in raw_users:
            devices = self._iam_list_mfa_devices(user["user_name"])
            users.append({
                "user_name": user["user_name"],
                "user_id": user["user_id"],
                "arn": user["arn"],
                "password_last_used": user["password_last_used"],
                "console_access": bool(user["console_access"]),
                "mfa_enabled": len(devices) > 0,
                "mfa_device_count": len(devices),
            })
        return {
            "account_id": self.account_id,
            "root_mfa_enabled": summary.get("AccountMFAEnabled", 0) == 1,
            "root_access_keys_present": int(summary.get("AccountAccessKeysPresent", 0)),
            "summary": {
                "AccountMFAEnabled": int(summary.get("AccountMFAEnabled", 0)),
                "AccountAccessKeysPresent": int(summary.get("AccountAccessKeysPresent", 0)),
                "Users": int(summary.get("Users", len(users))),
            },
            "users": users,
        }

    def _s3_list_buckets(self) -> List[Dict[str, Any]]:
        _status, body, _headers = self._request(
            "GET",
            "https://s3.amazonaws.com/",
            service="s3",
            signing_region="us-east-1",
            headers={"Accept": "application/xml"},
        )
        root = _parse_xml(body, context="s3")
        buckets_el = _find_descendant(root, "Buckets")
        if buckets_el is None and _local_tag(root.tag) != "ListAllMyBucketsResult":
            raise IntegrationError(
                "AWS S3 ListAllMyBuckets returned an unexpected XML document",
                kind="malformed_response",
            )
        buckets: List[Dict[str, Any]] = []
        if buckets_el is not None:
            for bucket_el in buckets_el:
                if _local_tag(bucket_el.tag) != "Bucket":
                    continue
                name = _child_text(bucket_el, "Name")
                if not name:
                    continue
                buckets.append({
                    "bucket": name,
                    "creation_date": _child_text(bucket_el, "CreationDate"),
                })
        return buckets

    def _s3_public_access_url(self, bucket: str) -> str:
        if not _SAFE_BUCKET_RE.match(bucket):
            raise IntegrationError(
                "Refusing invalid S3 bucket name '%s'" % redact(bucket),
                kind="malformed_response",
            )
        if _DNS_BUCKET_RE.match(bucket):
            return "https://%s.s3.%s.amazonaws.com/?publicAccessBlock" % (bucket, self.region)
        return "https://s3.%s.amazonaws.com/%s?publicAccessBlock" % (self.region, _uri_encode(bucket))

    def _s3_get_public_access_block(self, bucket: str) -> Dict[str, Any]:
        url = self._s3_public_access_url(bucket)
        status, body, _headers = self._request(
            "GET",
            url,
            service="s3",
            signing_region=self.region,
            headers={"Accept": "application/xml"},
            allow_404_codes=("NoSuchPublicAccessBlockConfiguration",),
        )
        if status == 404:
            return {
                "configured": False,
                "block_public_acls": False,
                "ignore_public_acls": False,
                "block_public_policy": False,
                "restrict_public_buckets": False,
            }
        root = _parse_xml(body, context="s3")
        return {
            "configured": True,
            "block_public_acls": _parse_xml_bool(_child_text(root, "BlockPublicAcls")),
            "ignore_public_acls": _parse_xml_bool(_child_text(root, "IgnorePublicAcls")),
            "block_public_policy": _parse_xml_bool(_child_text(root, "BlockPublicPolicy")),
            "restrict_public_buckets": _parse_xml_bool(_child_text(root, "RestrictPublicBuckets")),
        }

    def list_s3_public_access(self) -> List[Dict[str, Any]]:
        """List every S3 bucket together with its Block Public Access flags."""
        buckets = self._s3_list_buckets()
        results: List[Dict[str, Any]] = []
        for entry in buckets:
            bucket_name = entry["bucket"]
            block = self._s3_get_public_access_block(bucket_name)
            results.append({
                "bucket": bucket_name,
                "creation_date": entry.get("creation_date"),
                "configured": block["configured"],
                "block_public_acls": block["block_public_acls"],
                "ignore_public_acls": block["ignore_public_acls"],
                "block_public_policy": block["block_public_policy"],
                "restrict_public_buckets": block["restrict_public_buckets"],
            })
        return results

    def list_cloudtrails(self) -> List[Dict[str, Any]]:
        """List CloudTrail trails and live logging status in the configured region."""
        endpoint = "https://cloudtrail.%s.amazonaws.com" % self.region
        described = self._json_rpc(
            endpoint=endpoint,
            service="cloudtrail",
            target="com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails",
            body={"includeShadowTrails": True},
        )
        raw_trails = described.get("trailList")
        if raw_trails is None:
            raw_trails = []
        if not isinstance(raw_trails, list):
            raise IntegrationError(
                "AWS CloudTrail DescribeTrails did not return a trailList array",
                kind="malformed_response",
            )

        trails: List[Dict[str, Any]] = []
        for trail in raw_trails:
            if not isinstance(trail, dict):
                continue
            name = str(trail.get("Name") or "")
            trail_arn = str(trail.get("TrailARN") or "")
            lookup_name = trail_arn or name
            if not lookup_name:
                continue
            status = self._json_rpc(
                endpoint=endpoint,
                service="cloudtrail",
                target="com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.GetTrailStatus",
                body={"Name": lookup_name},
            )
            trails.append({
                "name": name or trail_arn,
                "trail_arn": trail_arn,
                "home_region": str(trail.get("HomeRegion") or self.region),
                "s3_bucket_name": trail.get("S3BucketName"),
                "is_multi_region": bool(trail.get("IsMultiRegionTrail") is True),
                "is_logging": bool(status.get("IsLogging") is True),
                "log_file_validation_enabled": bool(trail.get("LogFileValidationEnabled") is True),
                "latest_delivery_time": status.get("LatestDeliveryTime"),
            })
        return trails

    def list_rds_instances(self) -> List[Dict[str, Any]]:
        """List RDS DB instances and their storage encryption state."""
        endpoint = "https://rds.%s.amazonaws.com" % self.region
        instances: List[Dict[str, Any]] = []
        marker: Optional[str] = None
        for _page in range(MAX_PAGES):
            params: Dict[str, str] = {"Action": "DescribeDBInstances", "Version": "2014-10-31"}
            if marker:
                params["Marker"] = marker
            root = self._query_xml(
                endpoint=endpoint,
                service="rds",
                signing_region=self.region,
                params=params,
            )
            result_el = _descendant_or(root, "DescribeDBInstancesResult")
            db_container = _find_descendant(result_el, "DBInstances")
            if db_container is not None:
                for db_el in db_container:
                    if _local_tag(db_el.tag) != "DBInstance":
                        continue
                    identifier = _child_text(db_el, "DBInstanceIdentifier")
                    if not identifier:
                        continue
                    instances.append({
                        "db_instance_identifier": identifier,
                        "arn": _child_text(db_el, "DBInstanceArn") or "",
                        "engine": _child_text(db_el, "Engine") or "unknown",
                        "status": _child_text(db_el, "DBInstanceStatus") or "unknown",
                        "storage_encrypted": _parse_xml_bool(_child_text(db_el, "StorageEncrypted")),
                        "publicly_accessible": _parse_xml_bool(_child_text(db_el, "PubliclyAccessible")),
                        "kms_key_id": _child_text(db_el, "KmsKeyId"),
                    })
            next_marker = _child_text(result_el, "Marker")
            if not next_marker:
                return instances
            marker = next_marker
        raise IntegrationError(
            "AWS RDS DescribeDBInstances exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )


class DemoAwsClient:
    """Deterministic AWS demo fixtures. Used only behind an explicit demo trigger."""

    region = "us-east-1"
    account_id = "123456789012"

    def probe_identity(self) -> Dict[str, Any]:
        return {
            "account": self.account_id,
            "arn": "arn:aws:iam::123456789012:role/vestra-compliance-readonly",
            "user_id": "AROADEMOVESTRA000001:vestra-demo",
            "region": self.region,
        }

    def get_iam_mfa_summary(self) -> Dict[str, Any]:
        # Root MFA is enabled and root access keys are absent, while one console
        # IAM user (ops-contractor) lacks MFA so failing entities render clearly.
        return {
            "account_id": self.account_id,
            "root_mfa_enabled": True,
            "root_access_keys_present": 0,
            "summary": {
                "AccountMFAEnabled": 1,
                "AccountAccessKeysPresent": 0,
                "Users": 4,
            },
            "users": [
                {
                    "user_name": "alice.chen",
                    "user_id": "AIDADEMOVESTRA000001",
                    "arn": "arn:aws:iam::123456789012:user/alice.chen",
                    "password_last_used": "2026-11-20T14:22:00Z",
                    "console_access": True,
                    "mfa_enabled": True,
                    "mfa_device_count": 1,
                },
                {
                    "user_name": "devon.patel",
                    "user_id": "AIDADEMOVESTRA000002",
                    "arn": "arn:aws:iam::123456789012:user/devon.patel",
                    "password_last_used": "2026-11-25T09:10:00Z",
                    "console_access": True,
                    "mfa_enabled": True,
                    "mfa_device_count": 2,
                },
                {
                    "user_name": "ops-contractor",
                    "user_id": "AIDADEMOVESTRA000003",
                    "arn": "arn:aws:iam::123456789012:user/ops-contractor",
                    "password_last_used": "2026-11-18T18:05:00Z",
                    "console_access": True,
                    "mfa_enabled": False,
                    "mfa_device_count": 0,
                },
                {
                    "user_name": "ci-deploy-bot",
                    "user_id": "AIDADEMOVESTRA000004",
                    "arn": "arn:aws:iam::123456789012:user/ci-deploy-bot",
                    "password_last_used": None,
                    "console_access": False,
                    "mfa_enabled": False,
                    "mfa_device_count": 0,
                },
            ],
        }

    def list_s3_public_access(self) -> List[Dict[str, Any]]:
        # Four S3 buckets: three enforce all four Block Public Access controls
        # and one legacy bucket has no Public Access Block configured.
        return [
            {
                "bucket": "vestra-prod-ledger-backups",
                "creation_date": "2025-02-14T10:00:00.000Z",
                "configured": True,
                "block_public_acls": True,
                "ignore_public_acls": True,
                "block_public_policy": True,
                "restrict_public_buckets": True,
            },
            {
                "bucket": "vestra-prod-audit-logs",
                "creation_date": "2025-02-14T10:05:00.000Z",
                "configured": True,
                "block_public_acls": True,
                "ignore_public_acls": True,
                "block_public_policy": True,
                "restrict_public_buckets": True,
            },
            {
                "bucket": "vestra-prod-customer-exports",
                "creation_date": "2025-06-01T08:30:00.000Z",
                "configured": True,
                "block_public_acls": True,
                "ignore_public_acls": True,
                "block_public_policy": True,
                "restrict_public_buckets": True,
            },
            {
                "bucket": "vestra-legacy-marketing-assets",
                "creation_date": "2024-09-12T16:45:00.000Z",
                "configured": False,
                "block_public_acls": False,
                "ignore_public_acls": False,
                "block_public_policy": False,
                "restrict_public_buckets": False,
            },
        ]

    def list_cloudtrails(self) -> List[Dict[str, Any]]:
        # One active multi-region organization trail so CloudTrail passes in demo.
        return [
            {
                "name": "vestra-org-audit-trail",
                "trail_arn": "arn:aws:cloudtrail:us-east-1:123456789012:trail/vestra-org-audit-trail",
                "home_region": "us-east-1",
                "s3_bucket_name": "vestra-prod-audit-logs",
                "is_multi_region": True,
                "is_logging": True,
                "log_file_validation_enabled": True,
                "latest_delivery_time": "2026-11-28T12:00:00Z",
            },
        ]

    def list_rds_instances(self) -> List[Dict[str, Any]]:
        # Three RDS DB instances: two encrypted Postgres instances and one
        # unencrypted legacy MySQL reporting instance.
        return [
            {
                "db_instance_identifier": "prod-ledger-pg",
                "arn": "arn:aws:rds:us-east-1:123456789012:db:prod-ledger-pg",
                "engine": "postgres",
                "status": "available",
                "storage_encrypted": True,
                "publicly_accessible": False,
                "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/demo-ledger-key",
            },
            {
                "db_instance_identifier": "prod-analytics-pg",
                "arn": "arn:aws:rds:us-east-1:123456789012:db:prod-analytics-pg",
                "engine": "postgres",
                "status": "available",
                "storage_encrypted": True,
                "publicly_accessible": False,
                "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/demo-analytics-key",
            },
            {
                "db_instance_identifier": "legacy-reporting-mysql",
                "arn": "arn:aws:rds:us-east-1:123456789012:db:legacy-reporting-mysql",
                "engine": "mysql",
                "status": "available",
                "storage_encrypted": False,
                "publicly_accessible": False,
                "kms_key_id": None,
            },
        ]


def build_aws_client(config: Mapping[str, Any], secret_value: Optional[str] = None) -> AwsClient:
    """Build a live AwsClient from provider config settings and encrypted secret."""
    settings = dict(config or {})
    region = str(settings.get("region", "") or "").strip()
    access_key_id = str(settings.get("access_key_id", "") or "").strip()
    if not region or not access_key_id:
        raise ProviderNotConfiguredError("AWS requires region and access_key_id.")

    session_token = settings.get("session_token")
    account_id = settings.get("account_id")
    effective_secret = secret_value if secret_value is not None else settings.get("_secret_value")
    env_var = str(settings.get("secret_access_key_env_var") or DEFAULT_SECRET_ENV_VAR)

    return AwsClient(
        region=region,
        access_key_id=access_key_id,
        secret_access_key=str(effective_secret) if effective_secret is not None else None,
        secret_env_var=env_var,
        session_token=str(session_token) if session_token else None,
        account_id=str(account_id) if account_id else None,
    )
