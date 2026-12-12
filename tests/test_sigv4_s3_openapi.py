"""Unit tests for brand constants, AWS SigV4, S3/R2 FileStore, and OpenAPI 3.1."""

import hashlib
import io
import json
import tempfile
import unittest
import urllib.error
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from src import brand
from src.api.features import openapi as openapi_feature
from src.api.openapi import build_openapi_spec
from src.api.router import MAX_UPLOAD_BODY_BYTES, Request, Router
from src.api.routes import build_router
from src.appstore import uploads
from src.appstore.errors import NotFoundError
from src.appstore.file_store import (
    ChecksumMismatchError,
    LocalFileStore,
    S3FileStore,
    StorageError,
    build_file_store,
)
from src.appstore.store import USER_SECRET_COLUMNS, Actor
from src.integrations import sigv4


class _StubResponse:
    def __init__(self, status: int, body: bytes = b"") -> None:
        self.status = status
        self._stream = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def __enter__(self) -> "_StubResponse":
        return self

    def __exit__(self, *_args: Any) -> None:
        return None


class _StubS3Opener:
    """In-memory HTTP opener simulating an S3/R2 bucket endpoint."""

    def __init__(self) -> None:
        self.objects: Dict[str, bytes] = {}
        self.calls: List[Tuple[str, str, Dict[str, str], Optional[bytes]]] = []
        self.force_status: Optional[int] = None

    def __call__(self, request: Any, timeout: int) -> _StubResponse:
        method = request.get_method()
        url = request.full_url
        headers = {k.lower(): v for k, v in request.header_items()}
        payload = request.data
        self.calls.append((method, url, headers, payload))

        if self.force_status is not None:
            raise urllib.error.HTTPError(url, self.force_status, "Forced", {}, io.BytesIO(b""))

        path = urlsplit(url).path
        if method == "HEAD":
            if path not in self.objects:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))
            return _StubResponse(200)
        if method == "PUT":
            self.objects[path] = bytes(payload or b"")
            return _StubResponse(200)
        if method == "GET":
            if path not in self.objects:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))
            return _StubResponse(200, self.objects[path])
        raise urllib.error.HTTPError(url, 405, "Method Not Allowed", {}, io.BytesIO(b""))


class BrandTests(unittest.TestCase):
    def test_brand_constants(self) -> None:
        self.assertEqual(brand.PRODUCT_NAME, "Vestra")
        self.assertEqual(brand.PRODUCT_SLUG, "vestra")
        self.assertEqual(brand.PRODUCT_TAGLINE, "Continuous compliance and trust")
        self.assertEqual(brand.ICAL_PRODID, "-//Vestra//Compliance calendar//EN")
        self.assertEqual(brand.MCP_SERVER_NAME, "vestra-compliance")
        self.assertEqual(brand.MCP_SERVER_VERSION, "2.0.0")
        for value in (
            brand.PRODUCT_NAME,
            brand.PRODUCT_SLUG,
            brand.PRODUCT_TAGLINE,
            brand.ICAL_PRODID,
            brand.MCP_SERVER_NAME,
            brand.MCP_SERVER_VERSION,
        ):
            self.assertNotIn("NullExpert", value)
            self.assertNotIn("\u2014", value)


class SigV4Tests(unittest.TestCase):
    # Official AWS S3 Signature V4 documentation test credentials.
    ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
    SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    def test_aws_s3_get_object_official_vector(self) -> None:
        headers = sigv4.sign_aws_request(
            "GET",
            "https://examplebucket.s3.amazonaws.com/test.txt",
            access_key=self.ACCESS_KEY,
            secret_key=self.SECRET_KEY,
            region="us-east-1",
            service="s3",
            headers={"Range": "bytes=0-9"},
            payload=b"",
            amz_date="20130524T000000Z",
        )
        self.assertEqual(headers["Host"], "examplebucket.s3.amazonaws.com")
        self.assertEqual(headers["X-Amz-Date"], "20130524T000000Z")
        self.assertEqual(
            headers["X-Amz-Content-Sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            headers["Authorization"],
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        )

    def test_aws_s3_put_object_official_vector(self) -> None:
        headers = sigv4.sign_aws_request(
            "PUT",
            "https://examplebucket.s3.amazonaws.com/test%24file.text",
            access_key=self.ACCESS_KEY,
            secret_key=self.SECRET_KEY,
            region="us-east-1",
            service="s3",
            headers={
                "Date": "Fri, 24 May 2013 00:00:00 GMT",
                "x-amz-storage-class": "REDUCED_REDUNDANCY",
            },
            payload=b"Welcome to Amazon S3.",
            amz_date="20130524T000000Z",
        )
        self.assertEqual(
            headers["X-Amz-Content-Sha256"],
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
        )
        self.assertEqual(
            headers["Authorization"],
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, "
            "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
        )

    def test_aws_s3_presigned_get_official_vector(self) -> None:
        signed_url = sigv4.presign_get(
            "https://examplebucket.s3.amazonaws.com/test.txt",
            access_key_id=self.ACCESS_KEY,
            secret_access_key=self.SECRET_KEY,
            region="us-east-1",
            expires_seconds=86400,
            now="20130524T000000Z",
        )
        parsed = urlsplit(signed_url)
        query = parse_qs(parsed.query)
        self.assertEqual(query["X-Amz-Algorithm"], ["AWS4-HMAC-SHA256"])
        self.assertEqual(query["X-Amz-Credential"], ["AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"])
        self.assertEqual(query["X-Amz-Date"], ["20130524T000000Z"])
        self.assertEqual(query["X-Amz-Expires"], ["86400"])
        self.assertEqual(query["X-Amz-SignedHeaders"], ["host"])
        self.assertEqual(
            query["X-Amz-Signature"],
            ["aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"],
        )

    def test_session_token_and_query_canonicalization(self) -> None:
        headers = sigv4.sign_headers(
            "GET",
            "https://iam.amazonaws.com/?Version=2010-05-08&Action=GetAccountSummary",
            access_key_id=self.ACCESS_KEY,
            secret_access_key=self.SECRET_KEY,
            region="us-east-1",
            service="iam",
            session_token="AQoDYXdzEJr",
            now=datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(headers["X-Amz-Security-Token"], "AQoDYXdzEJr")
        self.assertIn("x-amz-security-token", headers["Authorization"])
        self.assertIn("20261207/us-east-1/iam/aws4_request", headers["Authorization"])

    def test_presign_s3_get_url_path_style_and_virtual_hosted(self) -> None:
        r2_url = sigv4.presign_s3_get_url(
            "https://acct123.r2.cloudflarestorage.com",
            "vestra-evidence",
            "org/ab/abcdef",
            access_key=self.ACCESS_KEY,
            secret_key=self.SECRET_KEY,
            region="auto",
            expires_seconds=300,
            path_style=True,
            session_token="sess-tok",
            amz_date="20261207T120000Z",
        )
        parsed_r2 = urlsplit(r2_url)
        self.assertEqual(parsed_r2.netloc, "acct123.r2.cloudflarestorage.com")
        self.assertEqual(parsed_r2.path, "/vestra-evidence/org/ab/abcdef")
        qs = parse_qs(parsed_r2.query)
        self.assertEqual(qs["X-Amz-Security-Token"], ["sess-tok"])
        self.assertEqual(len(qs["X-Amz-Signature"][0]), 64)

        aws_url = sigv4.presign_s3_get_url(
            "",
            "vestra-evidence",
            "org/ab/abcdef",
            access_key=self.ACCESS_KEY,
            secret_key=self.SECRET_KEY,
            region="us-west-2",
            expires_seconds=600,
            path_style=False,
            amz_date="20261207T120000Z",
        )
        parsed_aws = urlsplit(aws_url)
        self.assertEqual(parsed_aws.netloc, "vestra-evidence.s3.us-west-2.amazonaws.com")
        self.assertEqual(parsed_aws.path, "/org/ab/abcdef")

    def test_presign_rejects_invalid_expiry(self) -> None:
        with self.assertRaises(ValueError):
            sigv4.presign_s3_get_url(
                "https://minio.local:9000",
                "bucket",
                "key",
                access_key=self.ACCESS_KEY,
                secret_key=self.SECRET_KEY,
                region="us-east-1",
                expires_seconds=0,
            )


class FileStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.org_id = str(uuid.uuid4())
        self.sample_pdf = b"%PDF-1.7\nVestra compliance evidence\n%%EOF\n"
        self.sample_sha = hashlib.sha256(self.sample_pdf).hexdigest()

    def test_local_file_store_exists_and_presigned_get(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = LocalFileStore(Path(tmpdir))
            self.assertFalse(store.exists(self.org_id, self.sample_sha))
            digest = store.put(self.org_id, self.sample_pdf)
            self.assertEqual(digest, self.sample_sha)
            self.assertTrue(store.exists(self.org_id, self.sample_sha))
            self.assertIsNone(store.presigned_get(self.org_id, self.sample_sha))
            with store.open(self.org_id, self.sample_sha) as handle:
                self.assertEqual(handle.read(), self.sample_pdf)
            with self.assertRaises(ValueError):
                store.exists("../escape", self.sample_sha)
            with self.assertRaises(ValueError):
                store.exists(self.org_id, "not-a-sha")

    def test_s3_file_store_put_open_exists_checksum_and_presign(self) -> None:
        opener = _StubS3Opener()
        store = S3FileStore(
            bucket="vestra-bucket",
            region="auto",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            endpoint="https://acct.r2.cloudflarestorage.com",
            prefix="evidence",
            opener=opener,
        )

        # Not present initially.
        self.assertFalse(store.exists(self.org_id, self.sample_sha))
        with self.assertRaises(NotFoundError):
            store.open(self.org_id, self.sample_sha)

        # Put signs HEAD + PUT and stores under content-addressed path.
        digest = store.put(self.org_id, self.sample_pdf)
        self.assertEqual(digest, self.sample_sha)
        expected_path = "/vestra-bucket/evidence/%s/%s/%s" % (
            self.org_id,
            self.sample_sha[:2],
            self.sample_sha,
        )
        self.assertIn(expected_path, opener.objects)
        put_calls = [c for c in opener.calls if c[0] == "PUT"]
        self.assertEqual(len(put_calls), 1)
        self.assertTrue(put_calls[0][2]["authorization"].startswith("AWS4-HMAC-SHA256 "))
        self.assertEqual(put_calls[0][2]["x-amz-content-sha256"], self.sample_sha)

        # Second put with identical bytes skips PUT after HEAD succeeds.
        self.assertTrue(store.exists(self.org_id, self.sample_sha))
        self.assertEqual(store.put(self.org_id, self.sample_pdf), self.sample_sha)
        self.assertEqual(len([c for c in opener.calls if c[0] == "PUT"]), 1)

        # Open returns readable BinaryIO and works through uploads.read_verified.
        with store.open(self.org_id, self.sample_sha) as handle:
            self.assertEqual(handle.read(), self.sample_pdf)
        verified = uploads.read_verified(store, self.org_id, self.sample_sha, len(self.sample_pdf))
        self.assertEqual(verified, self.sample_pdf)

        # Checksum mismatch raises ChecksumMismatchError.
        opener.objects[expected_path] = b"%PDF-1.7\nTAMPERED\n%%EOF\n"
        with self.assertRaises(ChecksumMismatchError):
            store.open(self.org_id, self.sample_sha)

        # Non-404 HTTP error raises StorageError instead of pretending missing.
        opener.force_status = 500
        with self.assertRaises(StorageError):
            store.exists(self.org_id, self.sample_sha)
        opener.force_status = None

        # Presigned GET includes signature and optional content-disposition.
        presigned = store.presigned_get(
            self.org_id,
            self.sample_sha,
            filename="soc2 report.pdf",
            content_type="application/pdf",
            expires_seconds=120,
        )
        parsed = urlsplit(presigned)
        self.assertEqual(parsed.netloc, "acct.r2.cloudflarestorage.com")
        self.assertEqual(parsed.path, expected_path)
        query = parse_qs(parsed.query)
        self.assertEqual(query["X-Amz-Expires"], ["120"])
        self.assertEqual(query["response-content-type"], ["application/pdf"])
        self.assertIn("soc2 report.pdf", query["response-content-disposition"][0])
        self.assertEqual(len(query["X-Amz-Signature"][0]), 64)

    def test_s3_file_store_enforces_max_bytes_and_validates_inputs(self) -> None:
        opener = _StubS3Opener()
        store = S3FileStore(
            bucket="vestra-bucket",
            region="us-east-1",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            max_bytes=16,
            opener=opener,
        )
        big = b"x" * 32
        big_sha = hashlib.sha256(big).hexdigest()
        store.put(self.org_id, big)
        with self.assertRaises(StorageError):
            store.open(self.org_id, big_sha)
        with self.assertRaises(ValueError):
            store.open("not-a-uuid", big_sha)
        with self.assertRaises(ValueError):
            store.open(self.org_id, "../etc/passwd")

    def test_build_file_store_factory(self) -> None:
        local = build_file_store({"storage": {"files_dir": "data/test-files"}}, env={})
        self.assertIsInstance(local, LocalFileStore)

        s3 = build_file_store(
            {},
            env={
                "NULLEXPERT_STORAGE_BACKEND": "s3",
                "NULLEXPERT_S3_BUCKET": "vestra-prod",
                "NULLEXPERT_S3_REGION": "auto",
                "NULLEXPERT_S3_ENDPOINT": "https://acct.r2.cloudflarestorage.com",
                "NULLEXPERT_S3_ACCESS_KEY_ID": "AKIA_TEST",
                "NULLEXPERT_S3_SECRET_ACCESS_KEY": "SECRET_TEST",
            },
        )
        self.assertIsInstance(s3, S3FileStore)
        assert isinstance(s3, S3FileStore)
        self.assertEqual(s3.bucket, "vestra-prod")
        self.assertTrue(s3.path_style)

        with self.assertRaises(ValueError):
            build_file_store({}, env={"NULLEXPERT_STORAGE_BACKEND": "gcs"})
        with self.assertRaises(ValueError):
            build_file_store({}, env={"NULLEXPERT_STORAGE_BACKEND": "s3"})


class OpenApiTests(unittest.TestCase):
    def test_build_openapi_spec_from_live_router(self) -> None:
        router = build_router()
        openapi_feature.register(router)

        spec = build_openapi_spec(
            router,
            config={"dashboard": {"public_url": "https://app.vestra.example"}},
        )
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertEqual(spec["info"]["title"], "Vestra Compliance API")
        self.assertEqual(spec["info"]["version"], "2.0.0")
        self.assertEqual(spec["info"]["description"], brand.PRODUCT_TAGLINE)
        self.assertEqual(spec["servers"], [{"url": "https://app.vestra.example"}])

        # Public route: no security required.
        public_op = spec["paths"]["/api/v1/public/trust/{slug}"]["get"]
        self.assertEqual(public_op["security"], [])
        self.assertEqual(public_op["x-access-tier"], "public")
        self.assertEqual(public_op["x-permissions"], [])
        self.assertEqual(public_op["parameters"][0]["name"], "slug")
        self.assertEqual(public_op["parameters"][0]["schema"]["type"], "string")

        # Authenticated route: cookieAuth, no permission key.
        openapi_op = spec["paths"]["/api/v1/openapi.json"]["get"]
        self.assertEqual(openapi_op["security"], [{"cookieAuth": []}])
        self.assertEqual(openapi_op["x-access-tier"], "authenticated")
        self.assertEqual(openapi_op["x-permissions"], [])

        # Permissioned route with integer path param and binary download.
        file_dl = spec["paths"]["/api/v1/documents/{document_id}/files/{file_id}"]["get"]
        self.assertEqual(file_dl["x-access-tier"], "permissioned")
        self.assertEqual(file_dl["x-permissions"], ["documents:read"])
        param_types = {p["name"]: p["schema"]["type"] for p in file_dl["parameters"]}
        self.assertEqual(param_types, {"document_id": "string", "file_id": "integer"})
        self.assertIn("application/octet-stream", file_dl["responses"]["200"]["content"])

        # Upload POST carries raised body limit metadata.
        file_upload = spec["paths"]["/api/v1/documents/{document_id}/files"]["post"]
        self.assertEqual(file_upload["requestBody"]["x-max-body-bytes"], MAX_UPLOAD_BODY_BYTES)

        # Calendar ICS export advertises text/calendar.
        ics_op = spec["paths"]["/api/v1/calendar.ics"]["get"]
        self.assertIn("text/calendar", ics_op["responses"]["200"]["content"])

        # No em dashes, no NullExpert in info, and no secret user columns anywhere.
        serialized = json.dumps(spec)
        self.assertNotIn("\u2014", serialized)
        self.assertNotIn("NullExpert", json.dumps(spec["info"]))
        for column in USER_SECRET_COLUMNS:
            self.assertNotIn('"%s"' % column, serialized)

    def test_mcp_bearer_security_scheme_and_feature_handler(self) -> None:
        router = Router(
            strict=True,
            permissions={("GET", "/api/v1/controls"): "controls:read"},
            public_routes={("POST", "/api/v1/mcp")},
            authenticated_routes=openapi_feature.AUTHENTICATED_ROUTES,
        )
        router.add("GET", "/api/v1/controls", lambda req: (200, {}))
        router.add("POST", "/api/v1/mcp", lambda req: (200, {}))
        openapi_feature.register(router)

        handler, params = router.resolve("GET", "/api/v1/openapi.json")
        actor = Actor("u-1", "Admin", "admin", str(uuid.uuid4()), permissions=frozenset())
        request = Request("GET", "/api/v1/openapi.json", params, {}, {}, actor, None, {"config": {}})
        status, spec = handler(request)
        self.assertEqual(status, 200)
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertEqual(spec["paths"]["/api/v1/mcp"]["post"]["security"], [{"mcpBearerAuth": []}])
        self.assertEqual(spec["paths"]["/api/v1/controls"]["get"]["x-permissions"], ["controls:read"])
        self.assertIn("/api/v1/openapi.json", spec["paths"])


if __name__ == "__main__":
    unittest.main()
