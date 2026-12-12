"""Tests for the AWS read-only connector, SigV4 transport, and 4 AWS checks."""

from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import unittest
import urllib.error
import urllib.parse

from src.checks import (
    aws_cloudtrail_enabled,
    aws_iam_mfa_root,
    aws_rds_encryption,
    aws_s3_public_access,
)
from src.integrations import http as http_module
from src.integrations.base import (
    CredentialError,
    IntegrationError,
    ProviderNotConfiguredError,
)
from src.integrations.http import MAX_RESPONSE_BYTES, RateLimitError
from src.integrations.providers import aws as aws_provider
from src.integrations.providers.aws import (
    AWS_SPEC,
    SPEC,
    AwsClient,
    DemoAwsClient,
    build_aws_client,
    sign_aws_request,
)


class _FakeResponse:
    """Minimal context-manager HTTP response for patching http_module.open_url."""

    def __init__(self, body: bytes, status: int = 200, headers=None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class _StubAwsClient:
    """Configurable stub client for check unit tests."""

    region = "us-east-1"
    account_id = "111122223333"

    def __init__(
        self,
        *,
        iam_summary=None,
        s3_buckets=None,
        cloudtrails=None,
        rds_instances=None,
        error: Exception = None,
    ) -> None:
        self._iam_summary = iam_summary
        self._s3_buckets = s3_buckets
        self._cloudtrails = cloudtrails
        self._rds_instances = rds_instances
        self._error = error

    def _maybe_raise(self) -> None:
        if self._error is not None:
            raise self._error

    def get_iam_mfa_summary(self):
        self._maybe_raise()
        return self._iam_summary

    def list_s3_public_access(self):
        self._maybe_raise()
        return self._s3_buckets

    def list_cloudtrails(self):
        self._maybe_raise()
        return self._cloudtrails

    def list_rds_instances(self):
        self._maybe_raise()
        return self._rds_instances


class ProviderSpecContractTests(unittest.TestCase):
    def test_provider_spec_matches_site_repo_regex_contract(self):
        source = Path(aws_provider.__file__).read_text(encoding="utf-8")
        matches = re.findall(r'\bid="(\w+)",\s*name="([^"]+)"', source)
        self.assertIn(("aws", "AWS"), matches)
        self.assertIs(SPEC, AWS_SPEC)
        self.assertEqual(AWS_SPEC.id, "aws")
        self.assertEqual(AWS_SPEC.name, "AWS")
        self.assertEqual(AWS_SPEC.auth, "aws_sigv4")
        self.assertEqual(AWS_SPEC.required_config, ["region", "access_key_id"])

    def test_provider_spec_as_dict_leaks_no_secret_hints(self):
        blob = json.dumps(AWS_SPEC.as_dict()).lower()
        for hint in ("secret", "password", "bearer "):
            self.assertNotIn(hint, blob)

    def test_declared_scopes_are_strictly_read_only(self):
        expected = [
            "iam:GetAccountSummary",
            "iam:ListUsers",
            "iam:ListMFADevices",
            "s3:ListAllMyBuckets",
            "s3:GetPublicAccessBlock",
            "cloudtrail:DescribeTrails",
            "cloudtrail:GetTrailStatus",
            "rds:DescribeDBInstances",
        ]
        self.assertEqual(AWS_SPEC.required_scopes, expected)
        for scope in AWS_SPEC.required_scopes:
            action = scope.split(":", 1)[1]
            self.assertTrue(
                action.startswith(("Get", "List", "Describe")),
                "Non-read-only AWS action declared: %s" % scope,
            )

    def test_zero_em_dashes_in_aws_modules(self):
        files = [
            Path(aws_provider.__file__),
            Path(aws_iam_mfa_root.__file__),
            Path(aws_s3_public_access.__file__),
            Path(aws_cloudtrail_enabled.__file__),
            Path(aws_rds_encryption.__file__),
        ]
        for path in files:
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, "Em dash found in %s" % path.name)


class SigV4AndBuilderTests(unittest.TestCase):
    def test_sigv4_produces_deterministic_authorization_and_session_header(self):
        fixed_now = datetime(2026, 11, 15, 12, 0, 0, tzinfo=timezone.utc)
        headers = sign_aws_request(
            "GET",
            "https://iam.amazonaws.com/?Action=GetAccountSummary&Version=2010-05-08",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            service="iam",
            session_token="FwoGZXIvYXdzEBYaEXAMPLE",
            now=fixed_now,
        )
        self.assertEqual(headers["X-Amz-Date"], "20261115T120000Z")
        self.assertEqual(headers["Host"], "iam.amazonaws.com")
        self.assertEqual(headers["X-Amz-Security-Token"], "FwoGZXIvYXdzEBYaEXAMPLE")
        self.assertTrue(
            headers["Authorization"].startswith(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261115/us-east-1/iam/aws4_request, "
            )
        )
        self.assertIn("x-amz-security-token", headers["Authorization"])
        # Signing the same inputs twice yields identical signatures.
        headers_again = sign_aws_request(
            "GET",
            "https://iam.amazonaws.com/?Version=2010-05-08&Action=GetAccountSummary",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            service="iam",
            session_token="FwoGZXIvYXdzEBYaEXAMPLE",
            now=fixed_now,
        )
        self.assertEqual(headers["Authorization"], headers_again["Authorization"])

    def test_sigv4_refuses_non_https_url(self):
        with self.assertRaises(IntegrationError) as caught:
            sign_aws_request(
                "GET",
                "http://iam.amazonaws.com/",
                access_key_id="AKIAIOSFODNN7EXAMPLE",
                secret_access_key="super-secret-value",
                region="us-east-1",
                service="iam",
            )
        self.assertEqual(caught.exception.kind, "insecure_transport")

    def test_build_aws_client_validates_config_and_parses_newline_session_token(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_aws_client({})
        with self.assertRaises(ProviderNotConfiguredError):
            build_aws_client(
                {"region": "us-east-1.attacker.example", "access_key_id": "AKIAIOSFODNN7EXAMPLE"},
                secret_value="secret-key-value",
            )
        with self.assertRaises(ProviderNotConfiguredError):
            build_aws_client(
                {"region": "us-east-1", "access_key_id": "bad"},
                secret_value="secret-key-value",
            )
        with self.assertRaises(ProviderNotConfiguredError):
            build_aws_client(
                {"region": "us-east-1", "access_key_id": "AKIAIOSFODNN7EXAMPLE", "account_id": "not-12"},
                secret_value="secret-key-value",
            )

        client = build_aws_client(
            {"region": "US-WEST-2", "access_key_id": "AKIAIOSFODNN7EXAMPLE", "account_id": "123456789012"},
            secret_value="secret-key-line-one\nsession-token-line-two",
        )
        self.assertEqual(client.region, "us-west-2")
        self.assertEqual(client.account_id, "123456789012")
        self.assertEqual(client._secret_access_key, "secret-key-line-one")
        self.assertEqual(client._session_token, "session-token-line-two")

    def test_build_aws_client_reads_env_var_when_secret_not_supplied(self):
        env_key = "NULLEXPERT_TEST_AWS_SECRET_KEY"
        os.environ[env_key] = "env-secret-value-123"
        try:
            client = build_aws_client({
                "region": "eu-west-1",
                "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "secret_access_key_env_var": env_key,
            })
            self.assertEqual(client._secret_access_key, "env-secret-value-123")
        finally:
            del os.environ[env_key]


class AwsClientTransportAndParsingTests(unittest.TestCase):
    def setUp(self):
        self._orig_open_url = http_module.open_url
        self.secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSUPERSECRET99"
        self.session = "AQoDYXdzEJrSESSIONTOKEN999999"
        self.client = AwsClient(
            region="us-east-1",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key=self.secret,
            session_token=self.session,
            account_id="123456789012",
            sleep=lambda _: None,
            clock=lambda: datetime(2026, 11, 15, 12, 0, 0, tzinfo=timezone.utc),
        )

    def tearDown(self):
        http_module.open_url = self._orig_open_url

    def test_probe_identity_parses_sts_xml(self):
        seen_urls = []

        def fake_open(request, timeout):
            seen_urls.append(request.full_url)
            self.assertIn("AWS4-HMAC-SHA256", request.get_header("Authorization"))
            return _FakeResponse(
                b"""<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <GetCallerIdentityResult>
                    <Arn>arn:aws:iam::123456789012:role/vestra-readonly</Arn>
                    <UserId>AROAEXAMPLE:session</UserId>
                    <Account>123456789012</Account>
                  </GetCallerIdentityResult>
                </GetCallerIdentityResponse>"""
            )

        http_module.open_url = fake_open
        identity = self.client.probe_identity()
        self.assertEqual(identity["account"], "123456789012")
        self.assertEqual(identity["arn"], "arn:aws:iam::123456789012:role/vestra-readonly")
        self.assertEqual(identity["region"], "us-east-1")
        self.assertTrue(seen_urls[0].startswith("https://sts.us-east-1.amazonaws.com/?"))

    def test_get_iam_mfa_summary_handles_pagination_and_mfa_devices(self):
        def fake_open(request, timeout):
            parsed = urllib.parse.urlsplit(request.full_url)
            params = dict(urllib.parse.parse_qsl(parsed.query))
            action = params.get("Action")
            if action == "GetAccountSummary":
                return _FakeResponse(
                    b"""<GetAccountSummaryResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                      <GetAccountSummaryResult>
                        <SummaryMap>
                          <entry><key>AccountMFAEnabled</key><value>1</value></entry>
                          <entry><key>AccountAccessKeysPresent</key><value>0</value></entry>
                          <entry><key>Users</key><value>2</value></entry>
                        </SummaryMap>
                      </GetAccountSummaryResult>
                    </GetAccountSummaryResponse>"""
                )
            if action == "ListUsers" and "Marker" not in params:
                return _FakeResponse(
                    b"""<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                      <ListUsersResult>
                        <Users>
                          <member>
                            <UserName>alice</UserName>
                            <UserId>AIDA1</UserId>
                            <Arn>arn:aws:iam::123456789012:user/alice</Arn>
                            <PasswordLastUsed>2026-11-10T09:00:00Z</PasswordLastUsed>
                          </member>
                        </Users>
                        <IsTruncated>true</IsTruncated>
                        <Marker>page-2</Marker>
                      </ListUsersResult>
                    </ListUsersResponse>"""
                )
            if action == "ListUsers" and params.get("Marker") == "page-2":
                return _FakeResponse(
                    b"""<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                      <ListUsersResult>
                        <Users>
                          <member>
                            <UserName>bob</UserName>
                            <UserId>AIDA2</UserId>
                            <Arn>arn:aws:iam::123456789012:user/bob</Arn>
                            <PasswordLastUsed>2026-11-12T10:00:00Z</PasswordLastUsed>
                          </member>
                        </Users>
                        <IsTruncated>false</IsTruncated>
                      </ListUsersResult>
                    </ListUsersResponse>"""
                )
            if action == "ListMFADevices" and params.get("UserName") == "alice":
                return _FakeResponse(
                    b"""<ListMFADevicesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                      <ListMFADevicesResult>
                        <MFADevices>
                          <member><SerialNumber>arn:aws:iam::123456789012:mfa/alice</SerialNumber></member>
                        </MFADevices>
                        <IsTruncated>false</IsTruncated>
                      </ListMFADevicesResult>
                    </ListMFADevicesResponse>"""
                )
            if action == "ListMFADevices" and params.get("UserName") == "bob":
                return _FakeResponse(
                    b"""<ListMFADevicesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                      <ListMFADevicesResult>
                        <MFADevices/>
                        <IsTruncated>false</IsTruncated>
                      </ListMFADevicesResult>
                    </ListMFADevicesResponse>"""
                )
            raise AssertionError("Unexpected IAM call: %s" % request.full_url)

        http_module.open_url = fake_open
        summary = self.client.get_iam_mfa_summary()
        self.assertTrue(summary["root_mfa_enabled"])
        self.assertEqual(summary["root_access_keys_present"], 0)
        by_user = {u["user_name"]: u for u in summary["users"]}
        self.assertTrue(by_user["alice"]["mfa_enabled"])
        self.assertFalse(by_user["bob"]["mfa_enabled"])

    def test_list_s3_public_access_parses_200_and_404_unconfigured_and_403_error(self):
        def fake_open(request, timeout):
            if request.full_url == "https://s3.amazonaws.com/":
                return _FakeResponse(
                    b"""<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                      <Buckets>
                        <Bucket><Name>secure-bucket</Name><CreationDate>2025-01-01T00:00:00Z</CreationDate></Bucket>
                        <Bucket><Name>open-bucket</Name><CreationDate>2025-01-02T00:00:00Z</CreationDate></Bucket>
                      </Buckets>
                    </ListAllMyBucketsResult>"""
                )
            if "secure-bucket.s3.us-east-1.amazonaws.com" in request.full_url:
                return _FakeResponse(
                    b"""<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                      <BlockPublicAcls>true</BlockPublicAcls>
                      <IgnorePublicAcls>true</IgnorePublicAcls>
                      <BlockPublicPolicy>true</BlockPublicPolicy>
                      <RestrictPublicBuckets>true</RestrictPublicBuckets>
                    </PublicAccessBlockConfiguration>"""
                )
            if "open-bucket.s3.us-east-1.amazonaws.com" in request.full_url:
                body = b"<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>None</Message></Error>"
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(body))
            raise AssertionError("Unexpected S3 URL: %s" % request.full_url)

        http_module.open_url = fake_open
        buckets = self.client.list_s3_public_access()
        self.assertEqual(len(buckets), 2)
        by_name = {b["bucket"]: b for b in buckets}
        self.assertTrue(by_name["secure-bucket"]["configured"])
        self.assertTrue(by_name["secure-bucket"]["restrict_public_buckets"])
        self.assertFalse(by_name["open-bucket"]["configured"])
        self.assertFalse(by_name["open-bucket"]["block_public_acls"])

        # A 403 AccessDenied must raise CredentialError, never read as unconfigured.
        def denied_open(request, timeout):
            body = b"<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"
            raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(body))

        http_module.open_url = denied_open
        with self.assertRaises(CredentialError):
            self.client.list_s3_public_access()

    def test_list_cloudtrails_parses_json_rpc(self):
        def fake_open(request, timeout):
            target = request.get_header("X-amz-target") or ""
            if target.endswith(".DescribeTrails"):
                payload = {
                    "trailList": [
                        {
                            "Name": "org-trail",
                            "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail",
                            "HomeRegion": "us-east-1",
                            "IsMultiRegionTrail": True,
                            "LogFileValidationEnabled": True,
                            "S3BucketName": "audit-logs",
                        }
                    ]
                }
                return _FakeResponse(json.dumps(payload).encode("utf-8"))
            if target.endswith(".GetTrailStatus"):
                return _FakeResponse(json.dumps({"IsLogging": True, "LatestDeliveryTime": 1730000000}).encode("utf-8"))
            raise AssertionError("Unexpected CloudTrail target: %s" % target)

        http_module.open_url = fake_open
        trails = self.client.list_cloudtrails()
        self.assertEqual(len(trails), 1)
        self.assertTrue(trails[0]["is_multi_region"])
        self.assertTrue(trails[0]["is_logging"])
        self.assertTrue(trails[0]["log_file_validation_enabled"])

    def test_list_rds_instances_parses_paginated_xml(self):
        def fake_open(request, timeout):
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(request.full_url).query))
            if "Marker" not in params:
                return _FakeResponse(
                    b"""<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
                      <DescribeDBInstancesResult>
                        <DBInstances>
                          <DBInstance>
                            <DBInstanceIdentifier>db-1</DBInstanceIdentifier>
                            <DBInstanceArn>arn:aws:rds:us-east-1:123456789012:db:db-1</DBInstanceArn>
                            <Engine>postgres</Engine>
                            <DBInstanceStatus>available</DBInstanceStatus>
                            <StorageEncrypted>true</StorageEncrypted>
                            <PubliclyAccessible>false</PubliclyAccessible>
                          </DBInstance>
                        </DBInstances>
                        <Marker>rds-next</Marker>
                      </DescribeDBInstancesResult>
                    </DescribeDBInstancesResponse>"""
                )
            return _FakeResponse(
                b"""<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
                  <DescribeDBInstancesResult>
                    <DBInstances>
                      <DBInstance>
                        <DBInstanceIdentifier>db-2</DBInstanceIdentifier>
                        <DBInstanceArn>arn:aws:rds:us-east-1:123456789012:db:db-2</DBInstanceArn>
                        <Engine>mysql</Engine>
                        <DBInstanceStatus>available</DBInstanceStatus>
                        <StorageEncrypted>false</StorageEncrypted>
                        <PubliclyAccessible>true</PubliclyAccessible>
                      </DBInstance>
                    </DBInstances>
                  </DescribeDBInstancesResult>
                </DescribeDBInstancesResponse>"""
            )

        http_module.open_url = fake_open
        instances = self.client.list_rds_instances()
        self.assertEqual(len(instances), 2)
        self.assertTrue(instances[0]["storage_encrypted"])
        self.assertFalse(instances[1]["storage_encrypted"])
        self.assertTrue(instances[1]["publicly_accessible"])

    def test_secret_and_session_token_are_redacted_from_errors(self):
        def leaking_http_error(request, timeout):
            leaked = (
                "<Error><Code>InvalidClientTokenId</Code>"
                "<Message>Bad secret %s and token %s Signature=abcdef12345</Message></Error>"
                % (self.secret, self.session)
            ).encode("utf-8")
            raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(leaked))

        http_module.open_url = leaking_http_error
        with self.assertRaises(CredentialError) as caught:
            self.client.probe_identity()
        msg = str(caught.exception)
        self.assertNotIn(self.secret, msg)
        self.assertNotIn(self.session, msg)
        self.assertNotIn("abcdef12345", msg)

        def leaking_url_error(request, timeout):
            raise urllib.error.URLError("connection failed with %s %s" % (self.secret, self.session))

        http_module.open_url = leaking_url_error
        with self.assertRaises(IntegrationError) as net_caught:
            self.client.probe_identity()
        self.assertNotIn(self.secret, str(net_caught.exception))
        self.assertNotIn(self.session, str(net_caught.exception))

    def test_dtd_xml_and_oversized_response_and_retries(self):
        http_module.open_url = lambda req, timeout: _FakeResponse(
            b'<!DOCTYPE foo [<!ENTITY xxe "bar">]><GetCallerIdentityResponse/>'
        )
        with self.assertRaises(IntegrationError) as dtd_err:
            self.client.probe_identity()
        self.assertEqual(dtd_err.exception.kind, "malformed_response")

        http_module.open_url = lambda req, timeout: _FakeResponse(b"x" * (MAX_RESPONSE_BYTES + 1))
        with self.assertRaises(IntegrationError) as size_err:
            self.client.probe_identity()
        self.assertEqual(size_err.exception.kind, "response_too_large")

        attempts = []

        def flaky_503(request, timeout):
            attempts.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, 503, "Unavailable", {}, io.BytesIO(b""))

        http_module.open_url = flaky_503
        with self.assertRaises(IntegrationError) as retry_err:
            self.client.probe_identity()
        self.assertEqual(len(attempts), 3)
        self.assertEqual(retry_err.exception.status, 503)

        def throttled(request, timeout):
            body = b"<Error><Code>Throttling</Code><Message>Rate exceeded</Message></Error>"
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, io.BytesIO(body))

        http_module.open_url = throttled
        with self.assertRaises(RateLimitError):
            self.client.probe_identity()


class AwsChecksTests(unittest.TestCase):
    def test_iam_mfa_root_pass_fail_and_error(self):
        passing_client = _StubAwsClient(
            iam_summary={
                "account_id": "111122223333",
                "root_mfa_enabled": True,
                "root_access_keys_present": 0,
                "users": [
                    {"user_name": "alice", "user_id": "u1", "console_access": True, "mfa_enabled": True},
                    {"user_name": "bot", "user_id": "u2", "console_access": False, "mfa_enabled": False},
                ],
            }
        )
        res_pass = aws_iam_mfa_root.run(passing_client, control_id="CC6.1")
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.control_id, "CC6.1")
        self.assertEqual(res_pass.check_module, "aws_iam_mfa_root")
        self.assertEqual(res_pass.evidence["failing_count"], 0)
        self.assertEqual(res_pass.evidence["non_console_users_excluded"], 1)

        root_off_client = _StubAwsClient(
            iam_summary={
                "account_id": "111122223333",
                "root_mfa_enabled": False,
                "root_access_keys_present": 1,
                "users": [
                    {"user_name": "carol", "user_id": "u3", "console_access": True, "mfa_enabled": False},
                ],
            }
        )
        res_fail = aws_iam_mfa_root.run(root_off_client)
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.control_id, "8.4.2")
        self.assertEqual(res_fail.evidence["failing_count"], 2)
        self.assertIn("root account lacks MFA", res_fail.summary)

        err_client = _StubAwsClient(error=CredentialError("AWS iam rejected credential"))
        res_err = aws_iam_mfa_root.run(err_client)
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")

    def test_s3_public_access_pass_fail_empty_and_error(self):
        ok_bucket = {
            "bucket": "prod-data",
            "configured": True,
            "block_public_acls": True,
            "ignore_public_acls": True,
            "block_public_policy": True,
            "restrict_public_buckets": True,
        }
        res_pass = aws_s3_public_access.run(_StubAwsClient(s3_buckets=[ok_bucket]))
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.control_id, "7.3.1")
        self.assertEqual(res_pass.evidence["buckets_checked"], 1)

        partial_bucket = {
            "bucket": "partial-bucket",
            "configured": True,
            "block_public_acls": True,
            "ignore_public_acls": True,
            "block_public_policy": False,
            "restrict_public_buckets": True,
        }
        res_fail = aws_s3_public_access.run(_StubAwsClient(s3_buckets=[ok_bucket, partial_bucket]))
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 1)
        self.assertEqual(res_fail.evidence["failing_items"][0]["missing_flags"], ["BlockPublicPolicy"])

        res_empty = aws_s3_public_access.run(_StubAwsClient(s3_buckets=[]))
        self.assertEqual(res_empty.status, "check_failed")
        self.assertTrue(res_empty.error)

        res_err = aws_s3_public_access.run(_StubAwsClient(error=IntegrationError("HTTP 500", status=500)))
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["http_status"], 500)

    def test_cloudtrail_enabled_pass_fail_empty_and_error(self):
        good_trail = {
            "name": "org-trail",
            "trail_arn": "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail",
            "is_multi_region": True,
            "is_logging": True,
            "log_file_validation_enabled": True,
        }
        res_pass = aws_cloudtrail_enabled.run(_StubAwsClient(cloudtrails=[good_trail]))
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.control_id, "10.2.1")
        self.assertEqual(res_pass.evidence["qualifying_trail_count"], 1)

        stopped_single_region = {
            "name": "regional-trail",
            "trail_arn": "arn:aws:cloudtrail:us-east-1:111122223333:trail/regional-trail",
            "is_multi_region": False,
            "is_logging": False,
            "log_file_validation_enabled": False,
        }
        res_fail = aws_cloudtrail_enabled.run(_StubAwsClient(cloudtrails=[stopped_single_region]))
        self.assertEqual(res_fail.status, "fail")
        self.assertIn("not multi-region", res_fail.evidence["failing_items"][0]["reason"])
        self.assertIn("not actively logging", res_fail.evidence["failing_items"][0]["reason"])

        res_no_trails = aws_cloudtrail_enabled.run(_StubAwsClient(cloudtrails=[]))
        self.assertEqual(res_no_trails.status, "fail")
        self.assertEqual(res_no_trails.evidence["total"], 0)
        self.assertEqual(res_no_trails.evidence["failing_count"], 1)

        res_err = aws_cloudtrail_enabled.run(_StubAwsClient(error=IntegrationError("timeout", kind="timeout")))
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "timeout")

    def test_rds_encryption_pass_fail_empty_and_error(self):
        encrypted_db = {
            "db_instance_identifier": "prod-pg",
            "arn": "arn:aws:rds:us-east-1:111122223333:db:prod-pg",
            "engine": "postgres",
            "storage_encrypted": True,
            "publicly_accessible": False,
        }
        unencrypted_db = {
            "db_instance_identifier": "legacy-mysql",
            "arn": "arn:aws:rds:us-east-1:111122223333:db:legacy-mysql",
            "engine": "mysql",
            "storage_encrypted": False,
            "publicly_accessible": False,
        }

        res_pass = aws_rds_encryption.run(_StubAwsClient(rds_instances=[encrypted_db]))
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.control_id, "3.5.1")
        self.assertEqual(res_pass.evidence["encrypted_count"], 1)

        res_fail = aws_rds_encryption.run(_StubAwsClient(rds_instances=[encrypted_db, unencrypted_db]))
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["unencrypted_count"], 1)
        self.assertEqual(res_fail.evidence["failing_items"][0]["db_instance_identifier"], "legacy-mysql")

        res_empty = aws_rds_encryption.run(_StubAwsClient(rds_instances=[]))
        self.assertEqual(res_empty.status, "check_failed")
        self.assertTrue(res_empty.error)

        res_err = aws_rds_encryption.run(_StubAwsClient(error=CredentialError("denied")))
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")

    def test_demo_aws_client_runs_all_four_checks_deterministically(self):
        demo = DemoAwsClient()
        identity = demo.probe_identity()
        self.assertEqual(identity["account"], "123456789012")

        r_iam = aws_iam_mfa_root.run(demo)
        r_s3 = aws_s3_public_access.run(demo)
        r_ct = aws_cloudtrail_enabled.run(demo)
        r_rds = aws_rds_encryption.run(demo)

        self.assertEqual(r_iam.status, "fail")
        self.assertEqual(r_iam.evidence["failing_count"], 1)
        self.assertEqual(r_iam.evidence["failing_items"][0]["name"], "ops-contractor")

        self.assertEqual(r_s3.status, "fail")
        self.assertEqual(r_s3.evidence["buckets_checked"], 4)
        self.assertEqual(r_s3.evidence["failing_count"], 1)

        self.assertEqual(r_ct.status, "pass")
        self.assertEqual(r_ct.evidence["qualifying_trail_count"], 1)

        self.assertEqual(r_rds.status, "fail")
        self.assertEqual(r_rds.evidence["instances_checked"], 3)
        self.assertEqual(r_rds.evidence["unencrypted_count"], 1)

        # Determinism check
        self.assertEqual(r_s3.summary, aws_s3_public_access.run(demo).summary)
        self.assertEqual(r_ct.summary, aws_cloudtrail_enabled.run(demo).summary)

    def test_large_inventories_are_capped_at_100_with_total_preserved(self):
        many_buckets = [
            {
                "bucket": "bucket-%03d" % i,
                "configured": False,
                "block_public_acls": False,
                "ignore_public_acls": False,
                "block_public_policy": False,
                "restrict_public_buckets": False,
            }
            for i in range(135)
        ]
        res_s3 = aws_s3_public_access.run(_StubAwsClient(s3_buckets=many_buckets))
        self.assertEqual(res_s3.status, "fail")
        self.assertEqual(res_s3.evidence["total"], 135)
        self.assertEqual(res_s3.evidence["failing_count"], 135)
        self.assertEqual(len(res_s3.evidence["failing_items"]), 100)
        self.assertEqual(len(res_s3.evidence["entities"]), 100)
        self.assertTrue(res_s3.evidence["lists_truncated"])

        many_dbs = [
            {
                "db_instance_identifier": "db-%03d" % i,
                "engine": "postgres",
                "storage_encrypted": False,
                "publicly_accessible": False,
            }
            for i in range(120)
        ]
        res_rds = aws_rds_encryption.run(_StubAwsClient(rds_instances=many_dbs))
        self.assertEqual(res_rds.evidence["total"], 120)
        self.assertEqual(len(res_rds.evidence["failing_items"]), 100)
        self.assertTrue(res_rds.evidence["lists_truncated"])


if __name__ == "__main__":
    unittest.main()
