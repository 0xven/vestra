"""Unit tests for Wave 2B Ops, Data Platforms & Payments connectors and checks.

Covers 5 providers (linear, pagerduty, snowflake, mongodb_atlas, stripe) and
8 compliance checks:
  - linear_change_tracking (6.5.1)
  - pagerduty_oncall_coverage (12.10.3)
  - pagerduty_incident_response (12.10.1)
  - snowflake_mfa_and_network_policy (8.4.2)
  - snowflake_accountadmin_least_privilege (7.2.4)
  - mongodb_atlas_network_access (1.3.1)
  - mongodb_atlas_cluster_security (3.5.1)
  - stripe_webhook_tls_security (4.2.1)

All network transport is mocked via `src.integrations.http.open_url` or fake
clients; nothing touches the network.
"""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import unittest
import urllib.error
from unittest import mock

from src.checks import (
    linear_change_tracking,
    mongodb_atlas_cluster_security,
    mongodb_atlas_network_access,
    pagerduty_incident_response,
    pagerduty_oncall_coverage,
    snowflake_accountadmin_least_privilege,
    snowflake_mfa_and_network_policy,
    stripe_webhook_tls_security,
)
from src.checks.support import LIST_LIMIT
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.cache import ProviderInventoryCache
from src.integrations.providers import linear, mongodb_atlas, pagerduty, snowflake, stripe
from src.integrations.sdk import _compose_setup_schema
from src.tests_engine import entities as engine_entities
from src.tests_engine import registry as engine_registry

REPO_ROOT = Path(__file__).resolve().parents[1]

PROVIDER_MODULES = [
    ("linear", "Linear", linear),
    ("pagerduty", "PagerDuty", pagerduty),
    ("snowflake", "Snowflake", snowflake),
    ("mongodb_atlas", "MongoDB Atlas", mongodb_atlas),
    ("stripe", "Stripe", stripe),
]

CHECK_MODULES = [
    ("linear_change_tracking", "6.5.1", "linear", linear_change_tracking, linear.DemoClient),
    ("pagerduty_oncall_coverage", "12.10.3", "pagerduty", pagerduty_oncall_coverage, pagerduty.DemoClient),
    ("pagerduty_incident_response", "12.10.1", "pagerduty", pagerduty_incident_response, pagerduty.DemoClient),
    ("snowflake_mfa_and_network_policy", "8.4.2", "snowflake", snowflake_mfa_and_network_policy, snowflake.DemoClient),
    (
        "snowflake_accountadmin_least_privilege",
        "7.2.4",
        "snowflake",
        snowflake_accountadmin_least_privilege,
        snowflake.DemoClient,
    ),
    ("mongodb_atlas_network_access", "1.3.1", "mongodb_atlas", mongodb_atlas_network_access, mongodb_atlas.DemoClient),
    (
        "mongodb_atlas_cluster_security",
        "3.5.1",
        "mongodb_atlas",
        mongodb_atlas_cluster_security,
        mongodb_atlas.DemoClient,
    ),
    ("stripe_webhook_tls_security", "4.2.1", "stripe", stripe_webhook_tls_security, stripe.DemoClient),
]

FORBIDDEN_SPEC_HINTS = ("secret", "password", "bearer ")
FORBIDDEN_RESULT_HINTS = ("secret", "password", "bearer ", "authorization", "api_key")


class _FakeResponse:
    def __init__(self, payload, status=200, headers=None):
        if isinstance(payload, (dict, list)):
            self._body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            self._body = payload.encode("utf-8")
        else:
            self._body = bytes(payload)
        self.status = status
        self.headers = headers or {"Content-Type": "application/json"}

    def read(self, _limit=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _http_error(url, status):
    return urllib.error.HTTPError(url, status, "HTTP %d" % status, {}, None)


def _assert_clean_result(case: unittest.TestCase, result, expected_control_id: str, expected_module: str):
    case.assertEqual(result.control_id, expected_control_id)
    case.assertEqual(result.check_module, expected_module)
    blob = json.dumps(result.as_dict(), ensure_ascii=False)
    case.assertNotIn("\u2014", blob, expected_module)
    case.assertNotIn("NullExpert", blob, expected_module)
    lowered = blob.lower()
    for hint in FORBIDDEN_RESULT_HINTS:
        case.assertNotIn(hint, lowered, "%s leaked hint %r" % (expected_module, hint))


def _assert_canonical_evidence(case: unittest.TestCase, evidence: dict):
    for key in ("entities", "total", "passing_count", "failing_count", "lists_truncated", "scope", "endpoints"):
        case.assertIn(key, evidence)
    case.assertIsInstance(evidence["entities"], list)
    case.assertIsInstance(evidence["endpoints"], list)
    case.assertTrue(evidence["endpoints"])
    for entity in evidence["entities"]:
        for field in ("id", "name", "resource_type", "status", "reason"):
            case.assertIn(field, entity)
        case.assertIn(entity["status"], ("passing", "failing"))


# ------------------------------------------------------------------ contracts


class OpsDataContractsTests(unittest.TestCase):
    def test_provider_specs_forbidden_words_and_repo_regex(self):
        repo_spec_re = re.compile(r'\bid="(\w+)",\s*name="([^"]+)"')
        for expected_id, expected_name, mod in PROVIDER_MODULES:
            spec = mod.SPEC
            self.assertEqual(spec.id, expected_id)
            self.assertEqual(spec.name, expected_name)
            self.assertRegex(spec.id, r"^[a-z0-9_]+$")
            self.assertTrue(spec.docs_url.startswith("https://"), expected_id)
            self.assertTrue(spec.api_root.startswith("https://"), expected_id)
            self.assertTrue(spec.required_scopes, expected_id)
            self.assertTrue(spec.capabilities, expected_id)
            self.assertTrue(spec.required_env, expected_id)

            as_dict_blob = json.dumps(spec.as_dict(), ensure_ascii=False).lower()
            env_blob = json.dumps(spec.required_env, ensure_ascii=False).lower()
            for hint in FORBIDDEN_SPEC_HINTS:
                self.assertNotIn(hint, as_dict_blob, "%s SPEC.as_dict() contains %r" % (expected_id, hint))
                self.assertNotIn(hint, env_blob, "%s SPEC.required_env contains %r" % (expected_id, hint))

            src_path = REPO_ROOT / "src" / "integrations" / "providers" / ("%s.py" % expected_id)
            source = src_path.read_text(encoding="utf-8")
            match = repo_spec_re.search(source)
            self.assertIsNotNone(match, "%s missing adjacent id/name in ProviderSpec" % expected_id)
            self.assertEqual((match.group(1), match.group(2)), (expected_id, expected_name))

    def test_provider_setup_schemas_match_sdk_contract(self):
        for provider_id, _name, mod in PROVIDER_MODULES:
            schema = _compose_setup_schema(provider_id, mod.SPEC, mod.SETUP_SCHEMA)
            self.assertEqual(schema["provider_id"], provider_id)
            self.assertEqual(schema["name"], mod.SPEC.name)
            self.assertEqual(schema["auth_kind"], mod.SPEC.auth)
            self.assertTrue(schema["category"])
            self.assertTrue(schema["summary"])
            self.assertGreaterEqual(len(schema["setup_steps"]), 4, provider_id)
            self.assertLessEqual(len(schema["setup_steps"]), 5, provider_id)
            self.assertTrue(schema["secret_fields"], provider_id)
            for field in schema["config_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "required", "help_text"},
                    provider_id,
                )
            for field in schema["secret_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "help_text"},
                    provider_id,
                )
            blob = json.dumps(schema, ensure_ascii=False)
            self.assertNotIn("\u2014", blob, provider_id)
            self.assertNotIn("NullExpert", blob, provider_id)
            self.assertTrue(any("Vestra" in step for step in schema["setup_steps"]), provider_id)

    def test_check_metadata_contract_and_dynamic_sync(self):
        for expected_module, expected_control, expected_provider, mod, _demo_cls in CHECK_MODULES:
            self.assertEqual(mod.CONTROL_ID, expected_control)
            self.assertEqual(mod.CHECK_MODULE, expected_module)
            meta = mod.CHECK_METADATA
            self.assertEqual(meta["provider"], expected_provider)
            self.assertTrue(meta["title"])
            self.assertTrue(meta["description"])
            self.assertTrue(meta["category"])
            self.assertIsInstance(meta["sla_hours"], int)
            steps = meta["remediation_steps"]
            self.assertGreaterEqual(len(steps), 3, expected_module)
            self.assertLessEqual(len(steps), 4, expected_module)
            self.assertTrue(any("Vestra" in step for step in steps), expected_module)
            blob = json.dumps(meta, ensure_ascii=False)
            self.assertNotIn("\u2014", blob, expected_module)
            self.assertNotIn("NullExpert", blob, expected_module)

            extracted = engine_registry._extract_module_metadata(expected_module, mod.run)
            self.assertIsNotNone(extracted)
            self.assertEqual(extracted["provider"], expected_provider)

    def test_no_em_dashes_or_live_stripe_prefixes_in_owned_files(self):
        live_sk = "sk_" + "live_"
        live_rk = "rk_" + "live_"
        owned_paths = (
            [REPO_ROOT / "src" / "integrations" / "providers" / ("%s.py" % pid) for pid, _, _ in PROVIDER_MODULES]
            + [REPO_ROOT / "src" / "checks" / ("%s.py" % mod_name) for mod_name, _, _, _, _ in CHECK_MODULES]
            + [Path(__file__).resolve()]
        )
        for path in owned_paths:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, str(path))
            self.assertNotIn(live_sk, text, str(path))
            self.assertNotIn(live_rk, text, str(path))


# ------------------------------------------------------------------ providers


class LinearProviderTests(unittest.TestCase):
    def test_ssrf_and_config_validation(self):
        with self.assertRaises(ProviderNotConfiguredError):
            linear.build_client({})
        with self.assertRaises(IntegrationError):
            linear.build_client({"team_key": "BAD KEY!"}, secret_value="lin_tok_123")
        for bad_url in (
            "http://api.linear.app",
            "https://169.254.169.254/graphql",
            "https://127.0.0.1/graphql",
            "https://localhost/graphql",
            "https://internal.local/graphql",
        ):
            with self.assertRaises(IntegrationError, msg=bad_url):
                linear.build_client({"team_key": "ENG", "api_root": bad_url}, secret_value="lin_tok_123")

    def test_live_probe_graphql_auth_and_cache(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.get_method(), request.full_url, dict(request.header_items()), json.loads(request.data.decode("utf-8"))))
            query = seen[-1][3]["query"]
            if "viewer" in query:
                return _FakeResponse({
                    "data": {
                        "viewer": {"id": "u1", "name": "Alice", "email": "alice@example.test", "active": True},
                        "organization": {"id": "o1", "name": "Acme Corp", "urlKey": "acme"},
                    }
                })
            variables = seen[-1][3].get("variables") or {}
            if not variables.get("after"):
                return _FakeResponse({
                    "data": {
                        "issues": {
                            "nodes": [{"id": "i1", "identifier": "ENG-1", "title": "First"}],
                            "pageInfo": {"hasNextPage": True, "endCursor": "cur-1"},
                        }
                    }
                })
            return _FakeResponse({
                "data": {
                    "issues": {
                        "nodes": [{"id": "i2", "identifier": "ENG-2", "title": "Second"}],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            })

        cache = ProviderInventoryCache()
        client = linear.build_client({"linear": {"team_key": "eng", "_cache": cache}}, secret_value="lin_test_val_99")
        self.assertEqual(client.team_key, "ENG")
        self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = linear.probe_connection(client)
            self.assertIn("Acme Corp", msg)
            self.assertEqual(details["team_key"], "ENG")

            issues_first = client.list_team_issues()
            issues_second = client.list_team_issues()
            self.assertEqual(len(issues_first), 2)
            self.assertIs(issues_first, issues_second)

        # 1 probe + 2 paginated pages; second list_team_issues served from cache.
        self.assertEqual(len(seen), 3)
        headers_0 = {k.lower(): v for k, v in seen[0][2].items()}
        self.assertEqual(headers_0["authorization"], "lin_test_val_99")
        self.assertEqual(headers_0["user-agent"], "Vestra-Compliance/0.3")

        with self.assertRaises(IntegrationError):
            client.graphql("mutation { issueCreate(input: {}) { success } }")

        def fake_auth_err(_req, _timeout):
            return _FakeResponse({"errors": [{"message": "Authentication required", "extensions": {"code": "AUTHENTICATION_ERROR"}}]})

        with mock.patch.object(http_module, "open_url", side_effect=fake_auth_err):
            with self.assertRaises(CredentialError):
                client.probe_workspace()

    def test_demo_client_probe(self):
        msg, details = linear.probe_connection(linear.DemoClient())
        self.assertIn("Vestra Demo Workspace", msg)
        self.assertEqual(details["team_key"], "ENG")


class PagerDutyProviderTests(unittest.TestCase):
    def test_ssrf_and_missing_credential(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(pagerduty.DEFAULT_API_KEY_ENV_VAR, None)
            with self.assertRaises(ProviderNotConfiguredError):
                pagerduty.build_client({})
        with self.assertRaises(CredentialError):
            pagerduty.build_client({}, secret_value="bad\r\nkey")
        for bad_url in ("http://api.pagerduty.com", "https://127.0.0.1", "https://169.254.169.254", "https://pd.internal"):
            with self.assertRaises(IntegrationError, msg=bad_url):
                pagerduty.build_client({"api_root": bad_url}, secret_value="pd_key_123")

    def test_live_probe_token_header_and_pagination(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/abilities"):
                return _FakeResponse({"abilities": ["sso", "teams"]})
            if request.full_url.endswith("/escalation_policies?limit=1"):
                return _FakeResponse({"escalation_policies": [{"id": "PE1", "name": "Primary"}]})
            if "offset=0" in request.full_url:
                return _FakeResponse({"escalation_policies": [{"id": "PE1"}], "more": True})
            if "offset=1" in request.full_url:
                return _FakeResponse({"escalation_policies": [{"id": "PE2"}], "more": False})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        client = pagerduty.build_client({}, secret_value="pd_test_tok_77")
        self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = pagerduty.probe_connection(client)
            self.assertIn("2 account abilities", msg)
            self.assertEqual(details["abilities_count"], 2)
            self.assertEqual(details["escalation_policies_sampled"], 1)

            policies = client.list_escalation_policies()
            self.assertEqual([p["id"] for p in policies], ["PE1", "PE2"])

        headers_0 = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(headers_0["authorization"], "Token token=pd_test_tok_77")
        self.assertEqual(headers_0["user-agent"], "Vestra-Compliance/0.3")
        self.assertIn("application/vnd.pagerduty+json", headers_0["accept"])

    def test_demo_client_probe(self):
        msg, details = pagerduty.probe_connection(pagerduty.DemoClient())
        self.assertIn("PagerDuty", msg)
        self.assertGreater(details["abilities_count"], 0)


class SnowflakeProviderTests(unittest.TestCase):
    def test_account_identifier_ssrf_and_sql_guards(self):
        acct_id, host = snowflake.validate_account_identifier("Acme-Prod.US-East-1")
        self.assertEqual(acct_id, "acme-prod.us-east-1")
        self.assertEqual(host, "acme-prod.us-east-1.snowflakecomputing.com")

        bad_ids = [
            "https://evil.example.com",
            "acme.snowflakecomputing.com",
            "127.0.0.1",
            "169.254.169.254",
            "acme/path",
            "user@acme",
            "acme:443",
            "acme..prod",
            "acme\r\nX-Inject: 1",
            "bad_id",
        ]
        for bad in bad_ids:
            with self.assertRaises(IntegrationError, msg=bad):
                snowflake.validate_account_identifier(bad)

        with self.assertRaises(ProviderNotConfiguredError):
            snowflake.build_client({"account_identifier": "acme-prod"})
        with self.assertRaises(IntegrationError):
            snowflake.build_client(
                {"account_identifier": "acme-prod", "warehouse": "WH; DROP TABLE X", "role": "READ_ROLE"},
                secret_value="sf_tok_1",
            )

        client = snowflake.build_client(
            {"account_identifier": "acme-prod", "warehouse": "COMP_WH", "role": "COMP_RO"},
            secret_value="sf_tok_1",
        )
        for unsafe_sql in (
            "DROP TABLE users",
            "INSERT INTO audit VALUES (1)",
            "SELECT 1; DROP TABLE users",
            "ALTER ACCOUNT SET NETWORK_POLICY = ''",
        ):
            with self.assertRaises(IntegrationError, msg=unsafe_sql):
                client.execute_statement(unsafe_sql)

    def test_live_probe_async_poll_and_partitions(self):
        calls = []

        def fake_open(request, timeout):
            body = json.loads(request.data.decode("utf-8")) if request.data else None
            calls.append((request.get_method(), request.full_url, dict(request.header_items()), body))
            if request.get_method() == "POST" and body["statement"] == "SELECT CURRENT_ACCOUNT()":
                return _FakeResponse({
                    "resultSetMetaData": {"rowType": [{"name": "CURRENT_ACCOUNT()"}]},
                    "data": [["ACME_PROD"]],
                })
            if request.get_method() == "POST" and body["statement"] == "SHOW USERS":
                return _FakeResponse({"code": "333334", "statementHandle": "stmt-99"})
            if request.full_url.endswith("/api/v2/statements/stmt-99"):
                return _FakeResponse({
                    "statementHandle": "stmt-99",
                    "resultSetMetaData": {
                        "rowType": [{"name": "name"}, {"name": "ext_authn_duo"}],
                        "partitionInfo": [{"rowCount": 1}, {"rowCount": 1}],
                    },
                    "data": [["ALICE", "true"]],
                })
            if request.full_url.endswith("/api/v2/statements/stmt-99?partition=1"):
                return _FakeResponse({"data": [["BOB", "false"]]})
            raise AssertionError("Unexpected request: %s" % request.full_url)

        client = snowflake.SnowflakeClient(
            "acme-prod",
            "COMP_WH",
            "COMP_RO",
            token_value="sf_live_tok_88",
            sleep=lambda _: None,
        )
        self.assertEqual(client.api_root, "https://acme-prod.snowflakecomputing.com")
        self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = snowflake.probe_connection(client)
            self.assertIn("ACME_PROD", msg)
            self.assertEqual(details["account"], "ACME_PROD")
            users = client.list_users()
            self.assertEqual([u["name"] for u in users], ["ALICE", "BOB"])

        headers_0 = {k.lower(): v for k, v in calls[0][2].items()}
        self.assertEqual(headers_0["authorization"], "Bearer sf_live_tok_88")
        self.assertEqual(headers_0["user-agent"], "Vestra-Compliance/0.3")

    def test_demo_client_probe(self):
        msg, details = snowflake.probe_connection(snowflake.DemoClient())
        self.assertIn("VESTRA_DEMO", msg)
        self.assertEqual(details["warehouse"], "COMPLIANCE_WH")


class MongoDBAtlasProviderTests(unittest.TestCase):
    def test_group_id_client_id_and_ssrf_validation(self):
        with self.assertRaises(ProviderNotConfiguredError):
            mongodb_atlas.build_client({"group_id": "507f1f77bcf86cd799439011"})
        for bad_gid in ("../admin", "not-hex-24-chars-long-00", "1234", "507f1f77bcf86cd79943901g"):
            with self.assertRaises(IntegrationError, msg=bad_gid):
                mongodb_atlas.validate_group_id(bad_gid)
        for bad_url in ("http://cloud.mongodb.com", "https://169.254.169.254", "https://localhost"):
            with self.assertRaises(IntegrationError, msg=bad_url):
                mongodb_atlas.build_client(
                    {"group_id": "507f1f77bcf86cd799439011", "client_id": "mdb_sa_1", "api_root": bad_url},
                    secret_value="cred_val_1",
                )
            with self.assertRaises(IntegrationError, msg=bad_url):
                mongodb_atlas.build_client(
                    {"group_id": "507f1f77bcf86cd799439011", "client_id": "mdb_sa_1", "token_url": bad_url},
                    secret_value="cred_val_1",
                )

    def test_live_oauth2_exchange_probe_and_audit_404_vs_403(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.get_method(), request.full_url, dict(request.header_items())))
            if request.full_url == mongodb_atlas.TOKEN_URL:
                return _FakeResponse({"access_token": "atlas_tok_abc", "expires_in": 3600})
            if request.full_url.endswith("/api/atlas/v2/groups/507f1f77bcf86cd799439011"):
                return _FakeResponse({"id": "507f1f77bcf86cd799439011", "name": "ProdDB", "orgId": "org1", "clusterCount": 3})
            if request.full_url.endswith("/auditLog"):
                raise _http_error(request.full_url, 404)
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        client = mongodb_atlas.build_client(
            {"group_id": "507f1f77bcf86cd799439011", "client_id": "mdb_sa_prod"},
            secret_value="atlas_sa_val_99",
        )
        self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = mongodb_atlas.probe_connection(client)
            self.assertIn("ProdDB", msg)
            self.assertEqual(details["cluster_count"], 3)
            audit = client.get_auditing_configuration()
            self.assertEqual(audit["enabled"], False)

        # Token exchanged once and reused for subsequent GET requests.
        token_calls = [item for item in seen if item[1] == mongodb_atlas.TOKEN_URL]
        self.assertEqual(len(token_calls), 1)
        token_hdrs = {k.lower(): v for k, v in token_calls[0][2].items()}
        self.assertTrue(token_hdrs["authorization"].startswith("Basic "))
        group_hdrs = {k.lower(): v for k, v in seen[1][2].items()}
        self.assertEqual(group_hdrs["authorization"], "Bearer atlas_tok_abc")
        self.assertIn("application/vnd.atlas.", group_hdrs["accept"])

        # HTTP 403 on auditLog must remain a CredentialError, never "not enabled".
        def fake_403(request, _timeout):
            raise _http_error(request.full_url, 403)

        with mock.patch.object(http_module, "open_url", side_effect=fake_403):
            with self.assertRaises(CredentialError):
                client.get_auditing_configuration()

    def test_demo_client_probe(self):
        msg, details = mongodb_atlas.probe_connection(mongodb_atlas.DemoClient())
        self.assertIn("Vestra Production Data", msg)
        self.assertEqual(details["cluster_count"], 2)


class StripeProviderTests(unittest.TestCase):
    def test_ssrf_and_missing_credential(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(stripe.DEFAULT_API_KEY_ENV_VAR, None)
            with self.assertRaises(ProviderNotConfiguredError):
                stripe.build_client({})
        for bad_url in ("http://api.stripe.com", "https://127.0.0.1", "https://169.254.169.254", "https://stripe.local"):
            with self.assertRaises(IntegrationError, msg=bad_url):
                stripe.build_client({"api_root": bad_url}, secret_value="rk_" + "test_fake_123")

    def test_live_probe_and_cursor_pagination(self):
        seen = []
        test_key = "rk_" + "test_vestra_001"

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/v1/account"):
                return _FakeResponse({
                    "id": "acct_123",
                    "country": "US",
                    "charges_enabled": True,
                    "business_profile": {"name": "Acme Billing"},
                })
            if "starting_after=we_1" in request.full_url:
                return _FakeResponse({"object": "list", "data": [{"id": "we_2", "url": "https://b.example.com/hook"}], "has_more": False})
            if "/v1/webhook_endpoints" in request.full_url:
                return _FakeResponse({"object": "list", "data": [{"id": "we_1", "url": "https://a.example.com/hook"}], "has_more": True})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        client = stripe.build_client({}, secret_value=test_key)
        self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = stripe.probe_connection(client)
            self.assertIn("Acme Billing", msg)
            self.assertEqual(details["account_id"], "acct_123")
            hooks = client.list_webhook_endpoints()
            self.assertEqual([h["id"] for h in hooks], ["we_1", "we_2"])

        headers_0 = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(headers_0["authorization"], "Bearer " + test_key)
        self.assertEqual(headers_0["user-agent"], "Vestra-Compliance/0.3")

    def test_demo_client_probe(self):
        msg, details = stripe.probe_connection(stripe.DemoClient())
        self.assertIn("Vestra Demo Payments", msg)
        self.assertEqual(details["account_id"], "acct_1DemoVestra0001")


# ------------------------------------------------------------------ checks


class LinearChangeTrackingCheckTests(unittest.TestCase):
    def test_demo_pass_fail_empty_error_and_entities(self):
        demo_res = linear_change_tracking.run(linear.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["total"], 4)
        self.assertEqual(demo_res.evidence["passing_count"], 3)
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "6.5.1", "linear_change_tracking")

        extracted = engine_entities.extract_vendor_entities("linear_change_tracking", {"evidence": demo_res.evidence})
        self.assertEqual(extracted["passing_count"], 3)
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["total_count"], 4)
        self.assertEqual(extracted["entities"][0]["status"], "failing")

        class _PassClient:
            team_key = "CHG"

            def list_team_issues(self):
                return [
                    {
                        "id": "1",
                        "identifier": "CHG-1",
                        "title": "Approved deploy",
                        "assignee": {"name": "Elena"},
                        "state": {"name": "Done", "type": "completed"},
                        "labels": {"nodes": []},
                    },
                    {
                        "id": "2",
                        "identifier": "CHG-2",
                        "title": "Canceled draft",
                        "assignee": None,
                        "state": {"name": "Canceled", "type": "canceled"},
                        "labels": {"nodes": []},
                    },
                ]

        pass_res = linear_change_tracking.run(_PassClient())
        self.assertEqual(pass_res.status, "pass")
        self.assertEqual(pass_res.evidence["total"], 1)
        self.assertEqual(pass_res.evidence["canceled_skipped"], 1)

        class _EmptyClient:
            team_key = "CHG"

            def list_team_issues(self):
                return []

        empty_res = linear_change_tracking.run(_EmptyClient())
        self.assertEqual(empty_res.status, "check_failed")

        class _ErrorClient:
            team_key = "CHG"

            def list_team_issues(self):
                raise CredentialError("Linear rejected the API key")

        err_res = linear_change_tracking.run(_ErrorClient())
        self.assertEqual(err_res.status, "check_failed")
        self.assertEqual(err_res.evidence["error_kind"], "credential_error")


class PagerDutyChecksTests(unittest.TestCase):
    def test_oncall_coverage_demo_pass_fail_empty_error(self):
        demo_res = pagerduty_oncall_coverage.run(pagerduty.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["passing_count"], 2)
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "12.10.3", "pagerduty_oncall_coverage")

        extracted = engine_entities._extract_standard_entities(demo_res.evidence)
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["external_id"], "PE1003")

        class _PassClient:
            def list_escalation_policies(self):
                return [{"id": "PE1", "name": "Prod", "escalation_rules": [{"targets": [{"id": "T1"}]}]}]

            def list_oncalls(self):
                return [{"escalation_policy": {"id": "PE1"}, "user": {"id": "U1"}}]

        self.assertEqual(pagerduty_oncall_coverage.run(_PassClient()).status, "pass")

        class _EmptyClient:
            def list_escalation_policies(self):
                return []

            def list_oncalls(self):
                return []

        self.assertEqual(pagerduty_oncall_coverage.run(_EmptyClient()).status, "check_failed")

        class _ErrorClient:
            def list_escalation_policies(self):
                raise IntegrationError("Provider returned HTTP 503", kind="http_error", status=503)

        err_res = pagerduty_oncall_coverage.run(_ErrorClient())
        self.assertEqual(err_res.status, "check_failed")
        self.assertEqual(err_res.evidence["http_status"], 503)

    def test_incident_response_demo_pass_fail_empty_error(self):
        demo_res = pagerduty_incident_response.run(pagerduty.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "12.10.1", "pagerduty_incident_response")

        extracted = engine_entities.extract_vendor_entities("pagerduty_incident_response", {"evidence": demo_res.evidence})
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["external_id"], "PINC903")

        recent_ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        class _PassClient:
            def list_services(self):
                return [
                    {"id": "S1", "name": "Payments", "status": "active", "escalation_policy": {"id": "PE1"}},
                    {"id": "S2", "name": "Old", "status": "disabled", "escalation_policy": None},
                ]

            def list_recent_incidents(self):
                return [
                    {
                        "id": "INC1",
                        "incident_number": 10,
                        "title": "Minor spike",
                        "status": "triggered",
                        "urgency": "high",
                        "created_at": recent_ts,
                        "assignments": [{"assignee": {"id": "U1"}}],
                    }
                ]

        pass_res = pagerduty_incident_response.run(_PassClient())
        self.assertEqual(pass_res.status, "pass")
        self.assertEqual(pass_res.evidence["disabled_services_skipped"], 1)

        class _FailServiceClient:
            def list_services(self):
                return [{"id": "S1", "name": "Orphan Service", "status": "active", "escalation_policy": None}]

            def list_recent_incidents(self):
                return []

        fail_res = pagerduty_incident_response.run(_FailServiceClient())
        self.assertEqual(fail_res.status, "fail")
        self.assertIn("no escalation policy", fail_res.evidence["entities"][0]["reason"])

        class _EmptyServicesClient:
            def list_services(self):
                return []

            def list_recent_incidents(self):
                return []

        self.assertEqual(pagerduty_incident_response.run(_EmptyServicesClient()).status, "check_failed")

        class _ErrClient:
            def list_services(self):
                raise CredentialError("Rejected token")

        self.assertEqual(pagerduty_incident_response.run(_ErrClient()).status, "check_failed")


class SnowflakeChecksTests(unittest.TestCase):
    def test_mfa_and_network_policy_demo_pass_fail_empty_error(self):
        demo_res = snowflake_mfa_and_network_policy.run(snowflake.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["service_users_skipped"], 1)
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "8.4.2", "snowflake_mfa_and_network_policy")

        extracted = engine_entities.extract_vendor_entities(
            "snowflake_mfa_and_network_policy", {"evidence": demo_res.evidence}
        )
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["external_id"], "JORDAN_HALE")

        class _PassClient:
            account_identifier = "acme-prod"

            def list_users(self):
                return [
                    {"name": "ALICE", "type": "PERSON", "disabled": "false", "ext_authn_duo": "true"},
                    {"name": "BOT", "type": "SERVICE", "disabled": "false", "ext_authn_duo": "false"},
                ]

            def list_network_policies(self):
                return [{"name": "CORP_NET", "entries_in_allowed_ip_list": "2"}]

            def get_account_network_policy(self):
                return "CORP_NET"

        self.assertEqual(snowflake_mfa_and_network_policy.run(_PassClient()).status, "pass")

        class _NoPolicyClient(_PassClient):
            def get_account_network_policy(self):
                return None

        no_pol = snowflake_mfa_and_network_policy.run(_NoPolicyClient())
        self.assertEqual(no_pol.status, "fail")
        self.assertEqual(no_pol.evidence["entities"][0]["resource_type"], "snowflake_network_policy")

        class _EmptyUsersClient(_PassClient):
            def list_users(self):
                return []

        self.assertEqual(snowflake_mfa_and_network_policy.run(_EmptyUsersClient()).status, "check_failed")

        class _ErrClient:
            account_identifier = "acme-prod"

            def list_users(self):
                raise IntegrationError("SQL API failed", kind="http_error", status=500)

        self.assertEqual(snowflake_mfa_and_network_policy.run(_ErrClient()).status, "check_failed")

    def test_accountadmin_least_privilege_demo_pass_fail_empty_error(self):
        demo_res = snowflake_accountadmin_least_privilege.run(snowflake.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "7.2.4", "snowflake_accountadmin_least_privilege")

        class _PassClient:
            account_identifier = "acme-prod"

            def list_accountadmin_grants(self):
                return [
                    {"granted_to": "USER", "grantee_name": "ALICE"},
                    {"granted_to": "USER", "grantee_name": "BOB"},
                ]

            def list_users(self):
                return [
                    {"name": "ALICE", "disabled": "false", "ext_authn_duo": "true"},
                    {"name": "BOB", "disabled": "false", "ext_authn_duo": "true"},
                ]

        self.assertEqual(snowflake_accountadmin_least_privilege.run(_PassClient()).status, "pass")

        class _ExcessAndRoleClient:
            account_identifier = "acme-prod"

            def list_accountadmin_grants(self):
                return [
                    {"granted_to": "USER", "grantee_name": "U1"},
                    {"granted_to": "USER", "grantee_name": "U2"},
                    {"granted_to": "USER", "grantee_name": "U3"},
                    {"granted_to": "USER", "grantee_name": "U4"},
                    {"granted_to": "USER", "grantee_name": "U5"},
                    {"granted_to": "ROLE", "grantee_name": "CUSTOM_OPS"},
                ]

            def list_users(self):
                return [
                    {"name": "U1", "disabled": "false", "ext_authn_duo": "true"},
                    {"name": "U2", "disabled": "false", "ext_authn_duo": "true"},
                    {"name": "U3", "disabled": "false", "ext_authn_duo": "true"},
                    {"name": "U4", "disabled": "false", "ext_authn_duo": "true"},
                    {"name": "U5", "disabled": "true", "ext_authn_duo": "true"},
                ]

        fail_res = snowflake_accountadmin_least_privilege.run(_ExcessAndRoleClient())
        self.assertEqual(fail_res.status, "fail")
        failing_ids = {e["id"] for e in fail_res.evidence["entities"] if e["status"] == "failing"}
        self.assertIn("accountadmin_threshold", failing_ids)
        self.assertIn("U5", failing_ids)
        self.assertIn("role:CUSTOM_OPS", failing_ids)

        extracted = engine_entities._extract_standard_entities(fail_res.evidence)
        self.assertEqual(extracted["failing_count"], 3)

        class _EmptyGrantsClient:
            account_identifier = "acme-prod"

            def list_accountadmin_grants(self):
                return []

            def list_users(self):
                return [{"name": "ALICE", "disabled": "false", "ext_authn_duo": "true"}]

        self.assertEqual(snowflake_accountadmin_least_privilege.run(_EmptyGrantsClient()).status, "check_failed")


class MongoDBAtlasChecksTests(unittest.TestCase):
    def test_network_access_demo_pass_fail_empty_error_and_capping(self):
        demo_res = mongodb_atlas_network_access.run(mongodb_atlas.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["passing_count"], 2)
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "1.3.1", "mongodb_atlas_network_access")

        extracted = engine_entities.extract_vendor_entities(
            "mongodb_atlas_network_access", {"evidence": demo_res.evidence}
        )
        self.assertEqual(extracted["entities"][0]["external_id"], "0.0.0.0/0")

        class _PassClient:
            group_id = "507f1f77bcf86cd799439011"

            def list_access_list(self):
                return [
                    {"cidrBlock": "203.0.113.10/32", "comment": "Office egress"},
                    {"awsSecurityGroup": "sg-123456"},
                ]

        self.assertEqual(mongodb_atlas_network_access.run(_PassClient()).status, "pass")

        class _BroadIpv6AndV4Client:
            group_id = "507f1f77bcf86cd799439011"

            def list_access_list(self):
                return [
                    {"cidrBlock": "::/0"},
                    {"cidrBlock": "0.0.0.0/1"},
                ]

        broad_res = mongodb_atlas_network_access.run(_BroadIpv6AndV4Client())
        self.assertEqual(broad_res.status, "fail")
        self.assertEqual(broad_res.evidence["failing_count"], 2)

        class _LargeClient:
            group_id = "507f1f77bcf86cd799439011"

            def list_access_list(self):
                return [{"cidrBlock": "198.51.100.%d/32" % (i % 250)} for i in range(LIST_LIMIT + 15)]

        large_res = mongodb_atlas_network_access.run(_LargeClient())
        self.assertEqual(large_res.status, "pass")
        self.assertTrue(large_res.evidence["lists_truncated"])
        self.assertEqual(len(large_res.evidence["entities"]), LIST_LIMIT)
        self.assertEqual(large_res.evidence["total"], LIST_LIMIT + 15)

        class _EmptyClient:
            group_id = "507f1f77bcf86cd799439011"

            def list_access_list(self):
                return []

        self.assertEqual(mongodb_atlas_network_access.run(_EmptyClient()).status, "check_failed")

    def test_cluster_security_demo_pass_fail_empty_error(self):
        demo_res = mongodb_atlas_cluster_security.run(mongodb_atlas.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "3.5.1", "mongodb_atlas_cluster_security")

        class _PassClient:
            group_id = "507f1f77bcf86cd799439011"

            def list_clusters(self):
                return [
                    {
                        "id": "c1",
                        "name": "prod-cluster",
                        "stateName": "IDLE",
                        "minimumEnabledTlsProtocol": "TLS1_3",
                        "encryptionAtRestProvider": "GCP",
                        "backupEnabled": True,
                    },
                    {
                        "id": "c-old",
                        "name": "deleted-cluster",
                        "stateName": "DELETED",
                        "minimumEnabledTlsProtocol": "TLS1_0",
                        "encryptionAtRestProvider": "NONE",
                        "backupEnabled": False,
                    },
                ]

            def get_auditing_configuration(self):
                return {"enabled": True}

        pass_res = mongodb_atlas_cluster_security.run(_PassClient())
        self.assertEqual(pass_res.status, "pass")
        self.assertEqual(pass_res.evidence["clusters_checked"], 1)

        class _AuditOffClient(_PassClient):
            def get_auditing_configuration(self):
                return {"enabled": False}

        audit_off = mongodb_atlas_cluster_security.run(_AuditOffClient())
        self.assertEqual(audit_off.status, "fail")
        self.assertEqual(audit_off.evidence["entities"][0]["id"], "project_audit_log")

        class _EmptyClustersClient(_PassClient):
            def list_clusters(self):
                return []

        self.assertEqual(mongodb_atlas_cluster_security.run(_EmptyClustersClient()).status, "check_failed")

        class _ErrClient:
            group_id = "507f1f77bcf86cd799439011"

            def list_clusters(self):
                raise CredentialError("Atlas OAuth rejected")

        self.assertEqual(mongodb_atlas_cluster_security.run(_ErrClient()).status, "check_failed")


class StripeWebhookTlsSecurityCheckTests(unittest.TestCase):
    def test_demo_pass_fail_sanitization_empty_error(self):
        demo_res = stripe_webhook_tls_security.run(stripe.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.evidence["passing_count"], 2)
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        _assert_canonical_evidence(self, demo_res.evidence)
        _assert_clean_result(self, demo_res, "4.2.1", "stripe_webhook_tls_security")

        extracted = engine_entities.extract_vendor_entities(
            "stripe_webhook_tls_security", {"evidence": demo_res.evidence}
        )
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["external_id"], "we_1DemoLegacy0003")

        class _PassClient:
            def list_webhook_endpoints(self):
                return [
                    {
                        "id": "we_ok",
                        "url": "https://hooks.example.com/stripe",
                        "status": "enabled",
                        "api_version": "2024-06-20",
                        "enabled_events": ["charge.succeeded"],
                    },
                    {
                        "id": "we_disabled",
                        "url": "http://legacy.example.com/hook",
                        "status": "disabled",
                        "api_version": "2018-01-01",
                        "enabled_events": [],
                    },
                ]

        pass_res = stripe_webhook_tls_security.run(_PassClient())
        self.assertEqual(pass_res.status, "pass")
        self.assertEqual(pass_res.evidence["disabled_skipped"], 1)

        class _BadHooksClient:
            def list_webhook_endpoints(self):
                return [
                    {
                        "id": "we_creds",
                        "url": "https://admin:superval@hooks.example.com/cb?token=leaked99",
                        "status": "enabled",
                        "api_version": "2024-06-20",
                        "enabled_events": ["charge.succeeded"],
                    },
                    {
                        "id": "we_local",
                        "url": "https://127.0.0.1/stripe",
                        "status": "enabled",
                        "api_version": "2018-05-21",
                        "enabled_events": [],
                    },
                ]

        bad_res = stripe_webhook_tls_security.run(_BadHooksClient())
        self.assertEqual(bad_res.status, "fail")
        self.assertEqual(bad_res.evidence["failing_count"], 2)
        blob = json.dumps(bad_res.as_dict())
        self.assertNotIn("superval", blob)
        self.assertNotIn("leaked99", blob)
        _assert_clean_result(self, bad_res, "4.2.1", "stripe_webhook_tls_security")

        class _EmptyClient:
            def list_webhook_endpoints(self):
                return []

        self.assertEqual(stripe_webhook_tls_security.run(_EmptyClient()).status, "check_failed")

        class _AllDisabledClient:
            def list_webhook_endpoints(self):
                return [{"id": "we_off", "url": "https://hooks.example.com/cb", "status": "disabled"}]

        self.assertEqual(stripe_webhook_tls_security.run(_AllDisabledClient()).status, "check_failed")

        class _ErrClient:
            def list_webhook_endpoints(self):
                raise CredentialError("Stripe key invalid")

        self.assertEqual(stripe_webhook_tls_security.run(_ErrClient()).status, "check_failed")


class CrossProviderIntegrationEdgeTests(unittest.TestCase):
    def test_all_checks_support_control_id_override_for_multi_framework_mapping(self):
        for expected_module, _default_ctrl, _provider, mod, demo_cls in CHECK_MODULES:
            result = mod.run(demo_cls(), control_id="CC_CUSTOM_TEST")
            _assert_clean_result(self, result, "CC_CUSTOM_TEST", expected_module)
            _assert_canonical_evidence(self, result.evidence)

    def test_all_providers_build_from_env_vars_without_network_io(self):
        env_patch = {
            linear.DEFAULT_API_KEY_ENV_VAR: "lin_env_val_1",
            pagerduty.DEFAULT_API_KEY_ENV_VAR: "pd_env_val_1",
            snowflake.DEFAULT_TOKEN_ENV_VAR: "sf_env_val_1",
            mongodb_atlas.DEFAULT_CREDENTIAL_ENV_VAR: "mdb_env_val_1",
            stripe.DEFAULT_API_KEY_ENV_VAR: "rk_" + "test_env_val_1",
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            c_lin = linear.build_client({"team_key": "OPS"})
            c_pd = pagerduty.build_client({})
            c_sf = snowflake.build_client({"account_identifier": "acme-prod", "warehouse": "WH1", "role": "RO1"})
            c_mdb = mongodb_atlas.build_client(
                {"group_id": "507f1f77bcf86cd799439011", "client_id": "mdb_sa_env"}
            )
            c_st = stripe.build_client({})
            for client in (c_lin, c_pd, c_sf, c_mdb, c_st):
                self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

    def test_snowflake_network_policy_and_grants_live_sql_parsing(self):
        def fake_open(request, _timeout):
            body = json.loads(request.data.decode("utf-8"))
            sql = body["statement"]
            if "SHOW PARAMETERS" in sql:
                return _FakeResponse({
                    "resultSetMetaData": {"rowType": [{"name": "key"}, {"name": "value"}]},
                    "data": [["NETWORK_POLICY", "PROD_NET_POL"]],
                })
            if "SHOW GRANTS OF ROLE ACCOUNTADMIN" in sql:
                return _FakeResponse({
                    "resultSetMetaData": {"rowType": [{"name": "role"}, {"name": "granted_to"}, {"name": "grantee_name"}]},
                    "data": [["ACCOUNTADMIN", "USER", "ALICE"]],
                })
            raise AssertionError("Unexpected SQL: %s" % sql)

        client = snowflake.build_client(
            {"account_identifier": "acme-prod", "warehouse": "COMP_WH", "role": "COMP_RO"},
            secret_value="sf_tok_live_99",
        )
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            self.assertEqual(client.get_account_network_policy(), "PROD_NET_POL")
            grants = client.list_accountadmin_grants()
            self.assertEqual(grants, [{"role": "ACCOUNTADMIN", "granted_to": "USER", "grantee_name": "ALICE"}])

    def test_pagerduty_and_atlas_pagination_limits_raise_bounded_errors(self):
        pd_client = pagerduty.build_client({}, secret_value="pd_key_limit")

        def endless_pd(_request, _timeout):
            return _FakeResponse({"escalation_policies": [{"id": "PE1"}], "more": True})

        with mock.patch.object(http_module, "open_url", side_effect=endless_pd):
            with self.assertRaises(IntegrationError) as caught_pd:
                pd_client.list_escalation_policies()
            self.assertEqual(caught_pd.exception.kind, "pagination_limit")

        atlas_client = mongodb_atlas.build_client(
            {"group_id": "507f1f77bcf86cd799439011", "client_id": "mdb_sa_limit"},
            secret_value="mdb_cred_limit",
        )

        def endless_atlas(request, _timeout):
            if request.full_url == mongodb_atlas.TOKEN_URL:
                return _FakeResponse({"access_token": "tok_limit", "expires_in": 3600})
            return _FakeResponse({
                "results": [{"cidrBlock": "203.0.113.1/32"}],
                "totalCount": 10000,
                "links": [{"rel": "next", "href": "https://cloud.mongodb.com/next"}],
            })

        with mock.patch.object(http_module, "open_url", side_effect=endless_atlas):
            with self.assertRaises(IntegrationError) as caught_atlas:
                atlas_client.list_access_list()
            self.assertEqual(caught_atlas.exception.kind, "pagination_limit")


if __name__ == "__main__":
    unittest.main()
