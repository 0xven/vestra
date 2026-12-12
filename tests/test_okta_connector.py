"""Tests for the Okta provider connector and its three compliance checks."""

from datetime import datetime, timedelta, timezone
from email.message import Message
import json
from pathlib import Path
import re
import unittest

from src.checks import okta_admin_roles, okta_inactive_users, okta_mfa_enforcement
from src.checks.support import LIST_LIMIT
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.providers.okta import (
    DemoOktaClient,
    MAX_PAGES,
    OKTA_SPEC,
    OktaClient,
    SPEC,
    build_okta_client,
    validate_okta_domain,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PERMISSION_ERROR = CredentialError("Provider rejected the credential with HTTP 403. Check the token and its scopes.")
OUTAGE_ERROR = IntegrationError("Provider returned HTTP 503", kind="http_error", status=503)


def assert_clean_result(case: unittest.TestCase, result) -> None:
    """Every CheckResult must serialize to plain JSON with zero secret hints or em dashes."""
    blob = json.dumps(result.as_dict())
    lowered = blob.lower()
    for hint in ("secret", "password", "bearer ", "authorization", "api_key"):
        case.assertNotIn(hint, lowered)
    case.assertNotIn("\u2014", blob)


class FakeOktaHttp:
    """Offline stand-in for JsonHttpClient supporting route + param matching and headers."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def _lookup(self, path, params=None):
        self.calls.append((path, params))
        key_with_params = (path, tuple(sorted((params or {}).items())))
        if key_with_params in self.responses:
            value = self.responses[key_with_params]
        elif path in self.responses:
            value = self.responses[path]
        else:
            raise IntegrationError("Provider returned HTTP 404", kind="http_error", status=404)
        if callable(value):
            value = value(path, params)
        if isinstance(value, Exception):
            raise value
        return value

    def get(self, path, params=None):
        result = self._lookup(path, params)
        if isinstance(result, tuple) and len(result) == 2:
            return result[0]
        return result

    def get_page(self, path, params=None):
        result = self._lookup(path, params)
        if isinstance(result, tuple) and len(result) == 2:
            return result
        return result, {}


class StubOktaClient:
    """Configurable in-memory Okta client for check unit tests."""

    def __init__(
        self,
        *,
        domain="acme.okta.com",
        users=None,
        factors=None,
        policies=None,
        super_admins=None,
        error=None,
    ):
        self.domain = domain
        self._users = users if users is not None else []
        self._factors = factors if factors is not None else {}
        self._policies = policies if policies is not None else []
        self._super_admins = super_admins if super_admins is not None else []
        self._error = error

    def _maybe_raise(self):
        if self._error is not None:
            raise self._error

    def list_active_users(self):
        self._maybe_raise()
        return self._users

    def list_user_factors(self, user_id):
        self._maybe_raise()
        value = self._factors.get(user_id, [])
        if isinstance(value, Exception):
            raise value
        return value

    def list_mfa_policies(self):
        self._maybe_raise()
        return self._policies

    def list_super_admins(self):
        self._maybe_raise()
        return self._super_admins


def _make_user(user_id, login, last_login, *, status="ACTIVE", first="Alex", last="Morgan"):
    return {
        "id": user_id,
        "status": status,
        "lastLogin": last_login,
        "profile": {
            "firstName": first,
            "lastName": last,
            "email": login,
            "login": login,
        },
    }


class OktaSpecAndContractTests(unittest.TestCase):
    def test_provider_spec_matches_site_repo_contract(self):
        self.assertIs(SPEC, OKTA_SPEC)
        self.assertEqual(OKTA_SPEC.id, "okta")
        self.assertEqual(OKTA_SPEC.name, "Okta")
        self.assertEqual(
            tuple(OKTA_SPEC.required_scopes),
            ("okta.users.read", "okta.roles.read", "okta.policies.read", "okta.factors.read"),
        )
        self.assertEqual(tuple(OKTA_SPEC.required_config), ("domain",))
        self.assertTrue(OKTA_SPEC.docs_url.startswith("https://"))
        self.assertTrue(OKTA_SPEC.api_root.startswith("https://"))

        # Exact regex used by site/test/repo.ts to extract connector display names.
        source = (REPO_ROOT / "src/integrations/providers/okta.py").read_text(encoding="utf-8")
        matches = re.findall(r'\bid="(\w+)",\s*name="([^"]+)"', source)
        self.assertIn(("okta", "Okta"), matches)

    def test_provider_declaration_contains_no_secret_hints(self):
        blob = json.dumps(OKTA_SPEC.as_dict()).lower()
        for hint in ("secret", "password", "bearer "):
            self.assertNotIn(hint, blob)

    def test_zero_em_dashes_across_okta_files(self):
        files = [
            REPO_ROOT / "src/integrations/providers/okta.py",
            REPO_ROOT / "src/checks/okta_mfa_enforcement.py",
            REPO_ROOT / "src/checks/okta_admin_roles.py",
            REPO_ROOT / "src/checks/okta_inactive_users.py",
            REPO_ROOT / "tests/test_okta_connector.py",
        ]
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, "Em dash found in %s" % path)


class OktaDomainValidationTests(unittest.TestCase):
    def test_valid_domains_are_normalized(self):
        self.assertEqual(validate_okta_domain("acme.okta.com"), "acme.okta.com")
        self.assertEqual(validate_okta_domain("  ACME.OKTAPREVIEW.COM "), "acme.oktapreview.com")
        self.assertEqual(validate_okta_domain("id.acme-corp.com"), "id.acme-corp.com")

    def test_empty_domain_raises_not_configured(self):
        with self.assertRaises(ProviderNotConfiguredError):
            validate_okta_domain("   ")

    def test_scheme_path_ip_and_loopback_injections_are_rejected(self):
        invalid = [
            "http://acme.okta.com",
            "https://acme.okta.com",
            "https://acme.okta.com/api/v1",
            "acme.okta.com/api/v1",
            "acme.okta.com?foo=bar",
            "acme.okta.com#fragment",
            "user@acme.okta.com",
            "acme.okta.com:8443",
            "acme.okta.com\\evil",
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "localhost",
            "evil.localhost",
            "tenant.local",
            "tenant.internal",
            "singlelabel",
            ".acme.okta.com",
            "acme.okta.com.",
            "acme..okta.com",
            "acme.okta.com\r\nX-Injected: 1",
        ]
        for candidate in invalid:
            with self.assertRaises(IntegrationError, msg="Expected rejection for %r" % candidate):
                validate_okta_domain(candidate)


class OktaClientTests(unittest.TestCase):
    def test_default_ssws_and_bearer_auth_headers(self):
        ssws_client = OktaClient("acme.okta.com", token_value="00token123")
        self.assertEqual(ssws_client._http._headers["Authorization"], "SSWS 00token123")
        self.assertEqual(ssws_client._http.api_root, "https://acme.okta.com")

        bearer_prefix = OktaClient("acme.okta.com", token_value="Bearer oauth-jwt-123")
        self.assertEqual(bearer_prefix._http._headers["Authorization"], "Bearer oauth-jwt-123")

        bearer_scheme = OktaClient("acme.okta.com", token_value="oauth-jwt-456", auth_scheme="bearer")
        self.assertEqual(bearer_scheme._http._headers["Authorization"], "Bearer oauth-jwt-456")

        ssws_prefix = OktaClient("acme.okta.com", token_value="SSWS 00prefixed")
        self.assertEqual(ssws_prefix._http._headers["Authorization"], "SSWS 00prefixed")

    def test_build_okta_client_config_variants(self):
        c1 = build_okta_client({"domain": "acme.okta.com"}, secret_value="00abc")
        self.assertEqual(c1.domain, "acme.okta.com")
        self.assertEqual(c1._http._headers["Authorization"], "SSWS 00abc")

        c2 = build_okta_client({"domain": "acme.okta.com", "_secret_value": "Bearer jwt-tok"})
        self.assertEqual(c2._http._headers["Authorization"], "Bearer jwt-tok")

        c3 = build_okta_client({"okta": {"domain": "sub.okta.com", "auth_scheme": "bearer"}}, secret_value="jwt2")
        self.assertEqual(c3.domain, "sub.okta.com")
        self.assertEqual(c3._http._headers["Authorization"], "Bearer jwt2")

        with self.assertRaises(ProviderNotConfiguredError):
            build_okta_client({}, secret_value="00abc")

    def test_probe_org_and_multi_header_pagination(self):
        page1_headers = Message()
        page1_headers.add_header("Link", '<https://acme.okta.com/api/v1/users?limit=200>; rel="self"')
        page1_headers.add_header("Link", '<https://acme.okta.com/api/v1/users?after=u1&limit=200>; rel="next"')

        http = FakeOktaHttp(
            {
                "/api/v1/org": {"id": "00o1", "companyName": "Acme Corp", "status": "ACTIVE"},
                ("/api/v1/users", (("filter", 'status eq "ACTIVE"'), ("limit", 200))): (
                    [_make_user("u1", "a@acme.test", "2026-12-01T10:00:00.000Z")],
                    page1_headers,
                ),
                "https://acme.okta.com/api/v1/users?after=u1&limit=200": (
                    [_make_user("u2", "b@acme.test", "2026-12-02T10:00:00.000Z")],
                    {},
                ),
                "/api/v1/users/u1/roles": [{"id": "r1", "type": "SUPER_ADMIN", "status": "ACTIVE"}],
                "/api/v1/users/u2/roles": [{"id": "r2", "type": "READ_ONLY_ADMIN", "status": "ACTIVE"}],
                "/api/v1/users/u1/factors": [{"id": "f1", "factorType": "webauthn", "status": "ACTIVE"}],
                ("/api/v1/policies", (("type", "MFA_ENROLL"),)): [
                    {"id": "p1", "type": "MFA_ENROLL", "status": "ACTIVE", "name": "Enroll"},
                ],
                ("/api/v1/policies", (("type", "OKTA_SIGN_ON"),)): [
                    {"id": "p2", "type": "OKTA_SIGN_ON", "status": "ACTIVE", "name": "Sign On"},
                ],
            }
        )
        client = OktaClient("acme.okta.com", http=http)

        org = client.probe_org()
        self.assertEqual(org["companyName"], "Acme Corp")

        users = client.list_active_users()
        self.assertEqual([u["id"] for u in users], ["u1", "u2"])

        factors = client.list_user_factors("u1")
        self.assertEqual(len(factors), 1)

        policies = client.list_mfa_policies()
        self.assertEqual([p["id"] for p in policies], ["p1", "p2"])

        admins = client.list_super_admins()
        self.assertEqual([a["id"] for a in admins], ["u1"])

    def test_pagination_limit_raises_instead_of_partial_list(self):
        counter = {"n": 0}

        def infinite_page(_path, _params):
            counter["n"] += 1
            headers = {"Link": '<https://acme.okta.com/api/v1/users?after=%d>; rel="next"' % counter["n"]}
            return [_make_user("u-%d" % counter["n"], "u@acme.test", "2026-12-01T00:00:00Z")], headers

        http = FakeOktaHttp(
            {
                ("/api/v1/users", (("filter", 'status eq "ACTIVE"'), ("limit", 200))): infinite_page,
            }
        )
        # Fallback for subsequent absolute URLs
        orig_lookup = http._lookup

        def dynamic_lookup(path, params=None):
            if path.startswith("https://acme.okta.com/api/v1/users?after="):
                return infinite_page(path, params)
            return orig_lookup(path, params)

        http._lookup = dynamic_lookup
        client = OktaClient("acme.okta.com", http=http)

        with self.assertRaises(IntegrationError) as caught:
            client.list_active_users()
        self.assertEqual(caught.exception.kind, "pagination_limit")
        self.assertEqual(counter["n"], MAX_PAGES)


class OktaMfaEnforcementTests(unittest.TestCase):
    def test_pass_when_active_policy_and_all_users_enrolled(self):
        client = StubOktaClient(
            policies=[{"id": "p1", "type": "MFA_ENROLL", "status": "ACTIVE", "name": "Default MFA"}],
            users=[_make_user("u1", "alice@acme.test", "2026-12-01T00:00:00Z")],
            factors={"u1": [{"id": "f1", "factorType": "webauthn", "status": "ACTIVE"}]},
        )
        result = okta_mfa_enforcement.run(client)
        self.assertEqual(result.control_id, "8.4.2")
        self.assertEqual(result.check_module, "okta_mfa_enforcement")
        self.assertEqual(result.status, "pass")
        self.assertTrue(result.evidence["has_active_mfa_policy"])
        self.assertEqual(result.evidence["users_without_mfa_count"], 0)
        assert_clean_result(self, result)

        custom = okta_mfa_enforcement.run(client, control_id="CC6.1")
        self.assertEqual(custom.control_id, "CC6.1")

    def test_fail_when_no_active_mfa_policy(self):
        client = StubOktaClient(
            policies=[{"id": "p1", "type": "MFA_ENROLL", "status": "INACTIVE", "name": "Disabled"}],
            users=[_make_user("u1", "alice@acme.test", "2026-12-01T00:00:00Z")],
            factors={"u1": [{"id": "f1", "factorType": "push", "status": "ACTIVE"}]},
        )
        result = okta_mfa_enforcement.run(client)
        self.assertEqual(result.status, "fail")
        self.assertFalse(result.evidence["has_active_mfa_policy"])
        assert_clean_result(self, result)

    def test_fail_when_user_lacks_active_mfa_factor(self):
        client = StubOktaClient(
            policies=[{"id": "p1", "type": "OKTA_SIGN_ON", "status": "ACTIVE", "name": "Sign-On"}],
            users=[
                _make_user("u1", "alice@acme.test", "2026-12-01T00:00:00Z"),
                _make_user("u2", "bob@acme.test", "2026-12-01T00:00:00Z"),
                _make_user("u3", "carol@acme.test", "2026-12-01T00:00:00Z"),
            ],
            factors={
                "u1": [{"id": "f1", "factorType": "token:software:totp", "status": "ACTIVE"}],
                "u2": [{"id": "f2", "factorType": "push", "status": "PENDING_ACTIVATION"}],
                "u3": [{"id": "f3", "factorType": "question", "status": "ACTIVE"}],
            },
        )
        result = okta_mfa_enforcement.run(client)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["mfa_enrolled_users"], 1)
        self.assertEqual(result.evidence["users_without_mfa_count"], 2)
        self.assertEqual([u["id"] for u in result.evidence["users_without_mfa"]], ["u2", "u3"])
        assert_clean_result(self, result)

    def test_empty_users_returns_check_failed(self):
        client = StubOktaClient(
            policies=[{"id": "p1", "type": "MFA_ENROLL", "status": "ACTIVE", "name": "Default MFA"}],
            users=[],
        )
        result = okta_mfa_enforcement.run(client)
        self.assertEqual(result.status, "check_failed")
        self.assertIn("nothing to evaluate", result.error.lower())
        assert_clean_result(self, result)

    def test_api_error_returns_check_failed(self):
        for exc in (PERMISSION_ERROR, OUTAGE_ERROR):
            result = okta_mfa_enforcement.run(StubOktaClient(error=exc))
            self.assertEqual(result.status, "check_failed")
            self.assertEqual(result.evidence["error_kind"], exc.kind)
            assert_clean_result(self, result)

    def test_large_missing_user_list_is_capped(self):
        users = [_make_user("u-%03d" % i, "u%d@acme.test" % i, "2026-12-01T00:00:00Z") for i in range(125)]
        client = StubOktaClient(
            policies=[{"id": "p1", "type": "MFA_ENROLL", "status": "ACTIVE", "name": "Default"}],
            users=users,
            factors={},
        )
        result = okta_mfa_enforcement.run(client)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["users_without_mfa_count"], 125)
        self.assertEqual(len(result.evidence["users_without_mfa"]), LIST_LIMIT)
        self.assertTrue(result.evidence["lists_truncated"])

    def test_demo_client_passes_and_is_deterministic(self):
        demo = DemoOktaClient()
        first = okta_mfa_enforcement.run(demo)
        second = okta_mfa_enforcement.run(demo)
        self.assertEqual(first.status, "pass")
        self.assertEqual(first.evidence, second.evidence)
        assert_clean_result(self, first)


class OktaAdminRolesTests(unittest.TestCase):
    def test_pass_within_threshold_with_mfa(self):
        admins = [
            _make_user("a1", "admin1@acme.test", "2026-12-01T00:00:00Z"),
            _make_user("a2", "admin2@acme.test", "2026-12-01T00:00:00Z"),
        ]
        client = StubOktaClient(
            super_admins=admins,
            factors={
                "a1": [{"id": "f1", "factorType": "webauthn", "status": "ACTIVE"}],
                "a2": [{"id": "f2", "factorType": "token:software:totp", "status": "ACTIVE"}],
            },
        )
        result = okta_admin_roles.run(client)
        self.assertEqual(result.control_id, "7.2.4")
        self.assertEqual(result.check_module, "okta_admin_roles")
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["super_admin_count"], 2)
        assert_clean_result(self, result)

    def test_fail_when_zero_super_admins(self):
        result = okta_admin_roles.run(StubOktaClient(super_admins=[]))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admin_count"], 0)
        assert_clean_result(self, result)

    def test_fail_when_super_admin_count_exceeds_five(self):
        admins = [_make_user("a%d" % i, "a%d@acme.test" % i, "2026-12-01T00:00:00Z") for i in range(6)]
        factors = {"a%d" % i: [{"id": "f%d" % i, "factorType": "push", "status": "ACTIVE"}] for i in range(6)}
        result = okta_admin_roles.run(StubOktaClient(super_admins=admins, factors=factors))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admin_count"], 6)
        self.assertIn("exceed", result.summary.lower())
        assert_clean_result(self, result)

    def test_fail_when_super_admin_lacks_mfa(self):
        admins = [
            _make_user("a1", "admin1@acme.test", "2026-12-01T00:00:00Z"),
            _make_user("a2", "admin2@acme.test", "2026-12-01T00:00:00Z"),
        ]
        factors = {
            "a1": [{"id": "f1", "factorType": "webauthn", "status": "ACTIVE"}],
            "a2": [],
        }
        result = okta_admin_roles.run(StubOktaClient(super_admins=admins, factors=factors))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admins_without_mfa_count"], 1)
        self.assertEqual(result.evidence["super_admins_without_mfa"][0]["id"], "a2")
        assert_clean_result(self, result)

    def test_api_error_returns_check_failed(self):
        result = okta_admin_roles.run(StubOktaClient(error=PERMISSION_ERROR))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "credential_error")
        assert_clean_result(self, result)

    def test_demo_client_passes_and_is_deterministic(self):
        demo = DemoOktaClient()
        first = okta_admin_roles.run(demo)
        second = okta_admin_roles.run(demo)
        self.assertEqual(first.status, "pass")
        self.assertEqual(first.evidence["super_admin_count"], 2)
        self.assertEqual(first.evidence, second.evidence)
        assert_clean_result(self, first)


class OktaInactiveUsersTests(unittest.TestCase):
    def test_pass_when_all_users_active_within_90_days(self):
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        users = [
            _make_user("u1", "recent@acme.test", (now - timedelta(days=5)).isoformat().replace("+00:00", "Z")),
            # Exact 90-day boundary is still compliant (<= 90 days).
            _make_user("u2", "boundary@acme.test", (now - timedelta(days=90)).isoformat().replace("+00:00", "Z")),
        ]
        result = okta_inactive_users.run(StubOktaClient(users=users), now=now)
        self.assertEqual(result.control_id, "8.2.6")
        self.assertEqual(result.check_module, "okta_inactive_users")
        self.assertEqual(okta_inactive_users.STALE_AFTER_DAYS, 90)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["stale_user_count"], 0)
        assert_clean_result(self, result)

    def test_fail_for_stale_and_never_signed_in_users(self):
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        users = [
            _make_user("u1", "recent@acme.test", (now - timedelta(days=10)).isoformat().replace("+00:00", "Z")),
            _make_user("u2", "stale@acme.test", (now - timedelta(days=91)).isoformat().replace("+00:00", "Z")),
            _make_user("u3", "never@acme.test", None),
        ]
        result = okta_inactive_users.run(StubOktaClient(users=users), now=now)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["active_users"], 3)
        self.assertEqual(result.evidence["stale_user_count"], 2)
        stale_by_id = {entry["id"]: entry for entry in result.evidence["stale_users"]}
        self.assertEqual(stale_by_id["u2"]["days_since_login"], 91)
        self.assertIsNone(stale_by_id["u3"]["last_login"])
        assert_clean_result(self, result)

    def test_empty_users_returns_check_failed(self):
        result = okta_inactive_users.run(StubOktaClient(users=[]))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("nothing to evaluate", result.error.lower())
        assert_clean_result(self, result)

    def test_api_error_returns_check_failed(self):
        result = okta_inactive_users.run(StubOktaClient(error=OUTAGE_ERROR))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["http_status"], 503)
        assert_clean_result(self, result)

    def test_large_stale_list_is_capped(self):
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        old = (now - timedelta(days=150)).isoformat().replace("+00:00", "Z")
        users = [_make_user("u-%03d" % i, "u%d@acme.test" % i, old) for i in range(130)]
        result = okta_inactive_users.run(StubOktaClient(users=users), now=now)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["stale_user_count"], 130)
        self.assertEqual(len(result.evidence["stale_users"]), LIST_LIMIT)
        self.assertTrue(result.evidence["lists_truncated"])

    def test_demo_client_flags_one_stale_user_deterministically(self):
        demo = DemoOktaClient()
        first = okta_inactive_users.run(demo)
        second = okta_inactive_users.run(demo)
        self.assertEqual(first.status, "fail")
        self.assertEqual(first.evidence["active_users"], 4)
        self.assertEqual(first.evidence["stale_user_count"], 1)
        self.assertEqual(first.evidence["stale_users"][0]["email"], "jordan.hale@example.test")
        self.assertEqual(first.evidence, second.evidence)
        assert_clean_result(self, first)


if __name__ == "__main__":
    unittest.main()
