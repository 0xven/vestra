"""Password login, sessions, SSO account linking, and the HTTP session boundary."""

import json
import unittest
import urllib.request
from datetime import timedelta
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import patch

from src.api.routes import build_router
from src.appstore import auth as auth_api
from src.appstore import seed as seeder
from src.appstore.errors import AuthenticationError, ConflictError, ValidationError
from src.appstore.store import Actor, AppStore
from src.dashboard.app import DashboardHandler
from tests.pg_helper import migrated_database, test_dsn

_BROWSER_HEADERS = {"Origin": "http://127.0.0.1:5173", "Sec-Fetch-Site": "same-origin"}


def _config(providers=None):
    return {"sso": providers or {}}


ENTRA = {
    "label": "Microsoft Entra ID",
    "authorize_endpoint": "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
    "token_endpoint": "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
    "userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo",
    "client_id": "client-123",
    "client_secret_env_var": "NULLEXPERT_TEST_SSO_ENTRA_SECRET",
    "redirect_uri": "http://127.0.0.1:5173/api/v1/auth/sso/entra/callback",
    "allow_signup": False,
    "require_verified_email": False,
}


class PasswordHashingTests(unittest.TestCase):
    def test_a_password_round_trips_through_its_own_hash(self):
        stored = auth_api.hash_password("correct horse battery staple")
        self.assertTrue(auth_api.verify_password("correct horse battery staple", stored))

    def test_the_wrong_password_fails_verification(self):
        stored = auth_api.hash_password("correct horse battery staple")
        self.assertFalse(auth_api.verify_password("wrong", stored))

    def test_a_missing_hash_never_verifies(self):
        self.assertFalse(auth_api.verify_password("anything", None))
        self.assertFalse(auth_api.verify_password("anything", ""))


class AuthTestCase(unittest.TestCase):
    """Real Postgres fixture: one org, two sample users, both with the dev password.

    `AppStore` (Task 7) takes a Postgres DSN, not a sqlite path, and the old
    sqlite-era convenience methods (`actor_from_user_id`, `audit_events`,
    `users()`) no longer exist on it - so sample rows are inserted directly,
    following the pattern already established in `tests/test_auth_tenancy.py`,
    instead of calling `seed.seed()` (which itself calls other appstore
    modules, e.g. `policies.py`, that still use the pre-org-scoping
    `store.write()`/`store.read(org_id=None)` signature and are out of scope here).
    """

    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        password_hash = auth_api.hash_password(seeder.DEV_PASSWORD)
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Test Org') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, password_hash) "
                    "VALUES ('venkatesh', %s, 'Venkatesh C', 'venkatesh@example.test', 'admin', 1, 'sample', "
                    "'2026-01-01T00:00:00Z', %s)",
                    (self.org_id, password_hash),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, password_hash) "
                    "VALUES ('ben-aldridge', %s, 'Ben Aldridge', 'ben.aldridge@example.test', 'employee', 1, "
                    "'sample', '2026-01-01T00:00:00Z', %s)",
                    (self.org_id, password_hash),
                )
            connection.commit()
        self.venkatesh = Actor("venkatesh", "Venkatesh C", "admin", org_id=self.org_id)


class PasswordLoginTests(AuthTestCase):
    def test_the_seeded_dev_password_signs_in(self):
        actor, token, org_id = auth_api.login_with_password(
            self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "test-agent"
        )
        self.assertEqual(actor.user_id, "venkatesh")
        self.assertEqual(org_id, self.org_id)
        self.assertTrue(token)

    def test_an_unknown_email_is_refused_without_revealing_that(self):
        with self.assertRaises(AuthenticationError):
            auth_api.login_with_password(self.store, "nobody@example.test", "whatever", "test-agent")

    def test_the_wrong_password_is_refused(self):
        with self.assertRaises(AuthenticationError):
            auth_api.login_with_password(self.store, "venkatesh@example.test", "wrong", "test-agent")

    def test_repeated_failures_lock_the_account(self):
        for _ in range(auth_api.MAX_FAILED_LOGINS):
            with self.assertRaises(AuthenticationError):
                auth_api.login_with_password(self.store, "venkatesh@example.test", "wrong", "test-agent")
        # Locked: even the right password is refused, and the reply is the same
        # generic one a wrong password gets, so it never confirms the lockout.
        with self.assertRaises(AuthenticationError) as caught:
            auth_api.login_with_password(self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "test-agent")
        self.assertEqual(str(caught.exception), "Invalid email or password")
        with self.assertRaises(AuthenticationError) as wrong:
            auth_api.login_with_password(self.store, "venkatesh@example.test", "wrong", "test-agent")
        self.assertEqual(str(wrong.exception), str(caught.exception))
        with self.assertRaises(AuthenticationError) as unknown:
            auth_api.login_with_password(self.store, "nobody@example.test", "wrong", "test-agent")
        self.assertEqual(str(unknown.exception), str(caught.exception))

    def test_the_lockout_is_still_recorded_for_admins(self):
        for _ in range(auth_api.MAX_FAILED_LOGINS):
            with self.assertRaises(AuthenticationError):
                auth_api.login_with_password(self.store, "venkatesh@example.test", "wrong", "test-agent")
        with self.store.read(org_id=self.org_id) as connection:
            actions = [row["action"] for row in connection.execute(
                "SELECT action FROM audit_events WHERE entity_id = 'venkatesh' ORDER BY id"
            ).fetchall()]
            locked_until = connection.execute(
                "SELECT locked_until FROM users WHERE id = 'venkatesh'"
            ).fetchone()["locked_until"]
        self.assertEqual(actions.count("auth.login_failed"), auth_api.MAX_FAILED_LOGINS)
        self.assertEqual(actions.count("security.account_locked"), 1)
        self.assertTrue(locked_until)

    def test_an_account_with_no_password_gets_the_generic_refusal(self):
        with self.store.write(self.venkatesh, "test.setup", "user", "ben-aldridge", org_id=self.org_id) as c:
            c.execute("UPDATE users SET password_hash = NULL WHERE id = 'ben-aldridge'")
        with self.assertRaises(AuthenticationError) as caught:
            auth_api.login_with_password(self.store, "ben.aldridge@example.test", "anything", "test-agent")
        self.assertEqual(str(caught.exception), "Invalid email or password")

    def test_an_inactive_account_cannot_sign_in(self):
        with self.store.write(self.venkatesh, "test.setup", "user", "ben-aldridge", org_id=self.org_id) as c:
            c.execute("UPDATE users SET active = 0 WHERE id = 'ben-aldridge'")
        with self.assertRaises(AuthenticationError) as caught:
            auth_api.login_with_password(self.store, "ben.aldridge@example.test", seeder.DEV_PASSWORD, "test-agent")
        self.assertEqual(str(caught.exception), "Invalid email or password")


class SessionTests(AuthTestCase):
    def test_a_fresh_session_resolves_to_its_owner(self):
        actor, token, _org_id = auth_api.login_with_password(
            self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "test-agent"
        )
        resolved = auth_api.resolve_session(self.store, token)
        self.assertIsNotNone(resolved)
        resolved_actor, resolved_org_id = resolved
        self.assertEqual(resolved_actor.user_id, actor.user_id)
        self.assertEqual(resolved_org_id, self.org_id)

    def test_an_unknown_token_resolves_to_nobody(self):
        self.assertIsNone(auth_api.resolve_session(self.store, "not-a-real-token"))
        self.assertIsNone(auth_api.resolve_session(self.store, None))

    def test_an_expired_session_no_longer_resolves(self):
        _, token, _org_id = auth_api.login_with_password(self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "ua")
        with self.store.read(org_id=None) as connection:
            connection.execute(
                "UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z' WHERE id = %s",
                (auth_api._token_id(token),),
            )
            connection.commit()
        self.assertIsNone(auth_api.resolve_session(self.store, token))

    def test_activity_slides_the_expiry_forward(self):
        _, token, _org_id = auth_api.login_with_password(self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "ua")
        # Set the expiry to something clearly less than a fresh 12h window, so a
        # push-forward is unmistakable regardless of test timing.
        near = auth_api._future(timedelta(minutes=5))
        with self.store.read(org_id=None) as connection:
            connection.execute(
                "UPDATE sessions SET expires_at = %s WHERE id = %s", (near, auth_api._token_id(token))
            )
            connection.commit()
        auth_api.resolve_session(self.store, token)
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT expires_at FROM sessions WHERE id = %s", (auth_api._token_id(token),)
                )
                after = cur.fetchone()["expires_at"]
        self.assertGreater(after, near)

    def test_a_session_in_steady_use_still_ends_at_its_absolute_age(self):
        _, token, _org_id = auth_api.login_with_password(self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "ua")
        with self.store.read(org_id=None) as connection:
            connection.execute(
                "UPDATE sessions SET created_at = '2000-01-01T00:00:00Z' WHERE id = %s", (auth_api._token_id(token),)
            )
            connection.commit()
        # The idle expiry is still in the future; the absolute cap ends it anyway.
        self.assertIsNone(auth_api.resolve_session(self.store, token))

    def test_parallel_wrong_passwords_still_lock_the_account(self):
        # The failure counter is one atomic increment, so concurrent guesses
        # cannot overwrite each other and keep the count under the threshold.
        from concurrent.futures import ThreadPoolExecutor

        def guess(_):
            try:
                auth_api.login_with_password(self.store, "venkatesh@example.test", "wrong-password", "ua")
            except AuthenticationError:
                pass
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(guess, range(auth_api.MAX_FAILED_LOGINS)))
        with self.store.read(org_id=None) as connection:
            row = connection.execute(
                "SELECT failed_login_count, locked_until FROM users WHERE id = 'venkatesh'"
            ).fetchone()
        self.assertEqual(row["failed_login_count"], auth_api.MAX_FAILED_LOGINS)
        self.assertIsNotNone(row["locked_until"])

    def test_logout_revokes_the_session(self):
        _, token, _org_id = auth_api.login_with_password(self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "ua")
        auth_api.revoke_session(self.store, token)
        self.assertIsNone(auth_api.resolve_session(self.store, token))


class SsoTests(AuthTestCase):
    def _opener(self, token_response, userinfo_response):
        import io

        def opener(request, timeout=None):
            if request.get_method() == "POST":
                return io.BytesIO(json.dumps(token_response).encode("utf-8"))
            return io.BytesIO(json.dumps(userinfo_response).encode("utf-8"))
        return opener

    def _patched(self, token_response, userinfo_response):
        original = urllib.request.urlopen
        urllib.request.urlopen = self._opener(token_response, userinfo_response)
        return original

    def setUp(self):
        super().setUp()
        import os
        os.environ["NULLEXPERT_TEST_SSO_ENTRA_SECRET"] = "secret-value"
        self.addCleanup(lambda: os.environ.pop("NULLEXPERT_TEST_SSO_ENTRA_SECRET", None))

    def test_a_new_sso_login_links_an_existing_account_by_email(self):
        config = _config({"entra": ENTRA})
        url = auth_api.start_sso_login(self.store, config, "entra", "/policies")
        self.assertIn("code_challenge=", url)
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]

        original = self._patched(
            {"access_token": "abc"},
            {"sub": "entra-subject-1", "email": "venkatesh@example.test", "name": "Venkatesh C"},
        )
        try:
            actor, token, redirect_after = auth_api.complete_sso_login(
                self.store, config, "entra", "auth-code", state, "test-agent"
            )
        finally:
            urllib.request.urlopen = original
        self.assertEqual(actor.user_id, "venkatesh")
        self.assertEqual(redirect_after, "/policies")
        self.assertIsNotNone(auth_api.resolve_session(self.store, token))
        with self.store.read(org_id=None) as connection:
            row = connection.execute("SELECT sso_provider, sso_subject FROM users WHERE id = 'venkatesh'").fetchone()
        self.assertEqual(row["sso_provider"], "entra")
        self.assertEqual(row["sso_subject"], "entra-subject-1")

    def test_an_email_claim_never_repoints_an_account_linked_to_another_identity(self):
        # Whoever can set an IdP user's email must not take over an account
        # that is already linked to a different subject at that provider.
        config = _config({"entra": ENTRA})
        with self.store.write(self.venkatesh, "test.setup", "user", "venkatesh", org_id=self.org_id) as c:
            c.execute("UPDATE users SET sso_provider = 'entra', sso_subject = 'entra-subject-1' WHERE id = 'venkatesh'")
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "attacker-subject", "email": "venkatesh@example.test", "name": "Someone Else"},
        )
        try:
            with self.assertRaises(ConflictError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original
        with self.store.read(org_id=None) as connection:
            row = connection.execute("SELECT sso_subject FROM users WHERE id = 'venkatesh'").fetchone()
        self.assertEqual(row["sso_subject"], "entra-subject-1")

    def test_repeat_login_resolves_by_provider_subject_even_if_email_changed(self):
        config = _config({"entra": ENTRA})
        with self.store.write(self.venkatesh, "test.setup", "user", "venkatesh", org_id=self.org_id) as c:
            c.execute("UPDATE users SET sso_provider = 'entra', sso_subject = 'entra-subject-1' WHERE id = 'venkatesh'")

        url = auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "entra-subject-1", "email": "someone.new@example.test", "name": "New Name"},
        )
        try:
            actor, _, _ = auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original
        self.assertEqual(actor.user_id, "venkatesh")

    def test_signup_is_refused_when_the_provider_does_not_allow_it(self):
        config = _config({"entra": ENTRA})
        url = auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "brand-new-subject", "email": "nobody@example.test", "name": "Nobody"},
        )
        try:
            with self.assertRaises(AuthenticationError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original

    def test_signup_provisions_a_new_user_when_the_provider_allows_it(self):
        provider = dict(ENTRA, allow_signup=True, org_id=self.org_id)
        config = _config({"entra": provider})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "brand-new-subject", "email": "new.person@example.test", "name": "New Person"},
        )
        try:
            actor, token, _ = auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original
        self.assertEqual(actor.role, "employee")
        self.assertEqual(actor.org_id, self.org_id)
        self.assertIsNotNone(auth_api.resolve_session(self.store, token))

    def test_signup_without_org_id_is_refused(self):
        provider = dict(ENTRA, allow_signup=True)
        config = _config({"entra": provider})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "brand-new-subject", "email": "no.org@example.test", "name": "No Org"},
        )
        try:
            with self.assertRaises(AuthenticationError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original

    def test_provider_org_id_blocks_cross_org_email_linking(self):
        with self.store.read(org_id=None) as connection:
            other_org = str(connection.execute("INSERT INTO org (name) VALUES ('Other Org') RETURNING id").fetchone()["id"])
            connection.commit()
        provider = dict(ENTRA, org_id=other_org)
        config = _config({"entra": provider})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "cross-org-subject", "email": "venkatesh@example.test", "name": "Venkatesh C"},
        )
        try:
            with self.assertRaises(AuthenticationError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original
        self.assertIsNone(self._linked_subject())

    def test_allowed_domains_refuses_other_domains(self):
        provider = dict(ENTRA, allowed_domains=["acme.example"])
        config = _config({"entra": provider})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "wrong-domain-sub", "email": "venkatesh@example.test", "name": "Venkatesh C"},
        )
        try:
            with self.assertRaises(AuthenticationError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original
        self.assertIsNone(self._linked_subject())

    def test_an_absent_email_verified_claim_is_refused_by_default(self):
        strict_provider = {k: v for k, v in ENTRA.items() if k != "require_verified_email"}
        config = _config({"entra": strict_provider})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "no-verified-claim", "email": "venkatesh@example.test", "name": "V"},
        )
        try:
            with self.assertRaises(AuthenticationError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original
        self.assertIsNone(self._linked_subject())

    def test_a_reused_or_unknown_state_is_refused(self):
        config = _config({"entra": ENTRA})
        with self.assertRaises(AuthenticationError):
            auth_api.complete_sso_login(self.store, config, "entra", "auth-code", "not-a-real-state", "ua")

    def test_an_email_already_linked_to_a_different_provider_conflicts(self):
        config = _config({"entra": ENTRA})
        with self.store.write(self.venkatesh, "test.setup", "user", "venkatesh", org_id=self.org_id) as c:
            c.execute("UPDATE users SET sso_provider = 'okta', sso_subject = 'okta-subject' WHERE id = 'venkatesh'")

        url = auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"},
            {"sub": "entra-subject-2", "email": "venkatesh@example.test", "name": "Venkatesh C"},
        )
        try:
            with self.assertRaises(ConflictError):
                auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original

    def _sign_in_with(self, userinfo, redirect_after="/"):
        config = _config({"entra": ENTRA})
        auth_api.start_sso_login(self.store, config, "entra", redirect_after)
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched({"access_token": "abc"}, userinfo)
        try:
            return auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original

    def _linked_subject(self):
        with self.store.read(org_id=None) as connection:
            return connection.execute("SELECT sso_subject FROM users WHERE id = 'venkatesh'").fetchone()["sso_subject"]

    def test_an_email_the_provider_says_is_unverified_is_refused_and_nothing_is_linked(self):
        for claim in (False, "false", "FALSE"):
            with self.assertRaises(AuthenticationError, msg=repr(claim)):
                self._sign_in_with({
                    "sub": "attacker-subject", "email": "venkatesh@example.test", "name": "Mallory",
                    "email_verified": claim,
                })
            self.assertIsNone(self._linked_subject(), repr(claim))

    def test_a_verified_email_links_as_before(self):
        for claim in (True, "true"):
            with self.store.write(self.venkatesh, "test.setup", "user", "venkatesh", org_id=self.org_id) as c:
                c.execute("UPDATE users SET sso_provider = NULL, sso_subject = NULL WHERE id = 'venkatesh'")
            actor, _token, _redirect = self._sign_in_with({
                "sub": "entra-subject-1", "email": "venkatesh@example.test", "name": "V", "email_verified": claim,
            })
            self.assertEqual(actor.user_id, "venkatesh", repr(claim))

    def test_an_absent_email_verified_claim_is_not_a_refusal(self):
        actor, _token, _redirect = self._sign_in_with(
            {"sub": "entra-subject-1", "email": "venkatesh@example.test", "name": "V"}
        )
        self.assertEqual(actor.user_id, "venkatesh")

    def test_an_unverified_email_is_refused_even_for_an_already_linked_subject(self):
        with self.store.write(self.venkatesh, "test.setup", "user", "venkatesh", org_id=self.org_id) as c:
            c.execute("UPDATE users SET sso_provider = 'entra', sso_subject = 'entra-subject-1' WHERE id = 'venkatesh'")
        with self.assertRaises(AuthenticationError):
            self._sign_in_with({"sub": "entra-subject-1", "email": "venkatesh@example.test", "email_verified": False})

    def test_the_redirect_after_is_stored_only_when_it_is_a_same_site_path(self):
        config = _config({"entra": ENTRA})
        for submitted, stored in (
            ("/policies?tab=open", "/policies?tab=open"),
            ("//evil.example", "/"),
            ("/\\evil.example", "/"),
            ("https://evil.example/x", "/"),
            ("javascript:alert(1)", "/"),
            ("/ok\r\nSet-Cookie: x=1", "/"),
            ("/\t/evil.example", "/"),
            ("", "/"),
        ):
            with self.store.read(org_id=None) as connection:
                connection.execute("DELETE FROM sso_login_states")
                connection.commit()
            auth_api.start_sso_login(self.store, config, "entra", submitted)
            with self.store.read(org_id=None) as connection:
                row = connection.execute("SELECT redirect_after FROM sso_login_states").fetchone()
            self.assertEqual(row["redirect_after"], stored, repr(submitted))

    def test_a_bad_redirect_already_in_the_database_still_comes_back_as_the_root(self):
        config = _config({"entra": ENTRA})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            connection.execute("UPDATE sso_login_states SET redirect_after = '//evil.example'")
            connection.commit()
        _actor, _token, redirect_after = self._sign_in_with_existing_state(config)
        self.assertEqual(redirect_after, "/")

    def _sign_in_with_existing_state(self, config):
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]
        original = self._patched(
            {"access_token": "abc"}, {"sub": "entra-subject-1", "email": "venkatesh@example.test", "name": "V"},
        )
        try:
            return auth_api.complete_sso_login(self.store, config, "entra", "auth-code", state, "ua")
        finally:
            urllib.request.urlopen = original


class SafeRedirectPathTests(unittest.TestCase):
    def test_same_site_paths_pass_through(self):
        for value in ("/", "/policies", "/policies/abc?tab=1&x=%2F#frag", "/a//b", "/a\\b"):
            self.assertEqual(auth_api.safe_redirect_path(value), value)

    def test_everything_else_becomes_the_root(self):
        for value in (
            None, 5, "", "policies", "//evil.example", "///evil.example", "/\\evil.example", "http://evil.example",
            "https://evil.example", "//", "/\r\n/evil", "/a\nb", "/a\rb", "/\t/evil.example", "/a\x00b", "/a\x1fb",
            "/a\x7fb", "/a\x85b", "/" + "a" * 2001, "\\\\evil.example", " /evil",
        ):
            self.assertEqual(auth_api.safe_redirect_path(value), "/", repr(value))


class HttpSessionBoundaryTests(unittest.TestCase):
    """The actual security fix: no session, no access - enforced at the HTTP layer."""

    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        password_hash = auth_api.hash_password(seeder.DEV_PASSWORD)
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Test Org') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, password_hash) "
                    "VALUES ('venkatesh', %s, 'Venkatesh C', 'venkatesh@example.test', 'admin', 1, 'sample', "
                    "'2026-01-01T00:00:00Z', %s)",
                    (self.org_id, password_hash),
                )
            connection.commit()
        self.state = SimpleNamespace(app_store=self.store, store=None, config=_config(), router=build_router())

    def _handler(self, method, path, headers=None, body=b""):
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = dict(headers or {})
        if body:
            handler.headers["Content-Length"] = str(len(body))
        handler.rfile = BytesIO(body)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=self.state)
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].setdefault(key, []).append(value)
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *a, **k: response.update(status=status)
        getattr(handler, "do_%s" % method)()
        return response, handler.wfile.getvalue()

    def _login(self):
        body = json.dumps({"email": "venkatesh@example.test", "password": seeder.DEV_PASSWORD}).encode("utf-8")
        response, _ = self._handler("POST", "/api/v1/auth/login", body=body)
        self.assertEqual(response["status"], 200)
        cookie_header = response["headers"]["Set-Cookie"][0]
        return cookie_header.split(";")[0]

    def test_a_protected_route_refuses_a_request_with_no_session(self):
        response, raw = self._handler("GET", "/api/v1/session")
        self.assertEqual(response["status"], 401)
        self.assertEqual(json.loads(raw)["error"], "unauthenticated")

    def test_the_wrong_password_over_http_is_refused(self):
        body = json.dumps({"email": "venkatesh@example.test", "password": "wrong"}).encode("utf-8")
        response, _ = self._handler("POST", "/api/v1/auth/login", body=body)
        self.assertEqual(response["status"], 401)

    def test_a_valid_session_cookie_reaches_the_protected_route(self):
        cookie = self._login()
        response, raw = self._handler("GET", "/api/v1/session", headers={"Cookie": cookie})
        self.assertEqual(response["status"], 200)
        self.assertEqual(json.loads(raw)["actor"]["user_id"], "venkatesh")

    def test_logout_clears_the_cookie_and_the_session_stops_working(self):
        cookie = self._login()
        response, _ = self._handler("POST", "/api/v1/auth/logout", headers={"Cookie": cookie})
        self.assertEqual(response["status"], 200)
        self.assertIn("Max-Age=0", response["headers"]["Set-Cookie"][0])
        response, _ = self._handler("GET", "/api/v1/session", headers={"Cookie": cookie})
        self.assertEqual(response["status"], 401)

    def test_the_sso_providers_list_needs_no_session(self):
        response, raw = self._handler("GET", "/api/v1/auth/sso/providers")
        self.assertEqual(response["status"], 200)
        self.assertEqual(json.loads(raw), {"providers": []})

    def test_forgot_password_from_a_browser_gives_a_generic_reply_either_way(self):
        body = json.dumps({"email": "venkatesh@example.test"}).encode("utf-8")
        with patch("src.appstore.auth._send_password_reset_email"):
            known, _ = self._handler("POST", "/api/v1/auth/forgot-password", headers=_BROWSER_HEADERS, body=body)
        unknown_body = json.dumps({"email": "nobody@example.test"}).encode("utf-8")
        unknown, _ = self._handler("POST", "/api/v1/auth/forgot-password", headers=_BROWSER_HEADERS, body=unknown_body)
        self.assertEqual(known["status"], 200)
        self.assertEqual(unknown["status"], 200)

    def test_forgot_password_without_browser_headers_is_blocked_and_logged(self):
        # No org is known before sign-in, so the refusal goes to the server log
        # (not the org audit trail), and the log line never carries the address.
        body = json.dumps({"email": "venkatesh@example.test"}).encode("utf-8")
        with patch("builtins.print") as printed:
            response, raw = self._handler("POST", "/api/v1/auth/forgot-password", body=body)
        self.assertEqual(response["status"], 403)
        self.assertEqual(json.loads(raw)["error"], "forbidden")
        logged = " ".join(str(call.args[0]) for call in printed.call_args_list)
        self.assertIn("[security] blocked a /api/v1/auth/forgot-password request", logged)
        self.assertNotIn("venkatesh@example.test", logged)

    def test_reset_password_without_browser_headers_is_blocked_and_logged(self):
        body = json.dumps({"token": "whatever", "password": "new-password-123"}).encode("utf-8")
        with patch("builtins.print") as printed:
            response, _ = self._handler("POST", "/api/v1/auth/reset-password", body=body)
        self.assertEqual(response["status"], 403)
        logged = " ".join(str(call.args[0]) for call in printed.call_args_list)
        self.assertIn("[security] blocked a /api/v1/auth/reset-password request", logged)

    def test_a_cross_site_form_cannot_sign_a_visitor_in(self):
        # Login CSRF: a form on another site posting text/plain "JSON", or any
        # write the browser marks cross-site, is refused before a session exists.
        body = json.dumps({"email": "venkatesh@example.test", "password": seeder.DEV_PASSWORD}).encode("utf-8")
        form, _ = self._handler("POST", "/api/v1/auth/login", headers={"Content-Type": "text/plain"}, body=body)
        self.assertEqual(form["status"], 415)
        self.assertNotIn("Set-Cookie", form["headers"])
        cross, _ = self._handler(
            "POST", "/api/v1/auth/login",
            headers={"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
            body=body,
        )
        self.assertEqual(cross["status"], 403)
        self.assertNotIn("Set-Cookie", cross["headers"])
        same_origin, _ = self._handler(
            "POST", "/api/v1/auth/login", headers={"Content-Type": "application/json", **_BROWSER_HEADERS}, body=body,
        )
        self.assertEqual(same_origin["status"], 200)

    def test_a_cross_site_write_with_a_session_cookie_is_refused(self):
        cookie = self._login()
        body = json.dumps({"title": "Planted"}).encode("utf-8")
        for method in ("POST", "PATCH", "PUT", "DELETE"):
            response, _ = self._handler(
                method, "/api/v1/policies", headers={"Cookie": cookie, "Sec-Fetch-Site": "same-site"}, body=body,
            )
            self.assertEqual(response["status"], 403, method)

    def test_a_reset_link_requested_over_http_actually_resets_the_password(self):
        captured = {}

        def _capture(_store, _config, _org_id, _to_email, _name, reset_url):
            captured["url"] = reset_url

        body = json.dumps({"email": "venkatesh@example.test"}).encode("utf-8")
        with patch("src.appstore.auth._send_password_reset_email", side_effect=_capture):
            response, _ = self._handler("POST", "/api/v1/auth/forgot-password", headers=_BROWSER_HEADERS, body=body)
        self.assertEqual(response["status"], 200)
        token = captured["url"].split("token=")[1]

        reset_body = json.dumps({"token": token, "password": "a-brand-new-password"}).encode("utf-8")
        reset_response, _ = self._handler("POST", "/api/v1/auth/reset-password", headers=_BROWSER_HEADERS, body=reset_body)
        self.assertEqual(reset_response["status"], 200)

        login_body = json.dumps({"email": "venkatesh@example.test", "password": "a-brand-new-password"}).encode("utf-8")
        login_response, _ = self._handler("POST", "/api/v1/auth/login", headers=_BROWSER_HEADERS, body=login_body)
        self.assertEqual(login_response["status"], 200)


class PasswordResetTests(AuthTestCase):
    """The auth-layer half of the reset flow, independent of the HTTP boundary."""

    def _request_token(self, email="venkatesh@example.test"):
        with patch("src.appstore.auth._send_password_reset_email") as sender:
            auth_api.request_password_reset(self.store, {}, email, "http://127.0.0.1:5173/reset-password")
        self.assertTrue(sender.called)
        return sender.call_args[0][5].split("token=")[1]

    def test_a_valid_token_resets_the_password_and_signs_out_other_sessions(self):
        token = self._request_token()
        actor, session_token, _org_id = auth_api.login_with_password(
            self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "ua"
        )
        self.assertIsNotNone(auth_api.resolve_session(self.store, session_token))

        auth_api.redeem_password_reset(self.store, token, "brand-new-password-123")

        self.assertIsNone(auth_api.resolve_session(self.store, session_token))
        with self.assertRaises(AuthenticationError):
            auth_api.login_with_password(self.store, "venkatesh@example.test", seeder.DEV_PASSWORD, "ua")
        signed_in, _, _ = auth_api.login_with_password(
            self.store, "venkatesh@example.test", "brand-new-password-123", "ua"
        )
        self.assertEqual(signed_in.user_id, actor.user_id)

    def test_a_token_cannot_be_redeemed_twice(self):
        token = self._request_token()
        auth_api.redeem_password_reset(self.store, token, "brand-new-password-123")
        with self.assertRaises(AuthenticationError):
            auth_api.redeem_password_reset(self.store, token, "yet-another-password")

    def test_an_unknown_or_malformed_token_is_refused(self):
        with self.assertRaises(AuthenticationError):
            auth_api.redeem_password_reset(self.store, "not-a-real-token", "whatever-password-1")

    def test_an_empty_password_is_rejected(self):
        with self.assertRaises(ValidationError):
            auth_api.redeem_password_reset(self.store, "not-a-real-token", "")

    def test_a_too_short_password_is_rejected(self):
        # Self-service reset must enforce the same floor as admin.set_password,
        # not just "non-empty" - otherwise it is the weaker of two paths to the
        # same account.
        token = self._request_token()
        with self.assertRaises(ValidationError):
            auth_api.redeem_password_reset(self.store, token, "short1")

    def test_requesting_a_reset_for_an_unknown_email_sends_nothing(self):
        with patch("src.appstore.auth._send_password_reset_email") as sender:
            auth_api.request_password_reset(self.store, {}, "nobody@example.test", "http://x/reset-password")
        sender.assert_not_called()

    def test_a_second_quick_request_does_not_send_a_second_link(self):
        with patch("src.appstore.auth._send_password_reset_email") as sender:
            auth_api.request_password_reset(self.store, {}, "venkatesh@example.test", "http://x/reset-password")
            auth_api.request_password_reset(self.store, {}, "venkatesh@example.test", "http://x/reset-password")
        self.assertEqual(sender.call_count, 1)


if __name__ == "__main__":
    unittest.main()
