"""SSO role mapping: identity-provider groups set a person's NullExpert role at
every SSO sign-in, through the audited write path, never granting a role the
org does not have and never demoting the last active admin.

Runs against the same stub IdP as `tests/test_auth.py`: `urllib.request.urlopen`
answers the token exchange (POST) and the userinfo lookup (GET).
"""

import io
import json
import os
import unittest
from unittest.mock import patch

from src.appstore import admin as admin_api
from src.appstore import auth as auth_api
from src.appstore import roles as roles_api
from src.appstore.errors import AuthenticationError
from src.appstore.permissions import ROLE_PERMISSIONS
from src.appstore.store import Actor, AppStore
from tests import pg_helper
from tests.test_auth import ENTRA, AuthTestCase, _config

MAPPING = {
    "groups_claim": "groups",
    "rules": [
        {"group": "NullExpert-Admins", "role": "admin"},
        {"group": "Security-Auditors", "role": "auditor"},
    ],
}


def _provider(role_mapping=None, **overrides):
    provider = dict(ENTRA, **overrides)
    if role_mapping is not None:
        provider["role_mapping"] = role_mapping
    return provider


class RoleMappingTestCase(AuthTestCase):
    """One org with an admin (venkatesh) and an employee (ben-aldridge)."""

    def setUp(self):
        super().setUp()
        os.environ["NULLEXPERT_TEST_SSO_ENTRA_SECRET"] = "secret-value"
        self.addCleanup(lambda: os.environ.pop("NULLEXPERT_TEST_SSO_ENTRA_SECRET", None))
        self.admin = self.store.build_actor("venkatesh", "Venkatesh C", "admin", self.org_id)

    def sign_in(self, provider, userinfo, token_response=None):
        config = _config({"entra": provider})
        auth_api.start_sso_login(self.store, config, "entra", "/")
        with self.store.read(org_id=None) as connection:
            state = connection.execute("SELECT state FROM sso_login_states").fetchone()["state"]

        def opener(request, timeout=None):
            body = (token_response or {"access_token": "abc"}) if request.get_method() == "POST" else userinfo
            return io.BytesIO(json.dumps(body).encode("utf-8"))

        with patch("urllib.request.urlopen", opener):
            actor, token, _redirect = auth_api.complete_sso_login(self.store, config, "entra", "code", state, "ua")
        return actor, token

    def sign_in_ben(self, provider, groups=None, **extra):
        userinfo = {"sub": "entra-ben", "email": "ben.aldridge@example.test", "name": "Ben Aldridge"}
        if groups is not None:
            userinfo["groups"] = groups
        userinfo.update(extra)
        return self.sign_in(provider, userinfo)

    def sign_in_venkatesh(self, provider, groups=None):
        userinfo = {"sub": "entra-venkatesh", "email": "venkatesh@example.test", "name": "Venkatesh C"}
        if groups is not None:
            userinfo["groups"] = groups
        return self.sign_in(provider, userinfo)

    def stored_role(self, user_id):
        with self.store.read(org_id=self.org_id) as connection:
            return connection.execute("SELECT role FROM users WHERE id = %s", (user_id,)).fetchone()["role"]

    def set_role(self, user_id, role):
        with self.store.read(org_id=self.org_id) as connection:
            connection.execute("UPDATE users SET role = %s WHERE id = %s", (role, user_id))
            connection.commit()

    def events(self, action, entity_type="user", entity_id="ben-aldridge"):
        rows = self.store.audit_events(self.org_id, entity_type, entity_id)
        return [
            dict(row, detail=json.loads(row["detail"]) if isinstance(row["detail"], str) else row["detail"])
            for row in rows if row["action"] == action
        ]

    def custom_role(self, name, permissions, org_id=None, actor=None):
        return roles_api.create_role(
            self.store, actor or self.admin, org_id or self.org_id, {"name": name, "permissions": permissions}
        )["key"]


class MappingTests(RoleMappingTestCase):
    def test_a_matching_group_sets_a_built_in_role_through_the_audited_path(self):
        actor, _token = self.sign_in_ben(_provider(MAPPING), ["Security-Auditors"])
        self.assertEqual(actor.role, "auditor")
        self.assertEqual(actor.permissions, ROLE_PERMISSIONS["auditor"])
        self.assertEqual(self.stored_role("ben-aldridge"), "auditor")
        [event] = self.events("auth.sso_role_mapped")
        self.assertEqual(event["detail"], {"provider": "entra", "from": "employee", "to": "auditor",
                                           "group": "Security-Auditors"})
        self.assertIn("Employee to Auditor", event["summary"])

    def test_a_matching_group_sets_a_custom_role_of_the_org(self):
        key = self.custom_role("Vendor manager", ["vendors:read", "vendors:write"])
        mapping = {"groups_claim": "groups", "rules": [{"group": "Vendor-Team", "role": key}]}
        actor, token = self.sign_in_ben(_provider(mapping), ["Vendor-Team"])
        self.assertEqual(actor.role, key)
        self.assertEqual(actor.permissions, frozenset({"vendors:read", "vendors:write"}))
        resolved, _org = auth_api.resolve_session(self.store, token)
        self.assertEqual(resolved.permissions, frozenset({"vendors:read", "vendors:write"}))
        [event] = self.events("auth.sso_role_mapped")
        self.assertIn("Vendor manager", event["summary"])

    def test_the_first_matching_rule_wins(self):
        actor, _ = self.sign_in_ben(_provider(MAPPING), ["Security-Auditors", "NullExpert-Admins"])
        self.assertEqual(actor.role, "admin")
        self.assertEqual(self.events("auth.sso_role_mapped")[0]["detail"]["group"], "NullExpert-Admins")

    def test_rules_are_read_top_to_bottom(self):
        reversed_mapping = dict(MAPPING, rules=list(reversed(MAPPING["rules"])))
        actor, _ = self.sign_in_ben(_provider(reversed_mapping), ["NullExpert-Admins", "Security-Auditors"])
        self.assertEqual(actor.role, "auditor")

    def test_default_role_applies_when_no_rule_matches(self):
        actor, _ = self.sign_in_ben(_provider(dict(MAPPING, default_role="owner")), ["Marketing"])
        self.assertEqual(actor.role, "owner")
        [event] = self.events("auth.sso_role_mapped")
        self.assertEqual(event["detail"]["to"], "owner")
        self.assertIsNone(event["detail"]["group"])

    def test_a_missing_or_non_list_claim_matches_no_rule(self):
        provider = _provider(dict(MAPPING, default_role="auditor"))
        for label, claim in (("missing", None), ("a string", "NullExpert-Admins"), ("an object", {"0": "NullExpert-Admins"})):
            with self.subTest(claim=label):
                self.set_role("ben-aldridge", "employee")
                actor, _ = self.sign_in_ben(provider, claim)
                self.assertEqual(actor.role, "auditor")

    def test_without_a_default_role_an_unmatched_person_keeps_their_role(self):
        actor, _ = self.sign_in_ben(_provider(MAPPING), ["Marketing"])
        self.assertEqual(actor.role, "employee")
        self.assertEqual(self.events("auth.sso_role_mapped"), [])

    def test_no_mapping_config_leaves_the_role_unchanged(self):
        actor, _ = self.sign_in_ben(_provider(), ["NullExpert-Admins"])
        self.assertEqual(actor.role, "employee")
        self.assertEqual(self.stored_role("ben-aldridge"), "employee")
        self.assertEqual(self.events("auth.sso_role_mapped"), [])
        self.assertEqual(self.events("security.sso_role_mapping_invalid", "sso_provider", "entra"), [])

    def test_an_unchanged_role_writes_no_event(self):
        self.sign_in_ben(_provider(MAPPING), ["Security-Auditors"])
        self.sign_in_ben(_provider(MAPPING), ["Security-Auditors"])
        self.assertEqual(len(self.events("auth.sso_role_mapped")), 1)

    def test_matching_is_exact_and_only_text_entries_count(self):
        claim = ["nullexpert-admins", " NullExpert-Admins", {"name": "NullExpert-Admins"}, ["NullExpert-Admins"], 7]
        actor, _ = self.sign_in_ben(_provider(MAPPING), claim)
        self.assertEqual(actor.role, "employee")

    def test_group_names_come_only_from_the_userinfo_response(self):
        # A groups value anywhere else in the exchange is ignored.
        userinfo = {"sub": "entra-ben", "email": "ben.aldridge@example.test", "name": "Ben Aldridge"}
        actor, _ = self.sign_in(_provider(MAPPING), userinfo,
                                token_response={"access_token": "abc", "groups": ["NullExpert-Admins"]})
        self.assertEqual(actor.role, "employee")

    def test_a_custom_groups_claim_name_is_read(self):
        mapping = dict(MAPPING, groups_claim="nullexpert_groups")
        actor, _ = self.sign_in_ben(_provider(mapping), ["NullExpert-Admins"], nullexpert_groups=["Security-Auditors"])
        self.assertEqual(actor.role, "auditor")

    def test_a_role_change_applies_on_the_next_request_and_at_every_sign_in(self):
        provider = _provider(dict(MAPPING, default_role="owner"))
        _, first_token = self.sign_in_ben(provider, ["Security-Auditors"])
        resolved, _ = auth_api.resolve_session(self.store, first_token)
        self.assertEqual(resolved.role, "auditor")
        self.assertEqual(resolved.permissions, ROLE_PERMISSIONS["auditor"])

        # The IdP moves Ben out of the group; his next sign-in remaps him, and
        # the session he already had follows, because every request rebuilds
        # the actor from the stored role (store.build_actor).
        self.sign_in_ben(provider, ["Marketing"])
        resolved, _ = auth_api.resolve_session(self.store, first_token)
        self.assertEqual(resolved.role, "owner")
        self.assertEqual(resolved.permissions, ROLE_PERMISSIONS["owner"])
        self.assertEqual([e["detail"]["to"] for e in self.events("auth.sso_role_mapped")], ["owner", "auditor"])


class InvalidMappingTests(RoleMappingTestCase):
    def invalid_events(self):
        return self.events("security.sso_role_mapping_invalid", "sso_provider", "entra")

    def test_an_unknown_role_is_skipped_and_audited(self):
        mapping = {"groups_claim": "groups", "rules": [
            {"group": "NullExpert-Admins", "role": "wizard"},
            {"group": "NullExpert-Admins", "role": "auditor"},
        ]}
        actor, _ = self.sign_in_ben(_provider(mapping), ["NullExpert-Admins"])
        self.assertEqual(actor.role, "auditor")
        [event] = self.invalid_events()
        self.assertEqual(event["detail"]["user_id"], "ben-aldridge")
        self.assertEqual(len(event["detail"]["problems"]), 1)
        self.assertIn("'wizard'", event["detail"]["problems"][0])

    def test_an_unknown_role_that_is_the_only_match_grants_nothing(self):
        mapping = {"rules": [{"group": "NullExpert-Admins", "role": "superadmin"}], "default_role": "root"}
        actor, _ = self.sign_in_ben(_provider(mapping), ["NullExpert-Admins"])
        self.assertEqual(actor.role, "employee")
        self.assertEqual(self.stored_role("ben-aldridge"), "employee")
        self.assertEqual(self.events("auth.sso_role_mapped"), [])
        [event] = self.invalid_events()
        self.assertEqual(len(event["detail"]["problems"]), 2)

    def test_a_custom_role_of_another_org_is_not_a_role_here(self):
        with self.store.read(org_id=None) as connection:
            other_org = str(connection.execute("INSERT INTO org (name) VALUES ('Other') RETURNING id").fetchone()["id"])
            connection.commit()
        key = self.custom_role("Everything elsewhere", ["vendors:read"], org_id=other_org, actor=Actor.system())
        mapping = {"rules": [{"group": "NullExpert-Admins", "role": key}]}
        actor, _ = self.sign_in_ben(_provider(mapping), ["NullExpert-Admins"])
        self.assertEqual(actor.role, "employee")
        self.assertEqual(len(self.invalid_events()), 1)

    def test_a_malformed_block_is_not_applied_at_all(self):
        # rules is not a list, so not even the default applies.
        mapping = {"rules": "NullExpert-Admins", "default_role": "auditor"}
        actor, _ = self.sign_in_ben(_provider(mapping), ["NullExpert-Admins"])
        self.assertEqual(actor.role, "employee")
        [event] = self.invalid_events()
        self.assertIn("rules must be a list", event["detail"]["problems"][0])

    def test_an_unquoted_numeric_group_is_skipped(self):
        mapping = {"rules": [{"group": 12345, "role": "admin"}]}
        actor, _ = self.sign_in_ben(_provider(mapping), ["12345"])
        self.assertEqual(actor.role, "employee")
        self.assertIn("quoted text", self.invalid_events()[0]["detail"]["problems"][0])


class LastAdminTests(RoleMappingTestCase):
    def test_the_last_active_admin_is_kept_admin_and_still_signs_in(self):
        actor, token = self.sign_in_venkatesh(_provider(dict(MAPPING, default_role="employee")), [])
        self.assertEqual(actor.role, "admin")
        self.assertEqual(self.stored_role("venkatesh"), "admin")
        self.assertIsNotNone(auth_api.resolve_session(self.store, token))
        self.assertEqual(self.events("auth.sso_role_mapped", entity_id="venkatesh"), [])
        [event] = self.events("security.sso_role_mapping_refused", entity_id="venkatesh")
        self.assertEqual(event["detail"], {"provider": "entra", "from": "admin", "to": "employee", "group": None})

    def test_an_inactive_second_admin_does_not_count(self):
        self._add_admin("dormant-admin", active=0)
        actor, _ = self.sign_in_venkatesh(_provider(MAPPING), ["Security-Auditors"])
        self.assertEqual(actor.role, "admin")
        self.assertEqual(len(self.events("security.sso_role_mapping_refused", entity_id="venkatesh")), 1)

    def test_an_admin_is_demoted_when_another_active_admin_remains(self):
        self._add_admin("second-admin", active=1)
        actor, _ = self.sign_in_venkatesh(_provider(MAPPING), ["Security-Auditors"])
        self.assertEqual(actor.role, "auditor")
        self.assertEqual(self.stored_role("venkatesh"), "auditor")
        [event] = self.events("auth.sso_role_mapped", entity_id="venkatesh")
        self.assertEqual(event["detail"]["from"], "admin")

    def test_the_admin_api_guard_still_holds_after_a_mapped_demotion(self):
        from src.appstore.errors import ConflictError

        self._add_admin("second-admin", active=1)
        self.sign_in_venkatesh(_provider(MAPPING), ["Security-Auditors"])
        second = self.store.build_actor("second-admin", "Second Admin", "admin", self.org_id)
        with self.assertRaises(ConflictError):
            admin_api.update_user(self.store, second, self.org_id, "second-admin", {"role": "employee"})

    def _add_admin(self, user_id, active):
        with self.store.read(org_id=self.org_id) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, 'admin', %s, 'user', '2026-09-30T00:00:00Z')",
                (user_id, self.org_id, user_id, "%s@example.test" % user_id, active),
            )
            connection.commit()


class RowLevelSecurityTests(RoleMappingTestCase):
    """The app connects as the non-superuser nullexpert_app, where RLS applies."""

    def setUp(self):
        super().setUp()
        self.owner_store = self.store
        self.store = AppStore(pg_helper.test_app_dsn())

    def test_mapping_and_the_admin_guard_work_under_row_level_security(self):
        key = self.custom_role("Vendor manager", ["vendors:read"])
        mapping = {"rules": [{"group": "Vendor-Team", "role": key}], "default_role": "employee"}
        actor, _ = self.sign_in_ben(_provider(mapping), ["Vendor-Team"])
        self.assertEqual(actor.role, key)
        self.assertEqual(actor.permissions, frozenset({"vendors:read"}))

        actor, _ = self.sign_in_venkatesh(_provider(mapping), [])
        self.assertEqual(actor.role, "admin")
        self.assertEqual(len(self.events("security.sso_role_mapping_refused", entity_id="venkatesh")), 1)


class ProvisioningTests(RoleMappingTestCase):
    def test_a_mapped_admin_group_cannot_create_an_account(self):
        # allow_signup does not provision today (no org is known before sign-in,
        # see auth._resolve_or_provision). A mapping must not change that.
        provider = _provider(MAPPING, allow_signup=True)
        with self.assertRaises(AuthenticationError):
            self.sign_in(provider, {"sub": "new-subject", "email": "new.person@example.test",
                                    "name": "New Person", "groups": ["NullExpert-Admins"]})
        with self.store.read(org_id=None) as connection:
            row = connection.execute("SELECT 1 FROM users WHERE email = 'new.person@example.test'").fetchone()
        self.assertIsNone(row)

    def test_a_first_sign_in_that_links_by_email_gets_the_mapped_role(self):
        actor, _ = self.sign_in_ben(_provider(MAPPING), ["Security-Auditors"])
        self.assertEqual(actor.role, "auditor")
        [link] = self.events("auth.sso_link")
        self.assertTrue(link)


class AdminListingTests(RoleMappingTestCase):
    def test_the_admin_payload_shows_the_mapping_with_role_names_and_no_secrets(self):
        key = self.custom_role("Vendor manager", ["vendors:read"])
        mapping = {"groups_claim": "groups", "rules": [
            {"group": "NullExpert-Admins", "role": "admin"},
            {"group": "Vendor-Team", "role": key},
            {"group": "Wizards", "role": "wizard"},
        ], "default_role": "employee"}
        config = _config({"entra": _provider(mapping)})
        [provider] = admin_api.list_sso_providers(self.store, self.admin, self.org_id, config)
        shown = provider["role_mapping"]
        self.assertEqual(shown["groups_claim"], "groups")
        self.assertEqual(shown["problems"], [])
        self.assertEqual([(r["group"], r["role"], r["role_name"], r["valid"]) for r in shown["rules"]], [
            ("NullExpert-Admins", "admin", "Admin", True),
            ("Vendor-Team", key, "Vendor manager", True),
            ("Wizards", "wizard", "wizard", False),
        ])
        self.assertIn("not a role in this workspace", shown["rules"][2]["problem"])
        self.assertEqual(shown["default_role"]["role_name"], "Employee")

        text = json.dumps(provider)
        for secret in ("client_secret_env_var", "NULLEXPERT_TEST_SSO_ENTRA_SECRET", "secret-value", "client_id",
                       ENTRA["client_id"]):
            self.assertNotIn(secret, text)

    def test_a_provider_without_a_mapping_shows_none(self):
        [provider] = admin_api.list_sso_providers(self.store, self.admin, self.org_id, _config({"entra": _provider()}))
        self.assertIsNone(provider["role_mapping"])

    def test_the_payload_flags_a_malformed_block(self):
        config = _config({"entra": _provider({"rules": {"NullExpert-Admins": "admin"}, "groups_claim": ""})})
        [provider] = admin_api.list_sso_providers(self.store, self.admin, self.org_id, config)
        self.assertEqual(len(provider["role_mapping"]["problems"]), 2)


if __name__ == "__main__":
    unittest.main()
