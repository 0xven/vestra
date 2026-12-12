"""Tests for integration operations: sync schedules, inbound HMAC webhooks,
append-only delivery logs, remediation tickets, and Slack drift alerts.

Exercises every code path against Postgres under the non-superuser
`nullexpert_app` role so Row-Level Security policies, public lookup policies,
and least-privilege grants are verified for real.
"""

import hashlib
import hmac
import json
import unittest
from unittest.mock import patch

import psycopg

from src.api.features import integration_ops as ops_feature
from src.api.router import Request, Router
from src.appstore import integration_ops as ops_api
from src.appstore.errors import AuthenticationError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


def _actor(user_id: str, name: str, role: str, org_id: str) -> Actor:
    return Actor(user_id, name, role, org_id=org_id)


def _visitor() -> Actor:
    return Actor(None, "Webhook Caller", "public", org_id=None, permissions=frozenset())


def _seed_user(store: AppStore, org_id: str, user_id: str, name: str, email: str, role: str) -> Actor:
    with store.write(
        Actor.system(), "test.seed_user", "user", user_id, org_id=org_id, summary="test setup"
    ) as connection:
        connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 1, 'user', '2026-01-01T00:00:00Z')",
            (user_id, org_id, name, email, role, role.capitalize()),
        )
    return _actor(user_id, name, role, org_id)


def _build_feature_router() -> Router:
    router = Router(
        strict=True,
        permissions=ops_feature.ROUTE_PERMISSIONS,
        public_routes=ops_feature.PUBLIC_ROUTES,
        authenticated_routes=ops_feature.AUTHENTICATED_ROUTES,
    )
    ops_feature.register(router)
    return router


class IntegrationOpsTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.admin_store = AppStore(self.dsn)
        self.app_store = AppStore(test_app_dsn())
        self.router = _build_feature_router()

        with self.admin_store.read(org_id=None) as connection:
            self.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Acme Vestra') RETURNING id").fetchone()["id"])
            self.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Beta Vestra') RETURNING id").fetchone()["id"])
            connection.commit()

        self.admin_a = _seed_user(self.admin_store, self.org_a, "admin-a", "Alice Admin", "alice@acme.test", "admin")
        self.owner_a = _seed_user(self.admin_store, self.org_a, "owner-a", "Owen Owner", "owen@acme.test", "owner")
        self.employee_a = _seed_user(self.admin_store, self.org_a, "emp-a", "Evan Employee", "evan@acme.test", "employee")
        self.admin_b = _seed_user(self.admin_store, self.org_b, "admin-b", "Bob Admin", "bob@beta.test", "admin")

    def _call(
        self,
        method: str,
        path: str,
        *,
        actor: Actor,
        body=None,
        query=None,
        context=None,
    ):
        resolved = self.router.resolve_route(method, path)
        self.assertIsNotNone(resolved, "Route not registered: %s %s" % (method, path))
        req = Request(
            method,
            path,
            resolved.params,
            query or {},
            body if body is not None else {},
            actor,
            self.app_store,
            context or {"config": {}},
        )
        return resolved.handler(req)

    # ------------------------------------------------------------ schema, RLS & grants

    def test_migration_rls_and_least_privilege_grants(self):
        tables = (
            "integration_schedules",
            "integration_webhooks",
            "webhook_deliveries",
            "remediation_tickets",
        )
        with self.admin_store.read(org_id=None) as connection:
            for table in tables:
                rls = connection.execute(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s",
                    (table,),
                ).fetchone()
                self.assertTrue(rls["relrowsecurity"], "%s missing ENABLE ROW LEVEL SECURITY" % table)
                self.assertTrue(rls["relforcerowsecurity"], "%s missing FORCE ROW LEVEL SECURITY" % table)

            grants = {
                (row["table_name"], row["privilege_type"])
                for row in connection.execute(
                    "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = 'nullexpert_app' AND table_schema = 'public' AND table_name = ANY(%s)",
                    (list(tables),),
                ).fetchall()
            }
            for table in tables:
                for forbidden in ("TRUNCATE", "TRIGGER", "REFERENCES"):
                    self.assertNotIn((table, forbidden), grants)

            # Append-only guarantee on webhook_deliveries
            self.assertIn(("webhook_deliveries", "SELECT"), grants)
            self.assertIn(("webhook_deliveries", "INSERT"), grants)
            self.assertNotIn(("webhook_deliveries", "UPDATE"), grants)
            self.assertNotIn(("webhook_deliveries", "DELETE"), grants)

            # Sequence grant on webhook_deliveries_id_seq
            seq_usage = connection.execute(
                "SELECT has_sequence_privilege('nullexpert_app', 'public.webhook_deliveries_id_seq', 'USAGE') AS ok"
            ).fetchone()["ok"]
            self.assertTrue(seq_usage)

            # remediation_tickets has no DELETE
            self.assertIn(("remediation_tickets", "SELECT"), grants)
            self.assertIn(("remediation_tickets", "INSERT"), grants)
            self.assertIn(("remediation_tickets", "UPDATE"), grants)
            self.assertNotIn(("remediation_tickets", "DELETE"), grants)

    def test_webhook_deliveries_cannot_be_updated_or_deleted_by_runtime_role(self):
        created = ops_api.create_webhook(self.app_store, self.admin_a, self.org_a, "github", "Prod Hook")
        ops_api.ingest_webhook(
            self.app_store,
            created["webhook"]["id"],
            "push",
            {"ref": "refs/heads/main"},
            provided_secret=created["secret"],
        )
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.app_store.read(org_id=self.org_a) as connection:
                connection.execute("UPDATE webhook_deliveries SET status = 'tampered'")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.app_store.read(org_id=self.org_a) as connection:
                connection.execute("DELETE FROM webhook_deliveries")

    # ------------------------------------------------------------ sync schedules

    def test_schedules_upsert_computes_next_run_and_isolates_tenants(self):
        self.assertEqual(ops_api.list_schedules(self.app_store, self.org_a), [])

        hourly = ops_api.upsert_schedule(
            self.app_store, self.admin_a, self.org_a, "github", "hourly", True, alert_on_failure=True
        )
        self.assertEqual(hourly["provider_id"], "github")
        self.assertEqual(hourly["cadence"], "hourly")
        self.assertTrue(hourly["enabled"])
        self.assertTrue(hourly["alert_on_failure"])
        self.assertIsNotNone(hourly["next_run_at"])

        # Updating to manual clears next_run_at
        manual = ops_api.upsert_schedule(
            self.app_store, self.admin_a, self.org_a, "github", "manual", True, alert_on_failure=False
        )
        self.assertEqual(manual["cadence"], "manual")
        self.assertFalse(manual["alert_on_failure"])
        self.assertIsNone(manual["next_run_at"])

        # Wave 2 provider IDs work as well
        daily = ops_api.upsert_schedule(
            self.app_store, self.admin_a, self.org_a, "aws", "daily", True
        )
        self.assertEqual(daily["provider_id"], "aws")
        self.assertIsNotNone(daily["next_run_at"])

        # Disabled schedule clears next_run_at
        disabled = ops_api.upsert_schedule(
            self.app_store, self.admin_a, self.org_a, "aws", "every_6h", False
        )
        self.assertFalse(disabled["enabled"])
        self.assertIsNone(disabled["next_run_at"])

        # Tenant isolation under nullexpert_app RLS
        self.assertEqual(len(ops_api.list_schedules(self.app_store, self.org_a)), 2)
        self.assertEqual(ops_api.list_schedules(self.app_store, self.org_b), [])

        # Validation and permission checks
        with self.assertRaises(ValidationError):
            ops_api.upsert_schedule(self.app_store, self.admin_a, self.org_a, "unknown_vendor", "daily", True)
        with self.assertRaises(ValidationError):
            ops_api.upsert_schedule(self.app_store, self.admin_a, self.org_a, "github", "every_minute", True)
        with self.assertRaises(PermissionError_):
            ops_api.upsert_schedule(self.app_store, self.employee_a, self.org_a, "github", "daily", True)

    # ------------------------------------------------------------ webhooks & HMAC ingestion

    def test_webhook_creation_never_leaks_secret_and_supports_secret_and_hmac_ingestion(self):
        created = ops_api.create_webhook(self.app_store, self.admin_a, self.org_a, "github", "GitHub Org Events")
        webhook_id = created["webhook"]["id"]
        raw_secret = created["secret"]
        self.assertTrue(raw_secret.startswith("vst_whsec_"))
        self.assertEqual(created["webhook"]["secret_hint"], raw_secret[-4:])
        self.assertNotIn("secret_sha256", created["webhook"])

        # Stored DB row has hash only, never raw secret
        with self.admin_store.read(org_id=self.org_a) as connection:
            db_row = connection.execute(
                "SELECT secret_sha256, secret_hint FROM integration_webhooks WHERE id = %s",
                (webhook_id,),
            ).fetchone()
        self.assertEqual(db_row["secret_sha256"], hashlib.sha256(raw_secret.encode("utf-8")).hexdigest())
        self.assertNotEqual(db_row["secret_sha256"], raw_secret)

        # list_webhooks never returns secret_sha256
        listed = ops_api.list_webhooks(self.app_store, self.org_a)
        self.assertEqual(len(listed), 1)
        self.assertNotIn("secret_sha256", listed[0])
        self.assertEqual(listed[0]["event_count"], 0)

        # 1. Valid direct secret header ingestion
        res1 = ops_api.ingest_webhook(
            self.app_store,
            webhook_id,
            "branch_protection_rule",
            {"action": "edited", "repository": {"full_name": "acme/core"}},
            provided_secret=raw_secret,
        )
        self.assertTrue(res1["accepted"])
        self.assertEqual(res1["provider_id"], "github")
        self.assertEqual(res1["event_type"], "branch_protection_rule")
        self.assertIsInstance(res1["delivery_id"], int)

        # 2. Valid HMAC-SHA256 signature header ingestion over exact raw bytes
        raw_body = json.dumps({"action": "created", "repository": {"full_name": "acme/api"}}).encode("utf-8")
        valid_sig = ops_api.sign_webhook_payload(raw_secret, raw_body)
        res2 = ops_api.ingest_webhook(
            self.app_store,
            webhook_id,
            "repository",
            json.loads(raw_body.decode("utf-8")),
            signature_header=valid_sig,
            raw_body=raw_body,
        )
        self.assertTrue(res2["accepted"])
        self.assertGreater(res2["delivery_id"], res1["delivery_id"])

        # 3. Valid HMAC-SHA256 using raw 32-byte digest key
        raw_key_mac = hmac.new(
            hashlib.sha256(raw_secret.encode("utf-8")).digest(),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        res3 = ops_api.ingest_webhook(
            self.app_store,
            webhook_id,
            "push",
            {"ref": "refs/heads/main"},
            signature_header="sha256=" + raw_key_mac,
            raw_body=raw_body,
        )
        self.assertTrue(res3["accepted"])

        # 4. Invalid signature raises AuthenticationError (401) and logs rejected delivery
        with self.assertRaises(AuthenticationError):
            ops_api.ingest_webhook(
                self.app_store,
                webhook_id,
                "push",
                {"ref": "refs/heads/main"},
                signature_header="sha256=" + ("0" * 64),
                raw_body=raw_body,
            )

        # 5. Tampered body with valid signature for original body fails
        with self.assertRaises(AuthenticationError):
            ops_api.ingest_webhook(
                self.app_store,
                webhook_id,
                "repository",
                {"tampered": True},
                signature_header=valid_sig,
                raw_body=b'{"tampered":true}',
            )

        # 6. Missing credentials fails
        with self.assertRaises(AuthenticationError):
            ops_api.ingest_webhook(self.app_store, webhook_id, "push", {})

        # Verify event_count bumped only for accepted deliveries (3 accepted, 3 rejected)
        refreshed = ops_api.list_webhooks(self.app_store, self.org_a)[0]
        self.assertEqual(refreshed["event_count"], 3)
        self.assertIsNotNone(refreshed["last_received_at"])

        deliveries = ops_api.list_webhook_deliveries(self.app_store, self.org_a, limit=20)
        self.assertEqual(len(deliveries), 6)
        accepted_count = sum(1 for d in deliveries if d["signature_valid"] and d["status"] == "accepted")
        rejected_count = sum(1 for d in deliveries if (not d["signature_valid"]) and d["status"] == "rejected_signature")
        self.assertEqual(accepted_count, 3)
        self.assertEqual(rejected_count, 3)

        # Tenant isolation: Org B sees zero webhooks and zero deliveries
        self.assertEqual(ops_api.list_webhooks(self.app_store, self.org_b), [])
        self.assertEqual(ops_api.list_webhook_deliveries(self.app_store, self.org_b), [])
        with self.assertRaises(NotFoundError):
            ops_api.revoke_webhook(self.app_store, self.admin_b, self.org_b, webhook_id)

        # Revocation disables ingestion (returns 404)
        revoked = ops_api.revoke_webhook(self.app_store, self.admin_a, self.org_a, webhook_id)
        self.assertFalse(revoked["active"])
        self.assertIsNotNone(revoked["revoked_at"])

        with self.assertRaises(NotFoundError):
            ops_api.ingest_webhook(
                self.app_store, webhook_id, "push", {}, provided_secret=raw_secret
            )

        # Unknown webhook ID returns 404
        with self.assertRaises(NotFoundError):
            ops_api.ingest_webhook(
                self.app_store, "wh_does_not_exist", "push", {}, provided_secret=raw_secret
            )

    # ------------------------------------------------------------ remediation tickets

    def test_remediation_tickets_unconfigured_fallback_and_live_jira_sync(self):
        # Unconfigured Jira falls back honestly to internal Vestra tracking
        with patch(
            "src.appstore.integration_ops._dispatch_jira_ticket",
            return_value={"created": False, "reason": "Jira connector is not configured"},
        ):
            internal = ops_api.create_remediation_ticket(
                self.app_store,
                self.owner_a,
                self.org_a,
                {},
                test_id="check:github_branch_protection",
                title="Protect default branch on acme/core",
                description="Require PR reviews before merge.",
                resource_key="acme/core",
                provider="jira",
            )
        self.assertTrue(internal["external_key"].startswith("VST-"))
        self.assertEqual(internal["external_url"], "")
        self.assertFalse(internal["external_synced"])
        self.assertIn("not configured", internal["sync_note"])
        self.assertEqual(internal["status"], "open")

        # Live Jira dispatch records real Jira key and URL
        with patch(
            "src.appstore.integration_ops._dispatch_jira_ticket",
            return_value={
                "created": True,
                "external_key": "SEC-142",
                "external_url": "https://acme.atlassian.net/browse/SEC-142",
            },
        ):
            synced = ops_api.create_remediation_ticket(
                self.app_store,
                self.owner_a,
                self.org_a,
                {},
                test_id="check:aws_s3_public_access",
                title="Enable S3 Block Public Access on analytics-bucket",
                resource_key="analytics-bucket",
                provider="jira",
            )
        self.assertEqual(synced["external_key"], "SEC-142")
        self.assertEqual(synced["external_url"], "https://acme.atlassian.net/browse/SEC-142")
        self.assertTrue(synced["external_synced"])

        # Filter by test_id
        filtered = ops_api.list_remediation_tickets(
            self.app_store, self.org_a, test_id="check:aws_s3_public_access"
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["external_key"], "SEC-142")

        # Status transitions
        in_prog = ops_api.update_remediation_ticket_status(
            self.app_store, self.owner_a, self.org_a, synced["id"], "in_progress"
        )
        self.assertEqual(in_prog["status"], "in_progress")

        resolved = ops_api.update_remediation_ticket_status(
            self.app_store, self.owner_a, self.org_a, synced["id"], "resolved"
        )
        self.assertEqual(resolved["status"], "resolved")

        with self.assertRaises(ValidationError):
            ops_api.update_remediation_ticket_status(
                self.app_store, self.owner_a, self.org_a, synced["id"], "invalid_status"
            )

        # Cross-tenant RLS isolation
        self.assertEqual(ops_api.list_remediation_tickets(self.app_store, self.org_b), [])
        with self.assertRaises(NotFoundError):
            ops_api.update_remediation_ticket_status(
                self.app_store, self.admin_b, self.org_b, synced["id"], "dismissed"
            )

        # Permission enforcement
        with self.assertRaises(PermissionError_):
            ops_api.create_remediation_ticket(
                self.app_store,
                self.employee_a,
                self.org_a,
                {},
                test_id="check:entra_mfa_coverage",
                title="Unauthorized ticket",
            )

    # ------------------------------------------------------------ Slack alerts

    def test_slack_alert_dispatch_and_audit(self):
        with patch(
            "src.appstore.integration_ops._dispatch_slack_alert",
            return_value={"delivered": False, "reason": "Slack connector is not configured"},
        ):
            unconfigured = ops_api.send_test_slack_alert(
                self.app_store,
                self.owner_a,
                self.org_a,
                {},
                title="Drift detected on MFA coverage",
                summary="2 active accounts lack MFA registration.",
                severity="warning",
            )
        self.assertFalse(unconfigured["delivered"])
        self.assertIn("not configured", unconfigured["reason"])

        with patch(
            "src.appstore.integration_ops._dispatch_slack_alert",
            return_value={"delivered": True, "channel_id": "C01234567", "ts": "1733500000.000100"},
        ):
            delivered = ops_api.send_test_slack_alert(
                self.app_store,
                self.owner_a,
                self.org_a,
                {},
                title="Vestra test alert",
                summary="Verifying Slack drift alerting channel.",
                severity="info",
            )
        self.assertTrue(delivered["delivered"])
        self.assertEqual(delivered["channel_id"], "C01234567")

        # Direct unmocked call exercises real src.integrations.outbound gracefully when unconfigured
        real_unconfigured = ops_api.send_test_slack_alert(
            self.app_store,
            self.owner_a,
            self.org_a,
            {},
            title="Real unconfigured Slack check",
            summary="Should return delivered=False cleanly.",
            severity="info",
        )
        self.assertFalse(real_unconfigured["delivered"])
        self.assertIn("not configured", real_unconfigured["reason"])

        events = self.app_store.audit_events(self.org_a, "remediation_ticket", "slack-alert", limit=10)
        actions = [e["action"] for e in events]
        self.assertEqual(actions.count("integration.alert_dispatched"), 3)

        with self.assertRaises(ValidationError):
            ops_api.send_test_slack_alert(
                self.app_store,
                self.owner_a,
                self.org_a,
                {},
                title="Bad severity",
                summary="Should reject.",
                severity="extreme",
            )

    # ------------------------------------------------------------ HTTP feature routes

    def test_feature_router_routes_permissions_and_public_ingest(self):
        self.assertEqual(self.router.undeclared(), [])

        # PUT + GET schedule
        status, put_payload = self._call(
            "PUT",
            "/api/v1/integrations/schedules/okta",
            actor=self.admin_a,
            body={"cadence": "every_6h", "enabled": True, "alert_on_failure": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(put_payload["schedule"]["provider_id"], "okta")

        # Employee can read schedules (integrations:read) but cannot update (connectors:manage)
        status, list_payload = self._call(
            "GET", "/api/v1/integrations/schedules", actor=self.employee_a
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(list_payload["schedules"]), 1)

        with self.assertRaises(PermissionError_):
            self._call(
                "PUT",
                "/api/v1/integrations/schedules/okta",
                actor=self.employee_a,
                body={"cadence": "daily", "enabled": True},
            )

        # Create webhook via route
        status, hook_payload = self._call(
            "POST",
            "/api/v1/integrations/webhooks",
            actor=self.admin_a,
            body={"provider_id": "slack", "label": "Security Alerts Webhook"},
        )
        self.assertEqual(status, 201)
        webhook_id = hook_payload["webhook"]["id"]
        secret = hook_payload["secret"]

        # Public ingest with HMAC header via router
        raw_bytes = b'{"event_type":"member_joined_channel","resource":"#secops"}'
        sig = ops_api.sign_webhook_payload(secret, raw_bytes)
        status, ingest_payload = self._call(
            "POST",
            "/api/v1/webhooks/ingest/%s" % webhook_id,
            actor=_visitor(),
            body=json.loads(raw_bytes.decode("utf-8")),
            context={
                "headers": {"X-Vestra-Signature": sig, "X-Vestra-Event": "member_joined_channel"},
                "raw_body": raw_bytes,
            },
        )
        self.assertEqual(status, 202)
        self.assertTrue(ingest_payload["accepted"])
        self.assertEqual(ingest_payload["provider_id"], "slack")

        # List webhooks & deliveries
        status, hooks_list = self._call("GET", "/api/v1/integrations/webhooks", actor=self.admin_a)
        self.assertEqual(status, 200)
        self.assertEqual(hooks_list["webhooks"][0]["event_count"], 1)

        status, deliv_list = self._call(
            "GET", "/api/v1/integrations/webhooks/deliveries", actor=self.admin_a, query={"limit": ["10"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(deliv_list["deliveries"]), 1)

        # Revoke webhook
        status, revoke_payload = self._call(
            "POST", "/api/v1/integrations/webhooks/%s/revoke" % webhook_id, actor=self.admin_a
        )
        self.assertEqual(status, 200)
        self.assertFalse(revoke_payload["webhook"]["active"])

        # Remediation tickets create / list / patch
        with patch(
            "src.appstore.integration_ops._dispatch_jira_ticket",
            return_value={"created": False, "reason": "Jira connector is not configured"},
        ):
            status, created_ticket = self._call(
                "POST",
                "/api/v1/remediation-tickets",
                actor=self.owner_a,
                body={"test_id": "check:cloudflare_tls_minimum", "title": "Enforce TLS 1.2 on edge"},
            )
        self.assertEqual(status, 201)
        ticket_id = created_ticket["ticket"]["id"]
        self.assertFalse(created_ticket["external_synced"])

        status, tickets_list = self._call(
            "GET", "/api/v1/remediation-tickets", actor=self.employee_a
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(tickets_list["tickets"]), 1)

        status, patched_ticket = self._call(
            "PATCH",
            "/api/v1/remediation-tickets/%s" % ticket_id,
            actor=self.owner_a,
            body={"status": "resolved"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(patched_ticket["ticket"]["status"], "resolved")

        # Slack alert route
        with patch(
            "src.appstore.integration_ops._dispatch_slack_alert",
            return_value={"delivered": True, "channel": "C999", "ts": "1733500001.000200"},
        ):
            status, alert_payload = self._call(
                "POST",
                "/api/v1/integrations/alerts/slack",
                actor=self.owner_a,
                body={"title": "Test alert", "summary": "All systems operational", "severity": "info"},
            )
        self.assertEqual(status, 200)
        self.assertTrue(alert_payload["alert"]["delivered"])


if __name__ == "__main__":
    unittest.main()
