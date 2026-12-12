"""Unit tests for Wave 2A background jobs, connector sync, integration ops, CLI, and cache.

Every test in this module runs purely in-memory with fakes/mocks (no Postgres
container required) while asserting the real SQL parameters, RLS org scoping,
truth-boundary guarantees, HMAC verification, and route contracts.
"""

import contextlib
import io
import json
import pathlib
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

from src.api.features import connectors_v2
from src.api.router import Request, Router
from src.appstore import cli as appstore_cli
from src.appstore import integration_ops
from src.appstore.errors import AuthenticationError, PermissionError_
from src.appstore.store import Actor
from src.brand import PRODUCT_NAME
from src.integrations.cache import ProviderInventoryCache, ScopedProviderCache
from src.jobs import queue as job_queue
from src.jobs import worker as job_worker


class _FakeResult:
    def __init__(self, rows=None, row=None):
        self._rows = list(rows) if rows is not None else ([] if row is None else [row])
        self._row = row if row is not None else (self._rows[0] if self._rows else None)

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._row


class _FakeConnection:
    def __init__(self, handler=None):
        self._handler = handler
        self.calls = []
        self.committed = False
        self.rolled_back = False

    def execute(self, sql, params=()):
        self.calls.append((sql, tuple(params) if params is not None else ()))
        if self._handler is not None:
            return self._handler(sql, params)
        return _FakeResult()

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


class _FakeStore:
    def __init__(self, read_handler=None, write_handler=None):
        self.read_handler = read_handler
        self.write_handler = write_handler
        self.read_orgs = []
        self.write_calls = []
        self.connections = []

    @contextlib.contextmanager
    def read(self, org_id=None):
        self.read_orgs.append(org_id)
        conn = _FakeConnection(self.read_handler)
        self.connections.append(conn)
        yield conn

    @contextlib.contextmanager
    def write(self, actor, action, resource_type, resource_id, *, org_id=None, summary="", detail=None):
        self.write_calls.append({
            "actor": actor,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "org_id": org_id,
            "summary": summary,
            "detail": detail,
        })
        conn = _FakeConnection(self.write_handler)
        self.connections.append(conn)
        yield conn


class ReclaimStaleJobsTests(unittest.TestCase):
    def test_reclaims_requeued_and_failed_jobs_per_org_when_org_id_none(self):
        fixed_now = datetime(2026, 12, 12, 14, 0, 0, tzinfo=timezone.utc)

        def handler(sql, params):
            if "FROM org" in sql:
                return _FakeResult(rows=[{"id": "org-a"}, {"id": "org-b"}])
            if "attempts < max_attempts" in sql:
                oid = params[1]
                if oid == "org-a":
                    return _FakeResult(rows=[{"id": "job_requeue_a", "org_id": "org-a"}])
                return _FakeResult(rows=[{"id": "job_requeue_b", "org_id": "org-b"}])
            if "attempts >= max_attempts" in sql:
                oid = params[1]
                if oid == "org-a":
                    return _FakeResult(rows=[{"id": "job_fail_a", "org_id": "org-a"}])
                return _FakeResult(rows=[])
            return _FakeResult()

        store = _FakeStore(read_handler=handler)
        summary = job_queue.reclaim_stale_jobs(store, now=fixed_now)

        self.assertEqual(summary["requeued"], 2)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["requeued_job_ids"], ["job_requeue_a", "job_requeue_b"])
        self.assertEqual(summary["failed_job_ids"], ["job_fail_a"])
        # Must list orgs under org_id=None, then query background_jobs strictly per org under RLS.
        self.assertEqual(store.read_orgs, [None, "org-a", "org-b"])
        self.assertEqual(store.connections[0].calls[0][0], "SELECT id FROM org ORDER BY id")
        for idx, oid in ((1, "org-a"), (2, "org-b")):
            self.assertTrue(store.connections[idx].committed)
            self.assertEqual(len(store.connections[idx].calls), 2)
            sql0, params0 = store.connections[idx].calls[0]
            sql1, params1 = store.connections[idx].calls[1]
            self.assertIn("WHERE org_id = %s", sql0)
            self.assertIn("WHERE org_id = %s", sql1)
            self.assertEqual(params0, ("2026-12-12T14:00:00Z", oid, "2026-12-12T14:00:00Z"))
            self.assertEqual(params1, ("2026-12-12T14:00:00Z", oid, "2026-12-12T14:00:00Z"))

    def test_reclaim_stale_jobs_scopes_by_org_id(self):
        fixed_now = datetime(2026, 12, 12, 14, 30, 0, tzinfo=timezone.utc)
        store = _FakeStore(read_handler=lambda sql, params: _FakeResult(rows=[]))
        summary = job_queue.reclaim_stale_jobs(store, org_id="org-42", now=fixed_now)

        self.assertEqual(summary["total"], 0)
        self.assertEqual(store.read_orgs, ["org-42"])
        sql0, params0 = store.connections[0].calls[0]
        sql1, params1 = store.connections[0].calls[1]
        self.assertIn("WHERE org_id = %s", sql0)
        self.assertIn("WHERE org_id = %s", sql1)
        self.assertEqual(params0, ("2026-12-12T14:30:00Z", "org-42", "2026-12-12T14:30:00Z"))
        self.assertEqual(params1, ("2026-12-12T14:30:00Z", "org-42", "2026-12-12T14:30:00Z"))

    def test_list_orgs_with_queued_jobs_iterates_per_org_under_rls(self):
        fixed_now = datetime(2026, 12, 12, 15, 0, 0, tzinfo=timezone.utc)

        def handler(sql, params):
            if "FROM org" in sql:
                return _FakeResult(rows=[{"id": "org-1"}, {"id": "org-2"}, {"id": "org-3"}])
            if "FROM background_jobs" in sql:
                oid = params[0]
                if oid in ("org-1", "org-3"):
                    return _FakeResult(row={"?column?": 1})
                return _FakeResult(rows=[])
            return _FakeResult()

        store = _FakeStore(read_handler=handler)
        orgs = job_queue.list_orgs_with_queued_jobs(store, now=fixed_now)
        self.assertEqual(orgs, ["org-1", "org-3"])
        self.assertEqual(store.read_orgs, [None, "org-1", "org-2", "org-3"])
        self.assertEqual(store.connections[0].calls[0][0], "SELECT id FROM org ORDER BY id")
        for idx, oid in ((1, "org-1"), (2, "org-2"), (3, "org-3")):
            sql, params = store.connections[idx].calls[0]
            self.assertIn("FROM background_jobs", sql)
            self.assertEqual(params, (oid, "2026-12-12T15:00:00Z"))


class ExecuteProviderSyncTests(unittest.TestCase):
    def test_live_sync_runs_checks_syncs_resources_updates_schedules_and_alerts(self):
        fixed_now = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)
        schedule_updates = []

        def read_handler(sql, params):
            if "SELECT provider_id, cadence, enabled, alert_on_failure" in sql:
                return _FakeResult(rows=[
                    {
                        "provider_id": "github",
                        "cadence": "every_6h",
                        "enabled": True,
                        "alert_on_failure": True,
                    },
                    {
                        "provider_id": "cloudflare",
                        "cadence": "manual",
                        "enabled": False,
                        "alert_on_failure": True,
                    },
                ])
            if "UPDATE integration_schedules" in sql:
                schedule_updates.append(params)
                return _FakeResult()
            return _FakeResult()

        store = _FakeStore(read_handler=read_handler)
        fake_outcome = {
            "run": {"id": 9, "run_key": "run-9"},
            "has_errors": False,
            "results": [
                # Same check module mapped to two controls should only extract entities once.
                {
                    "check_module": "github_branch_protection",
                    "control_id": "pci_6.2.1",
                    "status": "fail",
                    "summary": "2 repositories lack branch protection",
                },
                {
                    "check_module": "github_branch_protection",
                    "control_id": "soc2_cc8.1",
                    "status": "fail",
                    "summary": "2 repositories lack branch protection",
                },
                {
                    "check_module": "cloudflare_tls_minimum",
                    "control_id": "pci_4.2.1",
                    "status": "pass",
                    "summary": "TLS 1.2+ enforced",
                },
            ],
        }

        with mock.patch.object(job_worker, "run_checks", return_value=fake_outcome) as mock_run, \
             mock.patch.object(job_worker, "extract_vendor_entities", return_value={"entities": [{"id": "e1"}]}) as mock_extract, \
             mock.patch.object(job_worker, "sync_monitored_resources", return_value=2) as mock_sync, \
             mock.patch.object(job_worker, "_dispatch_slack_alert", return_value={"delivered": True}) as mock_slack:
            result = job_worker.execute_provider_sync(
                {"storage": {}},
                store,
                "org-1",
                providers=["github", "cloudflare"],
                trigger="manual",
                demo=False,
                now=fixed_now,
            )

        mock_run.assert_called_once_with(
            {"storage": {}},
            store,
            "org-1",
            trigger="manual",
            demo=False,
            providers=["cloudflare", "github"],
        )
        # Deduplicated: 2 unique check modules even though 3 result rows returned.
        self.assertEqual(mock_extract.call_count, 2)
        self.assertEqual(mock_sync.call_count, 2)
        self.assertEqual(result["resources_synced"], 4)
        self.assertEqual(result["schedules_updated"], 2)
        self.assertEqual(result["alerts_dispatched"], 1)

        # Verify schedule timestamps: github every_6h -> 16:00Z, cloudflare manual/disabled -> None.
        by_provider = {params[4]: params for params in schedule_updates}
        self.assertEqual(by_provider["github"][0], "2026-12-12T10:00:00Z")
        self.assertEqual(by_provider["github"][1], "2026-12-12T16:00:00Z")
        self.assertEqual(by_provider["cloudflare"][0], "2026-12-12T10:00:00Z")
        self.assertIsNone(by_provider["cloudflare"][1])
        self.assertTrue(store.connections[0].committed)

        # Only github failed, so only github triggered a high-severity Slack drift alert.
        mock_slack.assert_called_once()
        slack_kwargs = mock_slack.call_args.kwargs
        self.assertEqual(slack_kwargs["severity"], "high")
        self.assertIn("github", slack_kwargs["title"])
        self.assertIn("github_branch_protection", slack_kwargs["summary"])

    def test_slack_alert_failure_is_best_effort_and_never_crashes_sync(self):
        fixed_now = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)

        def read_handler(sql, params):
            if "SELECT provider_id, cadence, enabled, alert_on_failure" in sql:
                return _FakeResult(rows=[{
                    "provider_id": "github",
                    "cadence": "hourly",
                    "enabled": True,
                    "alert_on_failure": True,
                }])
            return _FakeResult()

        store = _FakeStore(read_handler=read_handler)
        fake_outcome = {
            "run": {"id": 10},
            "has_errors": True,
            "results": [{
                "check_module": "github_org_two_factor",
                "status": "check_failed",
                "error": "HTTP 503",
            }],
        }

        with mock.patch.object(job_worker, "run_checks", return_value=fake_outcome), \
             mock.patch.object(job_worker, "extract_vendor_entities", side_effect=RuntimeError("boom")), \
             mock.patch.object(job_worker, "_dispatch_slack_alert", side_effect=RuntimeError("slack down")) as mock_slack:
            result = job_worker.execute_provider_sync(
                {}, store, "org-1", providers=["github"], trigger="scheduled", demo=False, now=fixed_now,
            )

        self.assertEqual(result["resources_synced"], 0)
        self.assertEqual(result["schedules_updated"], 1)
        self.assertEqual(result["alerts_dispatched"], 0)
        self.assertTrue(result["has_errors"])
        self.assertEqual(mock_slack.call_args.kwargs["severity"], "warning")

    def test_no_slack_alert_when_alert_on_failure_disabled(self):
        def read_handler(sql, params):
            if "SELECT provider_id, cadence, enabled, alert_on_failure" in sql:
                return _FakeResult(rows=[{
                    "provider_id": "github",
                    "cadence": "daily",
                    "enabled": True,
                    "alert_on_failure": False,
                }])
            return _FakeResult()

        store = _FakeStore(read_handler=read_handler)
        fake_outcome = {
            "run": {"id": 11},
            "has_errors": False,
            "results": [{"check_module": "github_branch_protection", "status": "fail"}],
        }
        with mock.patch.object(job_worker, "run_checks", return_value=fake_outcome), \
             mock.patch.object(job_worker, "extract_vendor_entities", return_value={"entities": []}), \
             mock.patch.object(job_worker, "sync_monitored_resources", return_value=0), \
             mock.patch.object(job_worker, "_dispatch_slack_alert") as mock_slack:
            result = job_worker.execute_provider_sync({}, store, "org-1", providers=["github"])

        mock_slack.assert_not_called()
        self.assertEqual(result["schedules_updated"], 1)
        self.assertEqual(result["alerts_dispatched"], 0)

    def test_demo_sync_preserves_truth_boundary_and_blocks_in_production(self):
        store = _FakeStore()
        fake_outcome = {
            "run": {"id": 12},
            "has_errors": False,
            "results": [{"check_module": "github_branch_protection", "status": "fail"}],
        }
        with mock.patch.object(job_worker, "run_checks", return_value=fake_outcome) as mock_run, \
             mock.patch.object(job_worker, "sync_monitored_resources") as mock_sync, \
             mock.patch.object(job_worker, "_dispatch_slack_alert") as mock_slack:
            result = job_worker.execute_provider_sync(
                {}, store, "org-1", providers=["github"], trigger="manual", demo=True,
            )

        mock_run.assert_called_once_with(
            {}, store, "org-1", trigger="demo", demo=True, providers=["github"],
        )
        mock_sync.assert_not_called()
        mock_slack.assert_not_called()
        self.assertEqual(store.read_orgs, [])
        self.assertEqual(result["trigger"], "demo")
        self.assertTrue(result["is_demo"])
        self.assertEqual(result["resources_synced"], 0)
        self.assertEqual(result["schedules_updated"], 0)
        self.assertEqual(result["alerts_dispatched"], 0)

        with mock.patch.object(job_worker, "is_production", return_value=True):
            with self.assertRaises(PermissionError_):
                job_worker.execute_provider_sync({}, store, "org-1", demo=True)

    def test_run_tests_job_delegates_webhook_trigger_to_execute_provider_sync(self):
        store = _FakeStore()
        actor = Actor(None, "Vestra Webhook (github)", "system", org_id="org-1")
        sync_return = {
            "run": {"id": 77, "run_key": "run-77"},
            "results": [{"check_module": "github_branch_protection", "status": "pass"}],
            "has_errors": False,
            "trigger": "webhook",
            "resources_synced": 3,
            "schedules_updated": 1,
            "alerts_dispatched": 0,
        }
        with mock.patch.object(job_worker, "execute_provider_sync", return_value=sync_return) as mock_exec:
            out = job_worker._run_tests_job(
                store,
                actor,
                "org-1",
                {"mode": "live", "providers": ["github"], "trigger": "webhook"},
                {"env": "dev"},
            )
        mock_exec.assert_called_once_with(
            {"env": "dev"},
            store,
            "org-1",
            providers=["github"],
            trigger="webhook",
            demo=False,
            actor=actor,
        )
        self.assertEqual(out["trigger"], "webhook")
        self.assertEqual(out["resources_synced"], 3)
        self.assertEqual(out["schedules_updated"], 1)
        self.assertEqual(out["alerts_dispatched"], 0)


class RunDueSchedulesAndWorkerLoopTests(unittest.TestCase):
    def test_run_due_schedules_executes_and_isolates_failures(self):
        fixed_now = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
        due_rows = [
            {
                "org_id": "org-1",
                "provider_id": "github",
                "cadence": "hourly",
                "alert_on_failure": True,
                "last_run_at": None,
                "next_run_at": None,
            },
            {
                "org_id": "org-1",
                "provider_id": "aws",
                "cadence": "daily",
                "alert_on_failure": True,
                "last_run_at": "2026-12-11T10:00:00Z",
                "next_run_at": "2026-12-12T10:00:00Z",
            },
        ]
        store = _FakeStore(read_handler=lambda sql, params: _FakeResult(rows=due_rows))

        def fake_sync(config, s, org_id, providers=None, trigger="manual", demo=False, now=None):
            if providers == ["github"]:
                raise RuntimeError("transient network error")
            return {
                "has_errors": False,
                "results": [{"check_module": "aws_iam_mfa_root", "status": "pass"}],
                "resources_synced": 1,
                "alerts_dispatched": 0,
            }

        with mock.patch.object(job_worker, "execute_provider_sync", side_effect=fake_sync) as mock_sync:
            summary = job_worker.run_due_schedules({}, store, org_id="org-1", now=fixed_now)

        self.assertEqual(summary["due"], 2)
        self.assertEqual(summary["executed"], 1)
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["check_errors"], 0)
        self.assertEqual(mock_sync.call_count, 2)
        self.assertEqual(mock_sync.call_args_list[0].kwargs["trigger"], "scheduled")
        self.assertEqual(mock_sync.call_args_list[1].kwargs["providers"], ["aws"])
        self.assertEqual(store.read_orgs, ["org-1"])

    def test_run_due_schedules_iterates_per_org_under_rls_when_org_id_none(self):
        fixed_now = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)

        def handler(sql, params):
            if "FROM org" in sql:
                return _FakeResult(rows=[{"id": "org-a"}, {"id": "org-b"}])
            if "FROM integration_schedules" in sql:
                oid = params[0]
                if oid == "org-a":
                    return _FakeResult(rows=[{
                        "org_id": "org-a",
                        "provider_id": "github",
                        "cadence": "hourly",
                        "alert_on_failure": True,
                        "last_run_at": None,
                        "next_run_at": None,
                    }])
                return _FakeResult(rows=[{
                    "org_id": "org-b",
                    "provider_id": "aws",
                    "cadence": "daily",
                    "alert_on_failure": False,
                    "last_run_at": None,
                    "next_run_at": "2026-12-12T11:00:00Z",
                }])
            return _FakeResult()

        store = _FakeStore(read_handler=handler)
        fake_outcome = {
            "has_errors": False,
            "results": [{"check_module": "github_branch_protection", "status": "pass"}],
            "resources_synced": 1,
            "alerts_dispatched": 0,
        }
        with mock.patch.object(job_worker, "execute_provider_sync", return_value=fake_outcome) as mock_sync:
            summary = job_worker.run_due_schedules({}, store, org_id=None, now=fixed_now)

        self.assertEqual(summary["due"], 2)
        self.assertEqual(summary["executed"], 2)
        self.assertEqual(summary["errors"], 0)
        # Must list orgs under org_id=None, then query integration_schedules strictly per org under RLS.
        self.assertEqual(store.read_orgs, [None, "org-a", "org-b"])
        self.assertEqual(store.connections[0].calls[0][0], "SELECT id FROM org ORDER BY id")
        self.assertEqual(store.connections[1].calls[0][1], ("org-a", "2026-12-12T12:00:00Z"))
        self.assertEqual(store.connections[2].calls[0][1], ("org-b", "2026-12-12T12:00:00Z"))
        self.assertEqual(mock_sync.call_count, 2)
        self.assertEqual(mock_sync.call_args_list[0].args[2], "org-a")
        self.assertEqual(mock_sync.call_args_list[1].args[2], "org-b")

    def test_run_worker_loop_once_reclaims_drains_and_runs_schedules(self):
        store = _FakeStore()
        call_order = []

        def fake_reclaim(s, org_id=None):
            call_order.append(("reclaim", org_id))
            return {"requeued": 2, "failed": 1, "total": 3}

        def fake_list_orgs(s):
            call_order.append(("list_orgs", None))
            return ["org-a", "org-b"]

        jobs_remaining = {"org-a": 2, "org-b": 1}

        def fake_process_next(s, target_org, cfg, worker_id="w"):
            call_order.append(("process", target_org))
            if jobs_remaining[target_org] > 0:
                jobs_remaining[target_org] -= 1
                return {"id": "job-x", "status": "succeeded"}
            return None

        def fake_schedules(cfg, s, org_id=None):
            call_order.append(("schedules", org_id))
            return {"due": 1, "executed": 1, "errors": 0, "check_errors": 0, "runs": []}

        with mock.patch.object(job_queue, "reclaim_stale_jobs", side_effect=fake_reclaim), \
             mock.patch.object(job_queue, "list_orgs_with_queued_jobs", side_effect=fake_list_orgs), \
             mock.patch.object(job_worker, "process_next_job", side_effect=fake_process_next), \
             mock.patch.object(job_worker, "run_due_schedules", side_effect=fake_schedules):
            totals = job_worker.run_worker_loop({}, store, once=True, poll_interval=0.1, worker_id="test-w")

        self.assertEqual(totals["worker_id"], "test-w")
        self.assertEqual(totals["iterations"], 1)
        self.assertEqual(totals["reclaimed_requeued"], 2)
        self.assertEqual(totals["reclaimed_failed"], 1)
        self.assertEqual(totals["jobs_processed"], 3)
        self.assertEqual(totals["schedules_executed"], 1)
        self.assertEqual(totals["errors"], 0)
        self.assertEqual(call_order[0], ("reclaim", None))
        self.assertEqual(call_order[1], ("list_orgs", None))
        self.assertEqual(call_order[-1], ("schedules", None))

    def test_run_worker_loop_scoped_org_and_stop_event(self):
        store = _FakeStore()
        stop_event = threading.Event()

        def fake_schedules(cfg, s, org_id=None):
            stop_event.set()
            return {"due": 0, "executed": 0, "errors": 0, "check_errors": 0, "runs": []}

        with mock.patch.object(job_queue, "reclaim_stale_jobs", return_value={"requeued": 0, "failed": 0}), \
             mock.patch.object(job_queue, "list_orgs_with_queued_jobs") as mock_list, \
             mock.patch.object(job_worker, "process_next_job", return_value=None), \
             mock.patch.object(job_worker, "run_due_schedules", side_effect=fake_schedules):
            totals = job_worker.run_worker_loop(
                {}, store, once=False, poll_interval=10.0, org_id="org-only", stop_event=stop_event,
            )

        mock_list.assert_not_called()
        self.assertEqual(totals["iterations"], 1)
        self.assertEqual(totals["errors"], 0)


class IntegrationOpsWebhookAndProvidersTests(unittest.TestCase):
    def test_known_providers_derives_dynamically_from_registry(self):
        from src.integrations import registry

        self.assertEqual(integration_ops._known_providers(), frozenset(registry.PROVIDERS.keys()))
        self.assertFalse(hasattr(integration_ops, "_KNOWN_PROVIDER_IDS"))

        extended = dict(registry.PROVIDERS)
        extended["datadog"] = object()
        with mock.patch.dict(registry.PROVIDERS, extended, clear=True):
            self.assertIn("datadog", integration_ops._known_providers())
            self.assertEqual(integration_ops._validate_provider("DATADOG"), "datadog")

        reduced = {k: v for k, v in registry.PROVIDERS.items() if k != "slack"}
        with mock.patch.dict(registry.PROVIDERS, reduced, clear=True):
            self.assertNotIn("slack", integration_ops._known_providers())
            with self.assertRaises(Exception):
                integration_ops._validate_provider("slack")

    def _make_webhook_store(self, raw_secret: str, provider_id: str = "github"):
        secret_sha = integration_ops._sha256_hex(raw_secret)
        hook_row = {
            "id": "wh_test_1",
            "org_id": "org-1",
            "provider_id": provider_id,
            "secret_sha256": secret_sha,
            "active": True,
            "revoked_at": None,
        }

        def read_handler(sql, params):
            return _FakeResult(row=hook_row)

        def write_handler(sql, params):
            if "INSERT INTO webhook_deliveries" in sql:
                return _FakeResult(row={"id": 42})
            return _FakeResult()

        return _FakeStore(read_handler=read_handler, write_handler=write_handler)

    def test_ingest_webhook_enqueues_job_when_connector_configured(self):
        raw_secret = "vst_whsec_testsecret123456"
        raw_body = b'{"action":"edited","repository":{"full_name":"acme/app"}}'
        signature = integration_ops.sign_webhook_payload(raw_secret, raw_body)
        store = self._make_webhook_store(raw_secret, provider_id="github")

        with mock.patch("src.integrations.registry.provider_configured", return_value=True) as mock_cfg, \
             mock.patch.object(job_queue, "enqueue_job", return_value={"id": "job_wh_99"}) as mock_enqueue:
            result = integration_ops.ingest_webhook(
                store,
                "wh_test_1",
                "branch_protection_rule",
                {"action": "edited"},
                signature_header=signature,
                raw_body=raw_body,
            )

        self.assertTrue(result["accepted"])
        self.assertEqual(result["delivery_id"], 42)
        self.assertEqual(result["provider_id"], "github")
        self.assertEqual(result["job_id"], "job_wh_99")
        mock_cfg.assert_called_once()
        mock_enqueue.assert_called_once()
        enq_args = mock_enqueue.call_args.args
        self.assertEqual(enq_args[2], "org-1")
        self.assertEqual(enq_args[3], "tests.run")
        self.assertEqual(enq_args[4]["providers"], ["github"])
        self.assertEqual(enq_args[4]["trigger"], "webhook")
        self.assertEqual(enq_args[4]["mode"], "live")
        self.assertEqual(enq_args[4]["delivery_id"], 42)
        self.assertEqual(enq_args[4]["webhook_id"], "wh_test_1")

    def test_ingest_webhook_skips_job_when_connector_not_configured(self):
        raw_secret = "vst_whsec_testsecret123456"
        raw_body = b'{"event":"ping"}'
        signature = integration_ops.sign_webhook_payload(raw_secret, raw_body)
        store = self._make_webhook_store(raw_secret, provider_id="github")

        with mock.patch("src.integrations.registry.provider_configured", return_value=False), \
             mock.patch.object(job_queue, "enqueue_job") as mock_enqueue:
            result = integration_ops.ingest_webhook(
                store,
                "wh_test_1",
                "ping",
                {"event": "ping"},
                signature_header=signature,
                raw_body=raw_body,
            )

        self.assertTrue(result["accepted"])
        self.assertIsNone(result["job_id"])
        mock_enqueue.assert_not_called()

    def test_ingest_webhook_enqueue_failure_stays_non_breaking(self):
        raw_secret = "vst_whsec_testsecret123456"
        raw_body = b'{"event":"push"}'
        signature = integration_ops.sign_webhook_payload(raw_secret, raw_body)
        store = self._make_webhook_store(raw_secret, provider_id="github")

        with mock.patch("src.integrations.registry.provider_configured", return_value=True), \
             mock.patch.object(job_queue, "enqueue_job", side_effect=RuntimeError("db hiccup")):
            result = integration_ops.ingest_webhook(
                store,
                "wh_test_1",
                "push",
                {"event": "push"},
                signature_header=signature,
                raw_body=raw_body,
            )

        self.assertTrue(result["accepted"])
        self.assertEqual(result["delivery_id"], 42)
        self.assertIsNone(result["job_id"])

    def test_ingest_webhook_rejects_bad_signature_without_enqueueing(self):
        store = self._make_webhook_store("vst_whsec_real", provider_id="github")
        with mock.patch.object(job_queue, "enqueue_job") as mock_enqueue:
            with self.assertRaises(AuthenticationError):
                integration_ops.ingest_webhook(
                    store,
                    "wh_test_1",
                    "push",
                    {},
                    signature_header="sha256=" + ("0" * 64),
                    raw_body=b"{}",
                )
        mock_enqueue.assert_not_called()


class ConnectorsV2RoutesTests(unittest.TestCase):
    def _build_router(self):
        router = Router()
        connectors_v2.register(router)
        return router

    def test_catalog_uses_provider_configured_and_hides_secret_hint_for_non_admins(self):
        router = self._build_router()
        handler, params = router.resolve("GET", "/api/v1/connectors/catalog")
        self.assertIsNotNone(handler)

        employee = Actor("u-emp", "Emp", "employee", org_id="org-1", permissions=frozenset({"integrations:read"}))
        store = _FakeStore()
        req = Request(
            method="GET",
            path="/api/v1/connectors/catalog",
            params=params,
            query={},
            body=None,
            actor=employee,
            store=store,
            context={"config": {"storage": {}}},
        )

        # Even if status_row has secret_set=True and config={}, provider_configured decides!
        fake_status = [{
            "provider_id": "github",
            "config": {"org": "acme"},
            "secret_set": True,
            "secret_hint": None,
            "key_version": 1,
        }]
        with mock.patch("src.appstore.connectors.get_status", return_value=fake_status) as mock_status, \
             mock.patch("src.appstore.evidence.latest_real_run_by_module", return_value={}), \
             mock.patch("src.integrations.registry.provider_configured", side_effect=lambda pid, *a, **kw: pid == "github") as mock_cfg:
            status_code, payload = handler(req)

        self.assertEqual(status_code, 200)
        # Non-admin must pass passphrase=None to connectors.get_status so secret_hint stays hidden.
        self.assertIsNone(mock_status.call_args.args[3])
        self.assertGreaterEqual(mock_cfg.call_count, 1)
        by_id = {item["provider_id"]: item for item in payload["connectors"]}
        self.assertTrue(by_id["github"]["configured"])
        self.assertEqual(by_id["github"]["state"], "configured")
        self.assertFalse(by_id["aws"]["configured"])
        self.assertEqual(by_id["aws"]["state"], "registered")

    def test_sync_connector_uses_execute_provider_sync_and_exposes_ops_counts(self):
        router = self._build_router()
        handler, params = router.resolve("POST", "/api/v1/connectors/github/sync")
        self.assertIsNotNone(handler)

        admin = Actor(
            "u-adm", "Admin", "admin", org_id="org-1",
            permissions=frozenset({"connectors:manage", "integrations:read"}),
        )
        store = _FakeStore()
        req = Request(
            method="POST",
            path="/api/v1/connectors/github/sync",
            params=params,
            query={},
            body={"mode": "live"},
            actor=admin,
            store=store,
            context={"config": {"storage": {}}},
        )

        fake_sync_outcome = {
            "run": {"id": 5, "run_key": "run-5"},
            "has_errors": False,
            "resources_synced": 6,
            "schedules_updated": 1,
            "alerts_dispatched": 1,
            "results": [
                {"check_module": "github_branch_protection", "status": "fail"},
                {"check_module": "github_org_two_factor", "status": "pass"},
            ],
        }
        with mock.patch.object(job_worker, "execute_provider_sync", return_value=fake_sync_outcome) as mock_sync, \
             mock.patch("src.appstore.connectors.record_sync_time") as mock_record:
            status_code, payload = handler(req)

        self.assertEqual(status_code, 200)
        mock_sync.assert_called_once_with(
            {"storage": {}},
            store,
            "org-1",
            providers=["github"],
            trigger="manual",
            demo=False,
            actor=admin,
        )
        mock_record.assert_called_once_with(store, admin, "org-1", "github")
        self.assertEqual(payload["provider"], "github")
        self.assertEqual(payload["resources_synced"], 6)
        self.assertEqual(payload["schedules_updated"], 1)
        self.assertEqual(payload["alerts_dispatched"], 1)
        self.assertEqual(payload["counts"], {"pass": 1, "fail": 1, "check_failed": 0})

    def test_sync_connector_demo_mode_skips_record_sync_time_and_blocks_in_production(self):
        router = self._build_router()
        handler, params = router.resolve("POST", "/api/v1/connectors/github/sync")
        admin = Actor(
            "u-adm", "Admin", "admin", org_id="org-1",
            permissions=frozenset({"connectors:manage", "integrations:read"}),
        )
        store = _FakeStore()
        req = Request(
            method="POST",
            path="/api/v1/connectors/github/sync",
            params=params,
            query={},
            body={"mode": "demo"},
            actor=admin,
            store=store,
            context={"config": {"storage": {}}},
        )

        fake_demo_outcome = {
            "run": {"id": 6, "run_key": "run-6"},
            "has_errors": False,
            "resources_synced": 0,
            "schedules_updated": 0,
            "alerts_dispatched": 0,
            "results": [{"check_module": "github_branch_protection", "status": "pass"}],
        }
        with mock.patch.object(job_worker, "execute_provider_sync", return_value=fake_demo_outcome) as mock_sync, \
             mock.patch("src.appstore.connectors.record_sync_time") as mock_record:
            status_code, payload = handler(req)

        self.assertEqual(status_code, 200)
        self.assertTrue(payload["is_demo"])
        mock_sync.assert_called_once_with(
            {"storage": {}},
            store,
            "org-1",
            providers=["github"],
            trigger="demo",
            demo=True,
            actor=admin,
        )
        mock_record.assert_not_called()

        with mock.patch("src.config.is_production", return_value=True):
            with self.assertRaises(PermissionError_):
                handler(req)


class CliSubcommandsTests(unittest.TestCase):
    def test_run_worker_once_invokes_worker_loop(self):
        fake_store = _FakeStore()
        stdout = io.StringIO()
        summary = {
            "worker_id": "worker-1",
            "iterations": 1,
            "reclaimed_requeued": 0,
            "reclaimed_failed": 0,
            "jobs_processed": 2,
            "schedules_executed": 1,
            "errors": 0,
        }
        with mock.patch.object(appstore_cli, "load_config", return_value={"storage": {}}), \
             mock.patch.object(appstore_cli, "build_store", return_value=fake_store), \
             mock.patch.object(job_worker, "run_worker_loop", return_value=summary) as mock_loop, \
             contextlib.redirect_stdout(stdout):
            exit_code = appstore_cli.main(["run-worker", "--once", "--interval", "2.5", "--org", "org-7"])

        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["jobs_processed"], 2)
        kwargs = mock_loop.call_args.kwargs
        self.assertTrue(kwargs["once"])
        self.assertEqual(kwargs["poll_interval"], 2.5)
        self.assertEqual(kwargs["org_id"], "org-7")
        self.assertIsNotNone(kwargs["stop_event"])

    def test_run_worker_returns_nonzero_on_errors_and_rejects_bad_interval(self):
        fake_store = _FakeStore()
        with mock.patch.object(appstore_cli, "load_config", return_value={"storage": {}}), \
             mock.patch.object(appstore_cli, "build_store", return_value=fake_store), \
             mock.patch.object(job_worker, "run_worker_loop", return_value={"errors": 2}), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(appstore_cli.main(["run-worker", "--once"]), 1)

        with mock.patch.object(appstore_cli, "load_config", return_value={"storage": {}}), \
             mock.patch.object(appstore_cli, "build_store", return_value=fake_store), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(appstore_cli.main(["run-worker", "--interval", "0"]), 2)

    def test_mcp_stdio_forwards_flags_without_building_owner_store(self):
        with mock.patch.object(appstore_cli, "build_store") as mock_build, \
             mock.patch("src.mcp_server.stdio.main", return_value=0) as mock_stdio:
            code = appstore_cli.main([
                "mcp-stdio",
                "--config", "/tmp/vestra.yaml",
                "--org", "org-1",
                "--scope", "read_only",
                "--token-env", "VESTRA_MCP_TOKEN",
            ])

        self.assertEqual(code, 0)
        mock_build.assert_not_called()
        mock_stdio.assert_called_once_with([
            "--config", "/tmp/vestra.yaml",
            "--org", "org-1",
            "--scope", "read_only",
            "--token-env", "VESTRA_MCP_TOKEN",
        ])

    def test_run_daily_runs_due_schedules_per_org_isolated(self):
        orgs = [{"id": "org-a", "name": "Alpha"}, {"id": "org-b", "name": "Beta"}]
        store = _FakeStore(read_handler=lambda sql, params: _FakeResult(rows=orgs))
        stdout = io.StringIO()

        def fake_schedules(cfg, s, org_id=None):
            if org_id == "org-a":
                return {"due": 2, "executed": 2, "errors": 0, "check_errors": 0, "runs": []}
            raise RuntimeError("schedule boom")

        with mock.patch.object(appstore_cli, "_collect_daily", return_value="manual"), \
             mock.patch.object(job_worker, "run_due_schedules", side_effect=fake_schedules) as mock_sched, \
             mock.patch("src.appstore.readiness_history.record", return_value=[{"framework": "pci_dss"}]), \
             mock.patch("src.appstore.notifications.send_digests", return_value={
                 "recipients": 0, "sent": 0, "failed": 0, "delivery": "dry-run",
             }), \
             mock.patch.object(appstore_cli, "_purge_org", return_value={"sessions": 0, "reset_tokens": 0}), \
             mock.patch.object(appstore_cli, "_purge_sso_states", return_value=0), \
             contextlib.redirect_stdout(stdout):
            code = appstore_cli._run_daily(store, {}, "https://vestra.example")

        self.assertEqual(code, 1)
        self.assertEqual(mock_sched.call_count, 2)
        lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertIn("schedules=ok(due=2,ran=2)", lines[0])
        self.assertIn("schedules=FAILED(RuntimeError)", lines[1])
        self.assertIn("readiness=ok(1 frameworks)", lines[1])

    def test_cli_branding_and_zero_em_dashes_across_owned_files(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                appstore_cli.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        help_text = stdout.getvalue()
        self.assertIn(PRODUCT_NAME, help_text)
        self.assertNotIn("NullExpert", help_text)

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        owned_files = [
            "src/jobs/queue.py",
            "src/jobs/worker.py",
            "src/appstore/integration_ops.py",
            "src/api/features/connectors_v2.py",
            "src/appstore/cli.py",
            "src/integrations/cache.py",
        ]
        for rel in owned_files:
            content = (repo_root / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, "Em dash found in %s" % rel)
            self.assertNotIn("NullExpert", content, "User-facing NullExpert brand found in %s" % rel)


class ProviderInventoryCacheApiTests(unittest.TestCase):
    def test_keyword_provider_api_has_and_scoped_view(self):
        cache = ProviderInventoryCache()
        calls = []

        def load_users():
            calls.append("users")
            return [{"id": "u1"}]

        self.assertFalse(cache.has("entra", "/users"))
        first = cache.get_or_fetch(provider="entra", key="/users", loader=load_users)
        second = cache.get_or_fetch(provider="entra", key="/users", loader=load_users)
        self.assertIs(first, second)
        self.assertEqual(len(calls), 1)
        self.assertTrue(cache.has("entra", "/users"))

        scoped = cache.for_provider("entra")
        self.assertIsInstance(scoped, ScopedProviderCache)
        self.assertEqual(scoped.provider, "entra")
        self.assertTrue(scoped.has("/users"))
        self.assertIs(scoped.get_or_fetch("/users", load_users), first)

        stats = cache.stats()
        self.assertEqual(stats["hits"], 2)
        self.assertEqual(stats["misses"], 1)
        self.assertEqual(stats["providers"], ["entra"])
        self.assertEqual(stats["namespaces"], ["entra"])

        self.assertEqual(scoped.invalidate("/users"), 1)
        self.assertFalse(cache.has("entra", "/users"))

    def test_single_flight_concurrency_and_error_not_cached(self):
        cache = ProviderInventoryCache()
        started = threading.Event()
        release = threading.Event()
        load_count = 0
        lock = threading.Lock()

        def slow_loader():
            nonlocal load_count
            with lock:
                load_count += 1
            started.set()
            release.wait(timeout=2.0)
            return {"zones": 3}

        results = []
        threads = [
            threading.Thread(
                target=lambda: results.append(cache.get_or_fetch("cloudflare", "/zones", slow_loader))
            )
            for _ in range(5)
        ]
        for t in threads:
            t.start()
        self.assertTrue(started.wait(timeout=2.0))
        time.sleep(0.02)
        release.set()
        for t in threads:
            t.join(timeout=2.0)

        self.assertEqual(load_count, 1)
        self.assertEqual(len(results), 5)
        for item in results:
            self.assertIs(item, results[0])

        # Failed loader must not be cached.
        attempts = 0

        def flaky():
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("rate limited")
            return "recovered"

        with self.assertRaises(RuntimeError):
            cache.get_or_fetch("github", "/repos", flaky)
        self.assertFalse(cache.has("github", "/repos"))
        self.assertEqual(cache.get_or_fetch("github", "/repos", flaky), "recovered")
        self.assertEqual(attempts, 2)


if __name__ == "__main__":
    unittest.main()
