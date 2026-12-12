"""Connector SDK routes: setup catalog, read-only connection probe, and per-provider sync.

Handlers stay thin and preserve the truth boundary:
- Demo runs (`trigger = 'demo'`) never count as proof or verified connector state.
- Connection probes never write to `evidence_snapshots`.
- Secret values never leave the server in any response.
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/connectors/catalog"): "integrations:read",
    ("POST", "/api/v1/connectors/{provider}/test"): "connectors:manage",
    ("POST", "/api/v1/connectors/{provider}/sync"): "connectors:manage",
}

HISTORY_RESOURCE: Dict[str, str] = {}
PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = ()
AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()


def register(router: Any) -> None:
    """Adds connector SDK routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src import config as config_mod
    from src.appstore import connectors as connectors_api
    from src.appstore import evidence as evidence_api
    from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
    from src.integrations import registry as integrations_registry
    from src.integrations.sdk import list_connector_setup_schemas, test_provider_connection
    from src.jobs import worker as job_worker
    from src.runner import registered_modules

    def _require_provider(request: Any) -> str:
        provider_id = request.param("provider")
        if provider_id not in integrations_registry.PROVIDERS:
            raise NotFoundError("Unknown connector provider '%s'" % provider_id)
        return provider_id

    def get_catalog(request: Any) -> Tuple[int, Any]:
        config = request.context.get("config") or {}
        config_passphrase = config_mod.resolve_connector_passphrase(config)
        status_passphrase = config_passphrase if request.actor.can("connectors:manage") else None
        status_rows = connectors_api.get_status(request.store, request.actor, request.actor.org_id, status_passphrase)
        status_by_id = {row["provider_id"]: row for row in status_rows}
        latest_by_module = evidence_api.latest_real_run_by_module(request.store, request.actor.org_id)
        registered = set(registered_modules())

        items = []
        for schema in list_connector_setup_schemas():
            pid = schema["provider_id"]
            status_row = status_by_id.get(pid, {})
            stored_config = dict(status_row.get("config") or {})
            modules = list(schema.get("check_modules") or [])
            live_modules = [module for module in modules if module in registered]
            secret_set = bool(status_row.get("secret_set", False))
            configured = bool(live_modules) and integrations_registry.provider_configured(
                pid,
                config,
                org_id=request.actor.org_id,
                store=request.store,
                passphrase=config_passphrase,
            )

            evidence_rows = [latest_by_module[module] for module in live_modules if module in latest_by_module]
            passing_checks = sum(1 for row in evidence_rows if row.get("status") == "pass")
            failing_checks = sum(1 for row in evidence_rows if row.get("status") == "fail")
            errored_checks = sum(1 for row in evidence_rows if row.get("status") == "check_failed")
            last_real_check_at = max(
                (str(row.get("checked_at") or "") for row in evidence_rows),
                default="",
            ) or None

            if not live_modules:
                state = "declared_only"
            elif errored_checks > 0:
                state = "check_failed"
            elif evidence_rows:
                state = "verified"
            elif configured:
                state = "configured"
            else:
                state = "registered"

            items.append({
                **schema,
                "configured": configured,
                "state": state,
                "config": stored_config,
                "secret_set": secret_set,
                "secret_hint": status_row.get("secret_hint"),
                "last_tested_at": status_row.get("last_tested_at"),
                "last_test_ok": status_row.get("last_test_ok"),
                "last_test_error": status_row.get("last_test_error"),
                "last_sync_at": status_row.get("last_sync_at"),
                "key_version": int(status_row.get("key_version", 1)),
                "check_counts": {
                    "total": len(live_modules),
                    "monitored": len(evidence_rows),
                    "passing": passing_checks,
                    "failing": failing_checks,
                    "errored": errored_checks,
                },
                "last_real_check_at": last_real_check_at,
            })

        return 200, {
            "connectors": items,
            "total_live_providers": len(items),
            "total_registered_checks": sum(len(item["check_modules"]) for item in items),
        }

    def test_connector(request: Any) -> Tuple[int, Any]:
        provider_id = _require_provider(request)
        body = request.body or {}
        has_config_override = "config" in body and body["config"] is not None
        has_secret_override = "secret" in body and body["secret"] is not None

        if has_config_override and not isinstance(body["config"], dict):
            raise ValidationError("'config' must be a JSON object", detail={"field": "config"})
        if has_secret_override and not isinstance(body["secret"], str):
            raise ValidationError("'secret' must be a string", detail={"field": "secret"})

        config = request.context.get("config") or {}
        passphrase = config_mod.resolve_connector_passphrase(config)
        stored = connectors_api.get_credentials_for_check(
            request.store, request.actor.org_id, provider_id, passphrase or ""
        )
        stored_config = {k: v for k, v in (stored or {}).items() if k != "_secret_value"}
        stored_secret = (stored or {}).get("_secret_value")

        using_saved = not has_config_override and not has_secret_override
        probe_config = dict(body["config"]) if has_config_override else stored_config
        probe_secret = body["secret"] if has_secret_override else stored_secret

        result = test_provider_connection(provider_id, probe_config, probe_secret)
        if using_saved and stored is not None:
            connectors_api.record_test_result(
                request.store,
                request.actor,
                request.actor.org_id,
                provider_id,
                bool(result["ok"]),
                error_message=result.get("error"),
            )
        return 200, {
            "test": result,
            "tested_saved_credentials": using_saved,
        }

    def sync_connector(request: Any) -> Tuple[int, Any]:
        provider_id = _require_provider(request)
        body = request.body or {}
        raw_mode = body.get("mode", "live")
        if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("live", "demo"):
            raise ValidationError("'mode' must be 'live' or 'demo'", detail={"field": "mode"})
        mode = raw_mode.strip().lower()
        config = request.context.get("config") or {}
        demo_mode = mode == "demo"
        if demo_mode and config_mod.is_production(config):
            raise PermissionError_("Demo check runs are disabled in production")

        outcome = job_worker.execute_provider_sync(
            config,
            request.store,
            request.actor.org_id,
            providers=[provider_id],
            trigger="demo" if demo_mode else "manual",
            demo=demo_mode,
            actor=request.actor,
        )
        if not demo_mode:
            connectors_api.record_sync_time(request.store, request.actor, request.actor.org_id, provider_id)

        results = outcome.get("results") or []
        return 200, {
            "provider": provider_id,
            "mode": mode,
            "is_demo": demo_mode,
            "run": outcome.get("run"),
            "has_errors": bool(outcome.get("has_errors")),
            "snapshots_recorded": len(results),
            "check_modules": sorted({str(row.get("check_module")) for row in results if row.get("check_module")}),
            "counts": {
                "pass": sum(1 for row in results if row.get("status") == "pass"),
                "fail": sum(1 for row in results if row.get("status") == "fail"),
                "check_failed": sum(1 for row in results if row.get("status") == "check_failed"),
            },
            "resources_synced": int(outcome.get("resources_synced", 0)),
            "schedules_updated": int(outcome.get("schedules_updated", 0)),
            "alerts_dispatched": int(outcome.get("alerts_dispatched", 0)),
            "results": results,
        }

    router.add("GET", "/api/v1/connectors/catalog", get_catalog)
    router.add("POST", "/api/v1/connectors/{provider}/test", test_connector)
    router.add("POST", "/api/v1/connectors/{provider}/sync", sync_connector)
