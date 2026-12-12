"""Unified Continuous Tests Engine and Background Jobs API routes.

Handlers stay thin and delegate to `src.tests_engine.registry` and `src.jobs`.
Do not import `src.api.routes` at module top level; import helpers inside
`register(router)` so `src.api.route_permissions` can load this module cleanly.
"""

from typing import Any, Dict, List, Optional, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/tests"): "evidence:read",
    ("GET", "/api/v1/tests/{test_id}"): "evidence:read",
    ("POST", "/api/v1/tests/run"): "evidence:write",
    ("POST", "/api/v1/tests/{test_id}/exceptions"): "evidence:write",
    ("POST", "/api/v1/tests/exceptions/{exception_id}/revoke"): "evidence:write",
    ("GET", "/api/v1/jobs"): "evidence:read",
    ("GET", "/api/v1/jobs/{job_id}"): "evidence:read",
}

HISTORY_RESOURCE: Dict[str, str] = {
    "entity_exception": "evidence",
    "background_job": "evidence",
}

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = ()
AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()


def register(router: Any) -> None:
    """Register all 7 Unified Tests Engine and Jobs routes on the router."""
    from src.api.routes import _boolean, _string_list
    from src.appstore.errors import PermissionError_, ValidationError
    from src.config import is_production
    from src.integrations.registry import PROVIDERS
    from src.jobs import queue as job_queue
    from src.jobs import worker as job_worker
    from src.tests_engine import registry as tests_registry

    def _config(request: Any) -> Dict[str, Any]:
        return request.context.get("config") or {}

    def _org(request: Any) -> str:
        return request.actor.org_id

    def list_tests(request: Any) -> Tuple[int, Any]:
        tests = tests_registry.list_unified_tests(
            request.store,
            request.actor,
            _org(request),
            _config(request),
            kind=request.q("kind"),
            status=request.q("status"),
            provider=request.q("provider"),
            framework=request.q("framework"),
        )
        return 200, {
            "tests": tests,
            "summary": tests_registry.summarize_unified_tests(tests),
        }

    def get_test(request: Any) -> Tuple[int, Any]:
        detail = tests_registry.get_unified_test(
            request.store,
            request.actor,
            _org(request),
            _config(request),
            request.param("test_id"),
        )
        return 200, {"test": detail}

    def run_tests(request: Any) -> Tuple[int, Any]:
        config = _config(request)
        mode = request.body.get("mode", "live")
        if not isinstance(mode, str) or mode not in ("live", "demo"):
            raise ValidationError("'mode' must be 'live' or 'demo'", detail={"field": "mode"})
        if mode == "demo" and is_production(config):
            raise PermissionError_(
                "Demo check runs are disabled in production. Run the connectors for real instead."
            )

        providers: Optional[List[str]] = None
        if "providers" in request.body and request.body["providers"] is not None:
            providers = _string_list(request.body["providers"], "providers")
            unknown = [p for p in providers if p not in PROVIDERS]
            if unknown:
                raise ValidationError(
                    "Unknown provider(s): %s" % ", ".join(sorted(unknown)),
                    detail={"field": "providers"},
                )

        test_ids: Optional[List[str]] = None
        if "test_ids" in request.body and request.body["test_ids"] is not None:
            test_ids = _string_list(request.body["test_ids"], "test_ids")

        sync = False
        if "sync" in request.body and request.body["sync"] is not None:
            sync = _boolean(request.body["sync"], "sync")

        payload: Dict[str, Any] = {"mode": mode}
        if providers is not None:
            payload["providers"] = providers
        if test_ids is not None:
            payload["test_ids"] = test_ids

        job = job_queue.enqueue_job(request.store, request.actor, _org(request), "tests.run", payload)
        if sync:
            job = job_worker.execute_job_inline(request.store, request.actor, _org(request), job["id"], config)
        else:
            job_worker.spawn_job_thread(request.store, request.actor, _org(request), job["id"], config)
        return 202, {"job": job}

    def create_test_exception(request: Any) -> Tuple[int, Any]:
        resource_key = request.require("resource_key")
        resource_label = request.body.get("resource_label") or resource_key
        reason = request.require("reason")
        expires_at = request.require("expires_at")
        exc = tests_registry.create_exception(
            request.store,
            request.actor,
            _org(request),
            request.param("test_id"),
            resource_key,
            resource_label,
            reason,
            expires_at,
        )
        return 201, {"exception": exc}

    def revoke_test_exception(request: Any) -> Tuple[int, Any]:
        exc = tests_registry.revoke_exception(
            request.store,
            request.actor,
            _org(request),
            request.param("exception_id"),
        )
        return 200, {"exception": exc}

    def list_jobs(request: Any) -> Tuple[int, Any]:
        raw_limit = request.q("limit")
        if raw_limit is None:
            limit = 30
        elif raw_limit.isdigit() and int(raw_limit) >= 1:
            limit = int(raw_limit)
        else:
            raise ValidationError("'limit' must be a positive integer", detail={"field": "limit"})
        jobs = job_queue.list_jobs(
            request.store,
            _org(request),
            limit=limit,
            kind=request.q("kind"),
            status=request.q("status"),
        )
        return 200, {"jobs": jobs}

    def get_job(request: Any) -> Tuple[int, Any]:
        job = job_queue.get_job(request.store, _org(request), request.param("job_id"))
        return 200, {"job": job}

    # Register static paths before parameterized paths.
    router.add("GET", "/api/v1/tests", list_tests)
    router.add("POST", "/api/v1/tests/run", run_tests)
    router.add("POST", "/api/v1/tests/exceptions/{exception_id}/revoke", revoke_test_exception)
    router.add("GET", "/api/v1/tests/{test_id}", get_test)
    router.add("POST", "/api/v1/tests/{test_id}/exceptions", create_test_exception)
    router.add("GET", "/api/v1/jobs", list_jobs)
    router.add("GET", "/api/v1/jobs/{job_id}", get_job)
