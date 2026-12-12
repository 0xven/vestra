"""Vestra MCP tool, resource, resource template, and prompt definitions and handlers.

Every handler is strictly org-scoped, enforces both token scope and actor
permissions, audits tool invocations, resource reads, and prompt fetches
without recording secrets or raw values, and preserves the truth boundary
(demo check runs and sample records never count as verified audit evidence).
"""

import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from src.appstore import answers as answers_api
from src.appstore import audit_package as audit_package_api
from src.appstore import audits as audits_api
from src.appstore import common_controls as common_controls_api
from src.appstore import connectors as connectors_api
from src.appstore import controls as controls_api
from src.appstore import documents as documents_api
from src.appstore import evidence as evidence_api
from src.appstore import monitors as monitor_api
from src.appstore import onboarding as onboarding_api
from src.appstore import people as people_api
from src.appstore import policies as policies_api
from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from src.config import is_production, resolve_connector_passphrase
from src.integrations.providers import mcp as mcp_provider
from src.integrations.registry import PROVIDERS
from src.integrations.sdk import (
    get_connector_setup_schema,
    list_connector_setup_schemas,
    test_provider_connection,
)
from src.runner import registered_modules, run_checks
from src.tests_engine import registry as tests_registry

MAX_CONTROLS_LIMIT = 100
MAX_FAILING_LIMIT = 100
MAX_RESOURCES_LIMIT = 100
MAX_SEARCH_LIMIT = 50
MAX_ENTITIES_DETAIL = 100
MAX_ENTITIES_LIST = 10
MAX_MCP_EXCEPTION_DAYS = 90

_LEGACY_BRAND_RE = re.compile(r"\bNullExpert\b")
_FORBIDDEN_SECRET_ARG_KEYS = frozenset({
    "secret",
    "secret_value",
    "api_token",
    "token",
    "password",
    "client_secret",
    "access_token",
    "bot_token",
    "secret_access_key",
    "credentials",
    "config",
})
_METADATA_SECRET_HINTS = ("secret", "token", "password", "authorization", "api_key", "apikey", "private_key")

_CONNECTOR_URI_RE = re.compile(r"^vestra://connectors/([^/?#]+)$")
_TEST_URI_RE = re.compile(r"^vestra://tests/([^/?#]+)$")
_FRAMEWORK_URI_RE = re.compile(r"^vestra://frameworks/([^/?#]+)$")
_COMMON_CONTROL_URI_RE = re.compile(r"^vestra://common-controls/([^/?#]+)$")


def _brand_text(text: Any) -> str:
    return _LEGACY_BRAND_RE.sub("Vestra", str(text or ""))


def _brand_list(items: Any) -> List[str]:
    if not isinstance(items, list):
        return []
    return [_brand_text(item) for item in items]


def _bound_int(value: Any, field: str, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("'%s' must be an integer" % field, detail={"field": field})
    if value < minimum or value > maximum:
        raise ValidationError(
            "'%s' must be between %d and %d" % (field, minimum, maximum),
            detail={"field": field},
        )
    return value


def _optional_str(value: Any, field: str, max_len: int = 200) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError("'%s' must be a string" % field, detail={"field": field})
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > max_len:
        raise ValidationError("'%s' exceeds %d characters" % (field, max_len), detail={"field": field})
    return cleaned


def _optional_bool(value: Any, field: str, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValidationError("'%s' must be a boolean" % field, detail={"field": field})
    return value


def _parse_utc_iso(stamp: str) -> Optional[datetime]:
    text = str(stamp or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _sanitize_metadata(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    safe: Dict[str, Any] = {}
    for key, value in raw.items():
        lowered = str(key).lower()
        if any(hint in lowered for hint in _METADATA_SECRET_HINTS):
            continue
        safe[str(key)] = value
    return safe


def _match_framework_id(framework_id: str, filter_value: str) -> bool:
    if framework_id == filter_value:
        return True
    short = framework_id.split("::", 1)[0]
    target = filter_value.split("::", 1)[0]
    return short == target


def _resolve_org_framework_id(
    store: AppStore,
    org_id: str,
    framework_filter: Optional[str],
) -> Optional[str]:
    if not framework_filter:
        return None
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT id FROM frameworks WHERE org_id = %s ORDER BY id",
            (org_id,),
        ).fetchall()
    for row in rows:
        fw_id = str(row["id"])
        if fw_id == framework_filter:
            return fw_id
    for row in rows:
        fw_id = str(row["id"])
        if _match_framework_id(fw_id, framework_filter):
            return fw_id
    return framework_filter


# ----------------------------------------------------------------- tool handlers


def _tool_list_frameworks_readiness(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("frameworks:read")
    actor.require("controls:read")
    framework_filter = _optional_str(args.get("framework_id"), "framework_id")

    monitoring = evidence_api.monitoring_view(store, org_id)
    registered = registered_modules()
    summaries = controls_api.framework_summary(
        store, actor, org_id, monitoring=monitoring, registered=registered
    )
    if framework_filter:
        summaries = [item for item in summaries if _match_framework_id(str(item["id"]), framework_filter)]

    frameworks_out = [
        {
            "id": str(item["id"]),
            "name": str(item.get("name") or ""),
            "version": str(item.get("version") or ""),
            "status": str(item.get("status") or ""),
            "owner_name": item.get("owner_name"),
            "readiness_percent": int(item.get("readiness_percent", 0)),
            "control_total": int(item.get("control_total", 0)),
            "control_applicable": int(item.get("control_applicable", 0)),
            "control_ready": int(item.get("control_ready", 0)),
            "control_excluded": int(item.get("control_excluded", 0)),
            "monitored_controls": int(item.get("monitored_controls", 0)),
            "failing_controls": int(item.get("failing_controls", 0)),
            "unowned_controls": int(item.get("unowned_controls", 0)),
        }
        for item in summaries
    ]

    total_snapshots = evidence_api.evidence_count(store, org_id)
    demo_snapshots = evidence_api.demo_evidence_count(store, org_id)
    return {
        "frameworks": frameworks_out,
        "total": len(frameworks_out),
        "evidence_counts": {
            "real_snapshots": max(0, total_snapshots - demo_snapshots),
            "demo_snapshots": demo_snapshots,
        },
        "truth_note": (
            "Readiness counts only real non-demo check runs, current non-sample documents, "
            "approved or published non-sample policies, and real-data monitors."
        ),
    }


def _tool_list_failing_tests(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    actor.require("evidence:read")
    framework = _optional_str(args.get("framework"), "framework")
    provider = _optional_str(args.get("provider"), "provider")
    kind = _optional_str(args.get("kind"), "kind")
    include_stale = _optional_bool(args.get("include_stale"), "include_stale", default=False)
    limit = _bound_int(args.get("limit"), "limit", default=50, minimum=1, maximum=MAX_FAILING_LIMIT)

    all_tests = tests_registry.list_unified_tests(
        store,
        actor,
        org_id,
        config,
        kind=kind,
        provider=provider,
        framework=framework,
    )
    target_statuses = {"failing", "check_failed"}
    if include_stale:
        target_statuses.add("stale")

    failing = [item for item in all_tests if item.get("status") in target_statuses]
    capped = failing[:limit]
    formatted = [
        {
            "id": str(item["id"]),
            "kind": str(item["kind"]),
            "title": _brand_text(item.get("title")),
            "category": str(item.get("category") or ""),
            "provider": "vestra" if item.get("provider") == "nullexpert" else str(item.get("provider") or ""),
            "status": str(item.get("status") or ""),
            "is_demo_only": bool(item.get("is_demo_only")),
            "sample_based": bool(item.get("sample_based")),
            "counts_as_proof": bool(item.get("counts_as_proof")),
            "controls": list(item.get("controls") or []),
            "last_run_at": item.get("last_run_at"),
            "failing_count": int(item.get("failing_count", 0)),
            "total_count": int(item.get("total_count", 0)),
            "summary": _brand_text(item.get("summary")),
            "remediation_steps": _brand_list(item.get("remediation_steps")),
            "entities": list(item.get("entities") or [])[:MAX_ENTITIES_LIST],
        }
        for item in capped
    ]
    return {
        "tests": formatted,
        "total": len(failing),
        "returned": len(formatted),
        "summary": tests_registry.summarize_unified_tests(all_tests),
    }


def _tool_get_test_remediation(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    actor.require("evidence:read")
    test_id = _optional_str(args.get("test_id"), "test_id", max_len=120)
    if not test_id:
        raise ValidationError("'test_id' is required", detail={"field": "test_id"})

    detail = tests_registry.get_unified_test(store, actor, org_id, config, test_id)
    all_entities = list(detail.get("entities") or [])
    failing_entities = [
        entity for entity in all_entities
        if str(entity.get("status") or "") in {"fail", "failing", "non_compliant", "error", "check_failed"}
    ]
    return {
        "id": str(detail["id"]),
        "kind": str(detail["kind"]),
        "title": _brand_text(detail.get("title")),
        "description": _brand_text(detail.get("description")),
        "category": str(detail.get("category") or ""),
        "provider": "vestra" if detail.get("provider") == "nullexpert" else str(detail.get("provider") or ""),
        "status": str(detail.get("status") or ""),
        "is_demo_only": bool(detail.get("is_demo_only")),
        "sample_based": bool(detail.get("sample_based")),
        "counts_as_proof": bool(detail.get("counts_as_proof")),
        "controls": list(detail.get("controls") or []),
        "last_run_at": detail.get("last_run_at"),
        "sla_hours": detail.get("sla_hours"),
        "passing_count": int(detail.get("passing_count", 0)),
        "failing_count": int(detail.get("failing_count", 0)),
        "snoozed_count": int(detail.get("snoozed_count", 0)),
        "total_count": int(detail.get("total_count", 0)),
        "summary": _brand_text(detail.get("summary")),
        "remediation_steps": _brand_list(detail.get("remediation_steps")),
        "failing_entities": failing_entities[:MAX_ENTITIES_DETAIL],
        "failing_entities_total": len(failing_entities),
        "entities": all_entities[:MAX_ENTITIES_DETAIL],
        "entities_total": len(all_entities),
        "exceptions": list(detail.get("exceptions") or [])[:50],
        "recent_snapshots": list(detail.get("recent_snapshots") or [])[:20],
    }


def _tool_list_controls_status(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("controls:read")
    framework_filter = _optional_str(args.get("framework_id"), "framework_id")
    readiness = _optional_str(args.get("readiness"), "readiness", max_len=40)
    impl_status = _optional_str(args.get("implementation_status"), "implementation_status", max_len=40)
    limit = _bound_int(args.get("limit"), "limit", default=50, minimum=1, maximum=MAX_CONTROLS_LIMIT)

    valid_readiness = {"ready", "partial", "gap", "unproven", "excluded"}
    if readiness is not None and readiness not in valid_readiness:
        raise ValidationError(
            "Invalid readiness '%s'" % readiness,
            detail={"field": "readiness", "allowed": sorted(valid_readiness)},
        )
    if impl_status is not None and impl_status not in controls_api.IMPLEMENTATION_STATES:
        raise ValidationError(
            "Invalid implementation_status '%s'" % impl_status,
            detail={"field": "implementation_status", "allowed": list(controls_api.IMPLEMENTATION_STATES)},
        )

    resolved_fw = _resolve_org_framework_id(store, org_id, framework_filter)
    monitoring = evidence_api.monitoring_view(store, org_id)
    registered = registered_modules()
    items = controls_api.list_controls(
        store, actor, org_id, framework_id=resolved_fw, monitoring=monitoring, registered=registered
    )
    if readiness is not None:
        items = [item for item in items if item.get("readiness") == readiness]
    if impl_status is not None:
        items = [item for item in items if item.get("implementation_status") == impl_status]

    capped = items[:limit]
    formatted = [
        {
            "id": str(item["id"]),
            "framework_id": str(item["framework_id"]),
            "code": str(item["code"]),
            "title": str(item.get("title") or ""),
            "implementation_status": str(item.get("implementation_status") or ""),
            "readiness": str(item.get("readiness") or ""),
            "monitoring_state": str(item.get("monitoring_state") or ""),
            "owner_name": item.get("owner_name"),
            "proving_evidence_count": int(item.get("proving_evidence_count", 0)),
            "proving_policy_count": int(item.get("proving_policy_count", 0)),
            "check_modules": list(item.get("check_modules") or []),
            "monitor_blockers": list(item.get("monitor_blockers") or []),
        }
        for item in capped
    ]
    return {
        "controls": formatted,
        "total": len(items),
        "returned": len(formatted),
    }


def _tool_list_connectors_health(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("integrations:read")
    provider_filter = _optional_str(args.get("provider"), "provider", max_len=64)

    # Always pass passphrase=None so secrets are never decrypted in MCP reads.
    status_rows = connectors_api.get_status(store, actor, org_id, passphrase=None)
    status_by_id = {str(row["provider_id"]): row for row in status_rows}
    latest_by_module = evidence_api.latest_real_run_by_module(store, org_id)
    registered = set(registered_modules())

    connectors_out: List[Dict[str, Any]] = []
    for schema in list_connector_setup_schemas():
        pid = str(schema["provider_id"])
        if provider_filter and pid != provider_filter:
            continue
        provider_entry = PROVIDERS.get(pid)
        if provider_entry is None:
            continue
        spec = provider_entry.spec
        status_row = status_by_id.get(pid, {})
        stored_config = dict(status_row.get("config") or {})
        modules = list(schema.get("check_modules") or [])
        live_modules = [module for module in modules if module in registered]
        required_config_present = all(
            bool(str(stored_config.get(field_name, "") or "").strip())
            for field_name in spec.required_config
        )
        secret_set = bool(status_row.get("secret_set", False))
        configured = bool(live_modules) and secret_set and required_config_present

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

        connectors_out.append({
            "provider_id": pid,
            "name": str(schema.get("name") or spec.name),
            "category": str(schema.get("category") or ""),
            "configured": configured,
            "state": state,
            "secret_set": secret_set,
            "last_tested_at": status_row.get("last_tested_at"),
            "last_test_ok": status_row.get("last_test_ok"),
            "last_test_error": status_row.get("last_test_error"),
            "last_sync_at": status_row.get("last_sync_at"),
            "last_real_check_at": last_real_check_at,
            "check_modules": live_modules,
            "check_counts": {
                "total": len(live_modules),
                "monitored": len(evidence_rows),
                "passing": passing_checks,
                "failing": failing_checks,
                "errored": errored_checks,
            },
        })

    return {
        "connectors": connectors_out,
        "total": len(connectors_out),
        "total_registered_checks": sum(item["check_counts"]["total"] for item in connectors_out),
    }


def _tool_search_evidence_and_policies(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    query = _optional_str(args.get("query"), "query", max_len=200)
    if not query:
        raise ValidationError("'query' is required", detail={"field": "query"})
    limit = _bound_int(args.get("limit"), "limit", default=20, minimum=1, maximum=MAX_SEARCH_LIMIT)

    raw_types = args.get("types")
    valid_types = ("document", "policy", "answer")
    if raw_types is None:
        selected_types = list(valid_types)
    else:
        if not isinstance(raw_types, list) or not all(isinstance(item, str) for item in raw_types):
            raise ValidationError("'types' must be a list of strings", detail={"field": "types"})
        selected_types = [item.strip().lower() for item in raw_types if item.strip()]
        invalid = [item for item in selected_types if item not in valid_types]
        if invalid:
            raise ValidationError(
                "Invalid search type '%s'" % invalid[0],
                detail={"field": "types", "allowed": list(valid_types)},
            )
        if not selected_types:
            selected_types = list(valid_types)

    needle = query.lower()
    terms = [term for term in re.findall(r"[a-z0-9]+", needle) if len(term) >= 2]

    def _matches(fields: List[Any]) -> bool:
        haystack = " ".join(str(field or "") for field in fields).lower()
        if needle in haystack:
            return True
        if terms and all(term in haystack for term in terms):
            return True
        return False

    results: List[Dict[str, Any]] = []

    if "policy" in selected_types and actor.can("policies:read"):
        for item in policies_api.list_policies(store, org_id):
            if _matches([item.get("id"), item.get("slug"), item.get("title"), item.get("summary"), item.get("body")]):
                is_sample = str(item.get("origin") or "user") == "sample"
                results.append({
                    "type": "policy",
                    "id": str(item["id"]),
                    "title": str(item.get("title") or ""),
                    "status": str(item.get("status") or ""),
                    "origin": str(item.get("origin") or "user"),
                    "is_sample": is_sample,
                    "counts_as_proof": controls_api.policy_proves(item),
                    "snippet": str(item.get("summary") or item.get("body") or "")[:240],
                    "updated_at": item.get("updated_at"),
                })

    if "document" in selected_types and actor.can("documents:read"):
        for item in documents_api.list_documents(store, actor, org_id):
            if _matches([
                item.get("id"),
                item.get("title"),
                item.get("category"),
                item.get("description"),
                item.get("content"),
                item.get("source_name"),
            ]):
                is_sample = str(item.get("origin") or "user") == "sample"
                results.append({
                    "type": "document",
                    "id": str(item["id"]),
                    "title": str(item.get("title") or ""),
                    "category": str(item.get("category") or ""),
                    "status": str(item.get("effective_status") or item.get("status") or ""),
                    "origin": str(item.get("origin") or "user"),
                    "is_sample": is_sample,
                    "counts_as_proof": controls_api.document_proves(item),
                    "expires_at": item.get("expires_at"),
                    "snippet": str(item.get("description") or item.get("content") or "")[:240],
                    "updated_at": item.get("updated_at"),
                })

    if "answer" in selected_types and actor.can("answers:read"):
        for item in answers_api.list_answers(store, actor, org_id):
            if _matches([item.get("id"), item.get("category"), item.get("question"), item.get("answer")]):
                is_sample = str(item.get("origin") or "user") == "sample"
                results.append({
                    "type": "answer",
                    "id": str(item["id"]),
                    "title": str(item.get("question") or ""),
                    "category": str(item.get("category") or ""),
                    "status": str(item.get("library_state") or item.get("status") or ""),
                    "origin": str(item.get("origin") or "user"),
                    "is_sample": is_sample,
                    "counts_as_proof": (
                        str(item.get("library_state") or "") == "approved" and not is_sample
                    ),
                    "snippet": str(item.get("answer") or "")[:240],
                    "updated_at": item.get("updated_at"),
                })

    results.sort(key=lambda row: (row["is_sample"], not row["counts_as_proof"], str(row["title"]).lower()))
    capped = results[:limit]
    return {
        "query": query,
        "types": selected_types,
        "results": capped,
        "total": len(results),
        "returned": len(capped),
    }


def _tool_get_audit_readiness_summary(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    actor.require("audits:read")
    audit_id = _optional_str(args.get("audit_id"), "audit_id", max_len=120)

    if audit_id:
        audit_rows = [audits_api.get_audit(store, actor, org_id, audit_id)]
    else:
        audit_rows = audits_api.list_audits(store, actor, org_id)

    audits_out: List[Dict[str, Any]] = []
    open_pbc_items: List[Dict[str, Any]] = []
    for audit in audit_rows:
        requests = list(audit.get("requests") or [])
        open_reqs = [req for req in requests if req.get("status") in ("open", "rejected")]
        for req in open_reqs:
            if len(open_pbc_items) < 50:
                open_pbc_items.append({
                    "audit_id": str(audit["id"]),
                    "audit_name": str(audit.get("name") or ""),
                    "request_id": req.get("id"),
                    "code": str(req.get("code") or ""),
                    "title": str(req.get("title") or ""),
                    "status": str(req.get("status") or ""),
                    "due_at": req.get("due_at"),
                    "owner_name": req.get("owner_name"),
                })
        audits_out.append({
            "id": str(audit["id"]),
            "name": str(audit.get("name") or ""),
            "framework_id": str(audit.get("framework_id") or ""),
            "framework_name": audit.get("framework_name"),
            "status": str(audit.get("status") or ""),
            "period_start": audit.get("period_start"),
            "period_end": audit.get("period_end"),
            "completion_percent": int(audit.get("completion_percent", 0)),
            "request_total": int(audit.get("request_total", 0)),
            "request_open": int(audit.get("request_open", 0)),
            "request_submitted": int(audit.get("request_submitted", 0)),
            "request_accepted": int(audit.get("request_accepted", 0)),
            "request_rejected": int(audit.get("request_rejected", 0)),
        })

    monitoring = evidence_api.monitoring_view(store, org_id)
    registered = registered_modules()
    frameworks = controls_api.framework_summary(
        store, actor, org_id, monitoring=monitoring, registered=registered
    )
    onboarding_status = onboarding_api.get_onboarding_status(store, actor, org_id, config)

    return {
        "audits": audits_out,
        "open_pbc_requests": open_pbc_items,
        "open_pbc_total": sum(item["request_open"] for item in audits_out),
        "frameworks": [
            {
                "id": str(fw["id"]),
                "name": str(fw.get("name") or ""),
                "readiness_percent": int(fw.get("readiness_percent", 0)),
                "control_ready": int(fw.get("control_ready", 0)),
                "control_applicable": int(fw.get("control_applicable", 0)),
                "failing_controls": int(fw.get("failing_controls", 0)),
            }
            for fw in frameworks
        ],
        "onboarding": {
            "completed_count": int(onboarding_status.get("completed_count", 0)),
            "total_steps": int(onboarding_status.get("total_steps", 0)),
            "all_completed": bool(onboarding_status.get("all_completed", False)),
            "steps": [
                {
                    "id": str(step.get("id") or ""),
                    "title": str(step.get("title") or ""),
                    "completed": bool(step.get("completed", False)),
                    "detail": _brand_text(step.get("detail")),
                }
                for step in onboarding_status.get("steps") or []
            ],
        },
    }


def _tool_list_common_controls(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("controls:read")
    domain = _optional_str(args.get("domain"), "domain", max_len=120)
    readiness = _optional_str(args.get("readiness"), "readiness", max_len=40)
    code_filter = _optional_str(args.get("code"), "code", max_len=64)
    limit = _bound_int(args.get("limit"), "limit", default=50, minimum=1, maximum=MAX_CONTROLS_LIMIT)

    if readiness is not None and readiness not in common_controls_api.VALID_READINESS_FILTERS:
        raise ValidationError(
            "Invalid readiness '%s'" % readiness,
            detail={"field": "readiness", "allowed": list(common_controls_api.VALID_READINESS_FILTERS)},
        )

    monitoring = evidence_api.monitoring_view(store, org_id)
    registered = registered_modules()
    items = common_controls_api.list_common_controls(
        store,
        actor,
        org_id,
        monitoring=monitoring,
        registered=registered,
        domain=domain,
        readiness=readiness,
    )
    if code_filter:
        needle = code_filter.lower()
        items = [item for item in items if str(item.get("code") or "").lower() == needle]

    capped = items[:limit]
    formatted = [
        {
            "id": str(item["id"]),
            "code": str(item.get("code") or ""),
            "title": str(item.get("title") or ""),
            "domain": str(item.get("domain") or ""),
            "readiness": str(item.get("readiness") or ""),
            "owner_name": item.get("owner_name"),
            "frameworks_covered": list(item.get("frameworks_covered") or []),
            "mapped_count": int(item.get("mapped_count", 0)),
            "applicable_count": int(item.get("applicable_count", 0)),
            "ready_count": int(item.get("ready_count", 0)),
            "proving_evidence_count": int(item.get("proving_evidence_count", 0)),
            "proving_policy_count": int(item.get("proving_policy_count", 0)),
            "check_modules": list(item.get("check_modules") or []),
            "mapped_controls": [
                {
                    "id": str(ctrl.get("id") or ""),
                    "code": str(ctrl.get("code") or ""),
                    "framework_id": str(ctrl.get("framework_id") or ""),
                    "framework_name": str(ctrl.get("framework_name") or ""),
                    "readiness": str(ctrl.get("readiness") or ""),
                    "in_scope": bool(ctrl.get("in_scope", True)),
                }
                for ctrl in (item.get("mapped_controls") or [])[:50]
            ],
        }
        for item in capped
    ]
    return {
        "common_controls": formatted,
        "total": len(items),
        "returned": len(formatted),
        "summary": common_controls_api.summarize_common_controls(items),
    }


def _tool_get_connector_setup_guide(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del store, org_id, config
    actor.require("integrations:read")
    provider_id = _optional_str(args.get("provider_id"), "provider_id", max_len=64)
    category = _optional_str(args.get("category"), "category", max_len=120)

    if provider_id:
        schema = get_connector_setup_schema(provider_id.lower())
        if schema is None:
            raise NotFoundError("Unknown connector provider '%s'" % provider_id)
        return {
            "provider_id": str(schema["provider_id"]),
            "connector": schema,
        }

    all_schemas = list_connector_setup_schemas()
    categories = sorted({str(item.get("category") or "") for item in all_schemas if item.get("category")})
    if category:
        needle = category.lower()
        filtered = [item for item in all_schemas if needle in str(item.get("category") or "").lower()]
    else:
        filtered = all_schemas
    return {
        "connectors": filtered,
        "total": len(filtered),
        "categories": categories,
    }


def _tool_list_monitored_resources(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("evidence:read")
    provider = _optional_str(args.get("provider"), "provider", max_len=64)
    resource_type = _optional_str(args.get("resource_type"), "resource_type", max_len=80)
    search = _optional_str(args.get("search"), "search", max_len=120)
    limit = _bound_int(args.get("limit"), "limit", default=50, minimum=1, maximum=MAX_RESOURCES_LIMIT)

    query = (
        "SELECT id, provider, resource_type, external_id, display_name, metadata, last_seen_at "
        "FROM monitored_resources WHERE org_id = %s"
    )
    params: List[Any] = [org_id]
    if provider:
        query += " AND provider = %s"
        params.append(provider.lower())
    if resource_type:
        query += " AND resource_type = %s"
        params.append(resource_type)
    query += " ORDER BY last_seen_at DESC, provider, resource_type, external_id"

    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, params).fetchall()

    formatted_all: List[Dict[str, Any]] = []
    needle = search.lower() if search else None
    for row in rows:
        item = {
            "id": str(row["id"]),
            "provider": str(row["provider"]),
            "resource_type": str(row["resource_type"]),
            "external_id": str(row["external_id"]),
            "display_name": str(row["display_name"]),
            "metadata": _sanitize_metadata(row["metadata"]),
            "last_seen_at": row["last_seen_at"],
        }
        if needle:
            haystack = " ".join([
                item["provider"],
                item["resource_type"],
                item["external_id"],
                item["display_name"],
            ]).lower()
            if needle not in haystack:
                continue
        formatted_all.append(item)

    by_provider: Dict[str, int] = {}
    for item in formatted_all:
        by_provider[item["provider"]] = by_provider.get(item["provider"], 0) + 1

    capped = formatted_all[:limit]
    return {
        "resources": capped,
        "total": len(formatted_all),
        "returned": len(capped),
        "by_provider": by_provider,
        "truth_note": "Monitored resources reflect only real vendor entities discovered by non-demo check runs.",
    }


def _tool_get_audit_package_manifest(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("audits:read")
    audit_id = _optional_str(args.get("audit_id"), "audit_id", max_len=120)
    if not audit_id:
        raise ValidationError("'audit_id' is required", detail={"field": "audit_id"})

    audit = audits_api.get_audit(store, actor, org_id, audit_id)
    now_iso = utc_now()

    request_items: List[Dict[str, Any]] = []
    non_sample_docs_total = 0
    excluded_sample_docs_total = 0
    attached_files_total = 0
    observations_total = 0

    with store.read(org_id=org_id) as connection:
        active_exceptions = audit_package_api._active_entity_exceptions(connection, org_id, now_iso)
        is_soc2 = monitor_api.framework_key(str(audit.get("framework_id") or "")) == "soc2"
        has_sd = bool(
            connection.execute(
                "SELECT 1 FROM system_description_sections WHERE org_id = %s AND trim(content) != '' LIMIT 1",
                (org_id,),
            ).fetchone()
        )
        raw_requests = connection.execute(
            "SELECT ir.id, ir.code, ir.title, ir.status, ir.control_id, ir.sample_snapshot_id, "
            "c.code AS control_code "
            "FROM information_requests ir "
            "LEFT JOIN controls c ON c.id = ir.control_id AND c.org_id = ir.org_id "
            "WHERE ir.audit_id = %s AND ir.org_id = %s ORDER BY ir.code, ir.id",
            (audit_id, org_id),
        ).fetchall()

        for req in raw_requests:
            linked_docs = connection.execute(
                "SELECT d.id, d.origin "
                "FROM information_request_documents rd "
                "JOIN documents d ON d.id = rd.document_id AND d.org_id = rd.org_id "
                "WHERE rd.request_id = %s AND rd.org_id = %s",
                (req["id"], org_id),
            ).fetchall()
            real_doc_ids = [str(doc["id"]) for doc in linked_docs if doc["origin"] != "sample"]
            excluded_samples = sum(1 for doc in linked_docs if doc["origin"] == "sample")
            file_count = 0
            if real_doc_ids:
                file_row = connection.execute(
                    "SELECT COUNT(*) AS cnt FROM document_files WHERE org_id = %s AND document_id = ANY(%s)",
                    (org_id, real_doc_ids),
                ).fetchone()
                file_count = int(file_row["cnt"]) if file_row else 0

            has_real_obs = False
            if req["sample_snapshot_id"] is not None:
                obs_row = connection.execute(
                    "SELECT 1 FROM evidence_snapshots es "
                    "JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id "
                    "WHERE es.id = %s AND es.org_id = %s AND cr.trigger != 'demo'",
                    (req["sample_snapshot_id"], org_id),
                ).fetchone()
                has_real_obs = obs_row is not None

            non_sample_docs_total += len(real_doc_ids)
            excluded_sample_docs_total += excluded_samples
            attached_files_total += file_count
            if has_real_obs:
                observations_total += 1

            request_items.append({
                "id": req["id"],
                "code": str(req["code"] or ""),
                "title": str(req["title"] or ""),
                "status": str(req["status"] or ""),
                "control_id": req["control_id"],
                "control_code": req["control_code"],
                "non_sample_document_count": len(real_doc_ids),
                "excluded_sample_document_count": excluded_samples,
                "attached_file_count": file_count,
                "observation_included": has_real_obs,
            })

    monitoring = evidence_api.monitoring_view(store, org_id)
    registered = registered_modules()
    controls_list = controls_api.list_controls(
        store, actor, org_id, framework_id=str(audit["framework_id"]), monitoring=monitoring, registered=registered
    )
    matrix_counts = {"ready": 0, "partial": 0, "gap": 0, "unproven": 0, "excluded": 0}
    for ctrl in controls_list:
        state = str(ctrl.get("readiness") or "")
        if state in matrix_counts:
            matrix_counts[state] += 1

    return {
        "package_version": 1,
        "audit": {
            "id": str(audit["id"]),
            "name": str(audit.get("name") or ""),
            "framework_id": str(audit.get("framework_id") or ""),
            "framework_name": audit.get("framework_name"),
            "status": str(audit.get("status") or ""),
            "period_start": audit.get("period_start"),
            "period_end": audit.get("period_end"),
            "completion_percent": int(audit.get("completion_percent", 0)),
        },
        "truth_boundary_note": audit_package_api.TRUTH_BOUNDARY_NOTE,
        "control_matrix_summary": {
            "total": len(controls_list),
            **matrix_counts,
        },
        "request_summary": {
            "total": len(request_items),
            "open": int(audit.get("request_open", 0)),
            "submitted": int(audit.get("request_submitted", 0)),
            "accepted": int(audit.get("request_accepted", 0)),
            "rejected": int(audit.get("request_rejected", 0)),
            "with_real_observation": observations_total,
            "non_sample_documents": non_sample_docs_total,
            "excluded_sample_documents": excluded_sample_docs_total,
            "attached_files": attached_files_total,
        },
        "requests": request_items[:MAX_CONTROLS_LIMIT],
        "requests_truncated": len(request_items) > MAX_CONTROLS_LIMIT,
        "active_entity_exceptions": len(active_exceptions),
        "includes_soc2_system_description": bool(is_soc2 or has_sd),
        "export_endpoint": "/api/v1/audits/%s/export" % audit_id,
    }


def _tool_trigger_connector_sync(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    actor.require("connectors:manage")
    provider_id = _optional_str(args.get("provider"), "provider", max_len=64)
    if not provider_id:
        raise ValidationError("'provider' is required", detail={"field": "provider"})
    if provider_id not in PROVIDERS:
        raise ValidationError(
            "Unknown connector provider '%s'" % provider_id,
            detail={"field": "provider", "allowed": sorted(PROVIDERS.keys())},
        )

    raw_mode = args.get("mode", "live")
    if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("live", "demo"):
        raise ValidationError("'mode' must be 'live' or 'demo'", detail={"field": "mode"})
    mode = raw_mode.strip().lower()
    demo_mode = mode == "demo"
    if demo_mode and is_production(config):
        raise PermissionError_("Demo check runs are disabled in production")

    outcome = run_checks(
        config,
        store,
        org_id,
        trigger="demo" if demo_mode else "manual",
        demo=demo_mode,
        providers=[provider_id],
    )
    if not demo_mode:
        connectors_api.record_sync_time(store, actor, org_id, provider_id)

    results = list(outcome.get("results") or [])
    return {
        "provider": provider_id,
        "mode": mode,
        "is_demo": demo_mode,
        "counts_as_proof": not demo_mode,
        "run": outcome.get("run"),
        "has_errors": bool(outcome.get("has_errors")),
        "snapshots_recorded": len(results),
        "check_modules": sorted({str(row.get("check_module")) for row in results if row.get("check_module")}),
        "counts": {
            "pass": sum(1 for row in results if row.get("status") == "pass"),
            "fail": sum(1 for row in results if row.get("status") == "fail"),
            "check_failed": sum(1 for row in results if row.get("status") == "check_failed"),
        },
    }


def _tool_test_connector_connection(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    actor.require("connectors:manage")
    for key in args.keys():
        lowered = str(key).lower()
        if lowered in _FORBIDDEN_SECRET_ARG_KEYS or any(hint in lowered for hint in _METADATA_SECRET_HINTS):
            raise ValidationError(
                "Raw credentials or secret overrides are never accepted in MCP tool arguments; "
                "configure saved credentials in Vestra Admin > Connectors first.",
                detail={"field": str(key)},
            )
        if key != "provider":
            raise ValidationError(
                "Unexpected argument '%s' for test_connector_connection; only 'provider' is accepted." % key,
                detail={"field": str(key)},
            )

    provider_id = _optional_str(args.get("provider"), "provider", max_len=64)
    if not provider_id:
        raise ValidationError("'provider' is required", detail={"field": "provider"})
    provider_id = provider_id.lower()
    if provider_id not in PROVIDERS:
        raise ValidationError(
            "Unknown connector provider '%s'" % provider_id,
            detail={"field": "provider", "allowed": sorted(PROVIDERS.keys())},
        )

    passphrase = resolve_connector_passphrase(config)
    stored = connectors_api.get_credentials_for_check(store, org_id, provider_id, passphrase or "")
    if stored is None:
        raise ValidationError(
            "No saved server-side credentials found for connector '%s'. "
            "Configure credentials in Vestra Admin > Connectors before testing via MCP." % provider_id,
            detail={"field": "provider"},
        )

    stored_config = {k: v for k, v in stored.items() if k != "_secret_value"}
    stored_secret = stored.get("_secret_value")
    result = test_provider_connection(provider_id, stored_config, stored_secret)
    connectors_api.record_test_result(
        store,
        actor,
        org_id,
        provider_id,
        bool(result["ok"]),
        error_message=result.get("error"),
    )
    return {
        "provider": provider_id,
        "tested_saved_credentials": True,
        "test": result,
    }


def _tool_create_test_exception(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    del config
    actor.require("evidence:write")
    test_id = _optional_str(args.get("test_id"), "test_id", max_len=120)
    if not test_id:
        raise ValidationError("'test_id' is required", detail={"field": "test_id"})
    resource_key = _optional_str(args.get("resource_key"), "resource_key", max_len=240)
    if not resource_key:
        raise ValidationError("'resource_key' is required", detail={"field": "resource_key"})
    resource_label = _optional_str(args.get("resource_label"), "resource_label", max_len=240) or resource_key
    reason = _optional_str(args.get("reason"), "reason", max_len=1000)
    if not reason or len(reason) < 5:
        raise ValidationError(
            "'reason' must be between 5 and 1000 characters",
            detail={"field": "reason"},
        )

    now = datetime.now(timezone.utc)
    if args.get("expires_days") is not None:
        _bound_int(
            args.get("expires_days"),
            "expires_days",
            default=30,
            minimum=1,
            maximum=MAX_MCP_EXCEPTION_DAYS,
        )
    raw_expires_at = _optional_str(args.get("expires_at"), "expires_at", max_len=64)
    if raw_expires_at is not None:
        expires_dt = _parse_utc_iso(raw_expires_at)
        if expires_dt is None:
            raise ValidationError(
                "'expires_at' must be a valid ISO-8601 UTC timestamp",
                detail={"field": "expires_at"},
            )
        if expires_dt <= now:
            raise ValidationError("'expires_at' must be in the future", detail={"field": "expires_at"})
        if expires_dt > now + timedelta(days=MAX_MCP_EXCEPTION_DAYS):
            raise ValidationError(
                "MCP test exceptions are strictly time-boxed to at most %d days" % MAX_MCP_EXCEPTION_DAYS,
                detail={"field": "expires_at", "max_days": MAX_MCP_EXCEPTION_DAYS},
            )
        expires_at = expires_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
    else:
        expires_days = _bound_int(
            args.get("expires_days"),
            "expires_days",
            default=30,
            minimum=1,
            maximum=MAX_MCP_EXCEPTION_DAYS,
        )
        expires_at = (now + timedelta(days=expires_days)).isoformat(timespec="seconds").replace("+00:00", "Z")

    created = tests_registry.create_exception(
        store,
        actor,
        org_id,
        test_id,
        resource_key,
        resource_label,
        reason,
        expires_at,
        now=now,
    )
    return {
        "test_id": test_id,
        "max_mcp_exception_days": MAX_MCP_EXCEPTION_DAYS,
        "exception": created,
    }


def _resolve_task_assignee(store: AppStore, actor: Actor, org_id: str, requested_id: Optional[str]) -> str:
    if requested_id:
        return requested_id
    users = store.users(org_id, active_only=True)
    if actor.user_id and any(str(user["id"]) == str(actor.user_id) for user in users):
        return str(actor.user_id)
    if users:
        return str(users[0]["id"])
    all_users = store.users(org_id, active_only=False)
    if all_users:
        return str(all_users[0]["id"])
    raise ValidationError(
        "No workspace user is available to assign this remediation task",
        detail={"field": "assignee_user_id"},
    )


def _tool_create_remediation_ticket(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    args: Dict[str, Any],
) -> Dict[str, Any]:
    actor.require("evidence:write")
    test_id = _optional_str(args.get("test_id"), "test_id", max_len=120)
    title = _optional_str(args.get("title"), "title", max_len=240)
    description = _optional_str(args.get("description"), "description", max_len=4000) or ""
    control_id = _optional_str(args.get("control_id"), "control_id", max_len=120) or ""
    resource_key = _optional_str(args.get("resource_key"), "resource_key", max_len=240) or ""
    category = _optional_str(args.get("category"), "category", max_len=40) or "evidence"
    assignee_user_id = _optional_str(args.get("assignee_user_id"), "assignee_user_id", max_len=120)
    due_days = _bound_int(args.get("due_days"), "due_days", default=14, minimum=1, maximum=365)
    ticket_provider = _optional_str(args.get("provider") or args.get("external_provider"), "provider", max_len=40) or "jira"

    if not test_id and not title:
        raise ValidationError("Either 'test_id' or 'title' is required", detail={"field": "test_id"})

    if test_id:
        test_detail = tests_registry.get_unified_test(store, actor, org_id, config, test_id)
        if not title:
            title = "Remediate: %s" % _brand_text(test_detail.get("title") or test_id)
        if not control_id and test_detail.get("controls"):
            first_ctrl = test_detail["controls"][0]
            control_id = str(first_ctrl.get("code") or first_ctrl.get("id") or "")
        if not description:
            steps = _brand_list(test_detail.get("remediation_steps"))
            step_text = "\n".join("%d. %s" % (idx + 1, step) for idx, step in enumerate(steps))
            description = (
                "Vestra remediation ticket for test '%s' (%s).\n%s"
                % (test_id, _brand_text(test_detail.get("summary")), step_text)
            ).strip()

    if test_id and ticket_provider in ("jira", "vestra"):
        try:
            from src.appstore import integration_ops as integration_ops_api
        except ImportError:
            integration_ops_api = None  # type: ignore[assignment]
        if integration_ops_api is not None and hasattr(integration_ops_api, "create_remediation_ticket"):
            ticket = integration_ops_api.create_remediation_ticket(
                store,
                actor,
                org_id,
                config,
                test_id=test_id,
                title=title or ("Remediate: %s" % test_id),
                description=description,
                resource_key=resource_key,
                provider=ticket_provider,
            )
            return {
                "backend": "jira" if ticket.get("external_synced") else "vestra",
                "test_id": test_id,
                "control_id": control_id,
                "ticket": ticket,
            }

    assignee = _resolve_task_assignee(store, actor, org_id, assignee_user_id)
    person = people_api.create_task(
        store,
        actor,
        org_id,
        {
            "user_id": assignee,
            "title": title,
            "description": description,
            "category": category,
            "due_days": due_days,
            "requires_evidence": False,
        },
    )
    created_task = None
    for task in reversed(person.get("tasks") or []):
        if str(task.get("title") or "") == title:
            created_task = task
            break
    return {
        "backend": "internal_task",
        "test_id": test_id,
        "control_id": control_id,
        "assignee_user_id": assignee,
        "assignee_name": person.get("name"),
        "ticket": {
            "id": created_task.get("id") if created_task else None,
            "title": title,
            "status": created_task.get("status") if created_task else "open",
            "category": category,
            "due_at": created_task.get("due_at") if created_task else None,
        },
    }


# ----------------------------------------------------------------- tool catalog


ToolHandler = Callable[[AppStore, Actor, str, Dict[str, Any], Dict[str, Any]], Dict[str, Any]]


def _annotations(
    title: str,
    *,
    read_only: bool,
    destructive: bool = False,
    idempotent: bool = True,
    open_world: bool = False,
) -> Dict[str, Any]:
    return {
        "title": title,
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    }


_TOOL_REGISTRY: List[Dict[str, Any]] = [
    {
        "name": "list_frameworks_readiness",
        "description": (
            "Return derived compliance readiness across PCI DSS and SOC 2 frameworks "
            "using only verified non-demo checks and non-sample evidence."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("List Frameworks Readiness", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "framework_id": {
                    "type": "string",
                    "description": "Optional framework id or key filter (for example 'pci-dss-4' or 'soc2').",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {},
        "handler": _tool_list_frameworks_readiness,
    },
    {
        "name": "list_failing_tests",
        "description": (
            "List failing or errored automated compliance checks and internal monitors "
            "with truth-boundary provenance flags."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("List Failing Compliance Tests", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "framework": {
                    "type": "string",
                    "description": "Optional framework filter (for example 'pci-dss-4' or 'soc2').",
                },
                "provider": {
                    "type": "string",
                    "description": "Optional connector provider id (for example 'entra', 'github', 'cloudflare').",
                },
                "kind": {
                    "type": "string",
                    "enum": ["vendor_check", "internal_monitor"],
                    "description": "Optional test kind filter.",
                },
                "include_stale": {
                    "type": "boolean",
                    "description": "Include stale tests in addition to failing and check_failed tests.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_FAILING_LIMIT,
                    "description": "Maximum number of tests to return (default 50).",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {"include_stale": False},
        "handler": _tool_list_failing_tests,
    },
    {
        "name": "get_test_remediation",
        "description": (
            "Get detailed remediation steps, failing entities, active exceptions, and recent "
            "evidence snapshots for a single compliance test."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("Get Test Remediation Detail", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "test_id": {
                    "type": "string",
                    "description": "Test identifier (check module name or monitor id).",
                },
            },
            "required": ["test_id"],
            "additionalProperties": False,
        },
        "example_args": {"test_id": "entra_mfa_coverage"},
        "handler": _tool_get_test_remediation,
    },
    {
        "name": "list_controls_status",
        "description": (
            "List controls with derived readiness, implementation status, owner, and proving "
            "artifact counts, filtered by framework or readiness."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("List Controls Status", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "framework_id": {
                    "type": "string",
                    "description": "Optional framework id or short key ('pci-dss-4' or 'soc2').",
                },
                "readiness": {
                    "type": "string",
                    "enum": ["ready", "partial", "gap", "unproven", "excluded"],
                    "description": "Optional derived readiness filter.",
                },
                "implementation_status": {
                    "type": "string",
                    "enum": ["not_started", "in_progress", "implemented", "not_applicable"],
                    "description": "Optional implementation status filter.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_CONTROLS_LIMIT,
                    "description": "Maximum number of controls to return (default 50, max 100).",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {"readiness": "gap", "limit": 20},
        "handler": _tool_list_controls_status,
    },
    {
        "name": "list_connectors_health",
        "description": (
            "Return live connector configuration state, diagnostic test results, and real "
            "check pass/fail counts without exposing any secrets."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("List Connectors Health", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {
                    "type": "string",
                    "description": "Optional provider id filter.",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {},
        "handler": _tool_list_connectors_health,
    },
    {
        "name": "search_evidence_and_policies",
        "description": (
            "Search organization policies, evidence documents, and answer library entries "
            "by keyword while flagging sample data and proof eligibility."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("Search Evidence and Policies", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query string.",
                },
                "types": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["document", "policy", "answer"]},
                    "description": "Optional list of record types to search.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SEARCH_LIMIT,
                    "description": "Maximum number of matches to return (default 20, max 50).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "example_args": {"query": "access control", "limit": 10},
        "handler": _tool_search_evidence_and_policies,
    },
    {
        "name": "get_audit_readiness_summary",
        "description": (
            "Summarize active audits, open or rejected PBC information requests, framework "
            "readiness, and workspace onboarding progress."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("Get Audit Readiness Summary", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "audit_id": {
                    "type": "string",
                    "description": "Optional audit id to focus the summary on a single audit.",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {},
        "handler": _tool_get_audit_readiness_summary,
    },
    {
        "name": "list_common_controls",
        "description": (
            "List cross-framework common controls with deduplicated PCI DSS and SOC 2 "
            "coverage, proving counts, and derived readiness."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("List Common Controls", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Optional control domain filter (for example 'Identity & Access').",
                },
                "readiness": {
                    "type": "string",
                    "enum": ["ready", "partial", "gap", "unmapped", "excluded"],
                    "description": "Optional derived common control readiness filter.",
                },
                "code": {
                    "type": "string",
                    "description": "Optional exact common control code filter (for example 'CC-IAM-01').",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_CONTROLS_LIMIT,
                    "description": "Maximum number of common controls to return (default 50, max 100).",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {"limit": 20},
        "handler": _tool_list_common_controls,
    },
    {
        "name": "get_connector_setup_guide",
        "description": (
            "Return non-secret setup steps, required read-only scopes, config fields, and "
            "automated checks for one registered connector or the full connector catalog."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("Get Connector Setup Guide", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider_id": {
                    "type": "string",
                    "description": "Optional connector provider id (for example 'github', 'aws', or 'mcp').",
                },
                "category": {
                    "type": "string",
                    "description": "Optional connector category filter when listing the catalog.",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {"provider_id": "github"},
        "handler": _tool_get_connector_setup_guide,
    },
    {
        "name": "list_monitored_resources",
        "description": (
            "List real discovered cloud, identity, endpoint, and MCP resources recorded by "
            "non-demo compliance check runs."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("List Monitored Resources", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {
                    "type": "string",
                    "description": "Optional connector provider id filter.",
                },
                "resource_type": {
                    "type": "string",
                    "description": "Optional resource type filter (for example 'user', 's3_bucket', 'mcp_tool').",
                },
                "search": {
                    "type": "string",
                    "description": "Optional case-insensitive substring search over display name and external id.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_RESOURCES_LIMIT,
                    "description": "Maximum number of resources to return (default 50, max 100).",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {"limit": 25},
        "handler": _tool_list_monitored_resources,
    },
    {
        "name": "get_audit_package_manifest",
        "description": (
            "Return a non-binary audit package readiness manifest summarizing control matrix "
            "readiness, non-sample linked documents, real observations, and active exceptions."
        ),
        "required_scope": "read_only",
        "annotations": _annotations("Get Audit Package Manifest", read_only=True),
        "inputSchema": {
            "type": "object",
            "properties": {
                "audit_id": {
                    "type": "string",
                    "description": "Target audit id to inspect.",
                },
            },
            "required": ["audit_id"],
            "additionalProperties": False,
        },
        "example_args": {"audit_id": "audit-1"},
        "handler": _tool_get_audit_package_manifest,
    },
    {
        "name": "trigger_connector_sync",
        "description": (
            "Trigger a compliance check sync for a registered connector provider. "
            "Requires compliance_ops scope."
        ),
        "required_scope": "compliance_ops",
        "annotations": _annotations(
            "Trigger Connector Sync",
            read_only=False,
            destructive=False,
            idempotent=False,
            open_world=True,
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {
                    "type": "string",
                    "description": "Registered connector provider id (for example 'entra', 'github', 'cloudflare').",
                },
                "mode": {
                    "type": "string",
                    "enum": ["live", "demo"],
                    "description": "Execution mode: 'live' (default) or 'demo' (blocked in production).",
                },
            },
            "required": ["provider"],
            "additionalProperties": False,
        },
        "example_args": {"provider": "github", "mode": "live"},
        "handler": _tool_trigger_connector_sync,
    },
    {
        "name": "create_remediation_ticket",
        "description": (
            "Create a tracked remediation ticket (external Jira issue when configured, or "
            "an audited Vestra security task) for a failing test. Requires compliance_ops scope."
        ),
        "required_scope": "compliance_ops",
        "annotations": _annotations(
            "Create Remediation Ticket",
            read_only=False,
            destructive=False,
            idempotent=False,
            open_world=True,
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "test_id": {
                    "type": "string",
                    "description": "Failing test id to attach to the remediation ticket.",
                },
                "title": {
                    "type": "string",
                    "description": "Optional ticket summary (defaults to the test title).",
                },
                "description": {
                    "type": "string",
                    "description": "Optional detailed remediation notes.",
                },
                "control_id": {
                    "type": "string",
                    "description": "Optional control code or id.",
                },
                "resource_key": {
                    "type": "string",
                    "description": "Optional failing resource identifier.",
                },
                "category": {
                    "type": "string",
                    "enum": ["evidence", "access", "device", "policy", "training", "background_check", "offboarding"],
                    "description": "Task category when creating an internal remediation task.",
                },
                "assignee_user_id": {
                    "type": "string",
                    "description": "Optional workspace user id to assign the task to.",
                },
                "due_days": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 365,
                    "description": "Due date offset in days (default 14).",
                },
                "provider": {
                    "type": "string",
                    "enum": ["jira", "vestra"],
                    "description": "Ticket tracking provider: 'jira' (default, falls back to internal tracking when unconfigured) or 'vestra'.",
                },
                "external_provider": {
                    "type": "string",
                    "enum": ["jira", "vestra", "internal_task"],
                    "description": "Optional alias for target backend override.",
                },
            },
            "additionalProperties": False,
        },
        "example_args": {"test_id": "entra_mfa_coverage", "due_days": 7},
        "handler": _tool_create_remediation_ticket,
    },
    {
        "name": "test_connector_connection",
        "description": (
            "Run a read-only connection probe for a registered connector using only saved "
            "server-side encrypted credentials (never accepts raw secrets). Requires compliance_ops scope."
        ),
        "required_scope": "compliance_ops",
        "annotations": _annotations(
            "Test Connector Connection",
            read_only=False,
            destructive=False,
            idempotent=True,
            open_world=True,
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "provider": {
                    "type": "string",
                    "description": "Registered connector provider id whose saved server-side credentials will be tested.",
                },
            },
            "required": ["provider"],
            "additionalProperties": False,
        },
        "example_args": {"provider": "github"},
        "handler": _tool_test_connector_connection,
    },
    {
        "name": "create_test_exception",
        "description": (
            "Create a time-boxed audited entity exception (snooze up to 90 days) for a "
            "failing compliance test resource. Requires compliance_ops scope."
        ),
        "required_scope": "compliance_ops",
        "annotations": _annotations(
            "Create Test Exception",
            read_only=False,
            destructive=False,
            idempotent=False,
            open_world=False,
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "test_id": {
                    "type": "string",
                    "description": "Compliance test id (check module name or internal monitor id).",
                },
                "resource_key": {
                    "type": "string",
                    "description": "Failing entity resource key (for example 'user:123' or 'repo:org/app').",
                },
                "resource_label": {
                    "type": "string",
                    "description": "Optional human-readable resource label (defaults to resource_key).",
                },
                "reason": {
                    "type": "string",
                    "description": "Audit justification for the temporary exception (5 to 1000 characters).",
                },
                "expires_days": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_MCP_EXCEPTION_DAYS,
                    "description": "Expiry offset in days (default 30, maximum 90 days).",
                },
                "expires_at": {
                    "type": "string",
                    "description": "Optional explicit ISO-8601 UTC expiry timestamp (must be within 90 days).",
                },
            },
            "required": ["test_id", "resource_key", "reason"],
            "additionalProperties": False,
        },
        "example_args": {
            "test_id": "entra_mfa_coverage",
            "resource_key": "user:breakglass-1",
            "reason": "Documented break-glass emergency account protected by FIDO hardware key vault.",
            "expires_days": 30,
        },
        "handler": _tool_create_test_exception,
    },
]

TOOLS: Dict[str, Dict[str, Any]] = {entry["name"]: entry for entry in _TOOL_REGISTRY}


def list_tools(*, include_metadata: bool = False) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for entry in _TOOL_REGISTRY:
        item: Dict[str, Any] = {
            "name": entry["name"],
            "description": entry["description"],
            "inputSchema": entry["inputSchema"],
            "annotations": dict(entry["annotations"]),
        }
        if include_metadata:
            item["required_scope"] = entry["required_scope"]
            item["example_args"] = entry["example_args"]
        items.append(item)
    return items


# ----------------------------------------------------------------- audit events


def _audit_mcp_event(
    store: AppStore,
    actor: Actor,
    org_id: str,
    action: str,
    summary: str,
    detail: Dict[str, Any],
    *,
    transport: str = "http",
    token_id: Optional[str] = None,
) -> None:
    entity_id = token_id or ("mcp:%s" % transport)
    with store.write(
        actor,
        action,
        "mcp_token",
        entity_id,
        org_id=org_id,
        summary=summary,
        detail=detail,
    ):
        pass


def _audit_tool_call(
    store: AppStore,
    actor: Actor,
    org_id: str,
    tool_name: str,
    scope: str,
    transport: str,
    arg_keys: List[str],
    ok: bool,
    token_id: Optional[str] = None,
    error_code: Optional[str] = None,
) -> None:
    detail: Dict[str, Any] = {
        "tool": tool_name,
        "scope": scope,
        "transport": transport,
        "ok": ok,
        "arg_keys": arg_keys,
    }
    if error_code:
        detail["error_code"] = error_code
    _audit_mcp_event(
        store,
        actor,
        org_id,
        "mcp.tool_called",
        "MCP tool %s (%s)" % (tool_name, "ok" if ok else "refused"),
        detail,
        transport=transport,
        token_id=token_id,
    )


def _audit_resource_read(
    store: AppStore,
    actor: Actor,
    org_id: str,
    uri: str,
    scope: str,
    transport: str,
    ok: bool,
    token_id: Optional[str] = None,
    error_code: Optional[str] = None,
) -> None:
    detail: Dict[str, Any] = {
        "uri": str(uri)[:160],
        "scope": scope,
        "transport": transport,
        "ok": ok,
    }
    if error_code:
        detail["error_code"] = error_code
    _audit_mcp_event(
        store,
        actor,
        org_id,
        "mcp.resource_read",
        "MCP resource %s (%s)" % (str(uri)[:80], "ok" if ok else "refused"),
        detail,
        transport=transport,
        token_id=token_id,
    )


def _audit_prompt_get(
    store: AppStore,
    actor: Actor,
    org_id: str,
    prompt_name: str,
    scope: str,
    transport: str,
    arg_keys: List[str],
    ok: bool,
    token_id: Optional[str] = None,
    error_code: Optional[str] = None,
) -> None:
    detail: Dict[str, Any] = {
        "prompt": str(prompt_name)[:80],
        "scope": scope,
        "transport": transport,
        "ok": ok,
        "arg_keys": arg_keys,
    }
    if error_code:
        detail["error_code"] = error_code
    _audit_mcp_event(
        store,
        actor,
        org_id,
        "mcp.prompt_get",
        "MCP prompt %s (%s)" % (str(prompt_name)[:80], "ok" if ok else "refused"),
        detail,
        transport=transport,
        token_id=token_id,
    )


def call_tool(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    scope: str,
    name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    transport: str = "http",
    token_id: Optional[str] = None,
    federation_hop: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate scope, execute a named MCP tool, and record an audit event."""
    entry = TOOLS.get(name)
    if entry is None:
        raise ValidationError("Unknown MCP tool '%s'" % str(name)[:80], detail={"field": "name"})

    args = arguments if arguments is not None else {}
    if not isinstance(args, dict):
        raise ValidationError("'arguments' must be a JSON object", detail={"field": "arguments"})
    arg_keys = sorted(str(key) for key in args.keys())

    required_scope = str(entry["required_scope"])
    if required_scope == "compliance_ops" and scope != "compliance_ops":
        _audit_tool_call(
            store, actor, org_id, name, scope, transport, arg_keys, False,
            token_id=token_id, error_code="forbidden_scope",
        )
        raise PermissionError_(
            "Tool '%s' requires 'compliance_ops' scope (current scope is '%s')" % (name, scope),
            detail={"required_scope": required_scope, "scope": scope},
        )

    handler: ToolHandler = entry["handler"]
    try:
        if federation_hop is not None:
            with mcp_provider.federation_hop_context(federation_hop):
                result = handler(store, actor, org_id, config, args)
        else:
            result = handler(store, actor, org_id, config, args)
    except PermissionError_:
        _audit_tool_call(
            store, actor, org_id, name, scope, transport, arg_keys, False,
            token_id=token_id, error_code="forbidden",
        )
        raise
    except Exception as exc:
        _audit_tool_call(
            store, actor, org_id, name, scope, transport, arg_keys, False,
            token_id=token_id, error_code=type(exc).__name__,
        )
        raise

    _audit_tool_call(store, actor, org_id, name, scope, transport, arg_keys, True, token_id=token_id)
    return result


# -------------------------------------------------------------------- resources


RESOURCES: List[Dict[str, str]] = [
    {
        "uri": "vestra://readiness",
        "name": "Framework Readiness",
        "description": "Derived PCI DSS and SOC 2 readiness plus unified test summary counts.",
        "mimeType": "application/json",
    },
    {
        "uri": "vestra://tests/failing",
        "name": "Failing Compliance Tests",
        "description": "Current failing and check_failed vendor checks and internal monitors.",
        "mimeType": "application/json",
    },
    {
        "uri": "vestra://connectors",
        "name": "Live Connectors Health",
        "description": "Non-secret health and check status for every registered connector.",
        "mimeType": "application/json",
    },
    {
        "uri": "vestra://audits",
        "name": "Audits and Open PBC Requests",
        "description": "Active audit periods, open PBC information requests, and onboarding progress.",
        "mimeType": "application/json",
    },
    {
        "uri": "vestra://common-controls",
        "name": "Common Controls Readiness",
        "description": "Cross-framework common controls with deduplicated PCI DSS and SOC 2 readiness.",
        "mimeType": "application/json",
    },
    {
        "uri": "vestra://connectors/catalog",
        "name": "Connector Setup Catalog",
        "description": "Non-secret setup guides, required read-only scopes, and automated checks for every registered connector.",
        "mimeType": "application/json",
    },
]

RESOURCE_TEMPLATES: List[Dict[str, str]] = [
    {
        "uriTemplate": "vestra://connectors/{provider_id}",
        "name": "Connector Detail and Health",
        "description": "Non-secret setup schema, configuration state, and live check health for a single connector.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "vestra://tests/{test_id}",
        "name": "Compliance Test Detail",
        "description": "Remediation steps, failing entities, active exceptions, and recent snapshots for one compliance test.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "vestra://frameworks/{framework_id}",
        "name": "Framework Readiness and Controls",
        "description": "Derived readiness summary and control status breakdown for a single framework.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "vestra://common-controls/{code}",
        "name": "Common Control Cross-Framework Mapping",
        "description": "Hydrated cross-framework common control matched by code or id.",
        "mimeType": "application/json",
    },
]

_RESOURCE_URIS = {item["uri"] for item in RESOURCES}


def list_resources() -> List[Dict[str, str]]:
    return [dict(item) for item in RESOURCES]


def list_resource_templates() -> List[Dict[str, str]]:
    return [dict(item) for item in RESOURCE_TEMPLATES]


def _resolve_resource_data(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    uri: str,
) -> Dict[str, Any]:
    # Check static resource URIs first so static paths take precedence over templates.
    if uri == "vestra://readiness":
        readiness = _tool_list_frameworks_readiness(store, actor, org_id, config, {})
        all_tests = tests_registry.list_unified_tests(store, actor, org_id, config)
        return {
            **readiness,
            "tests_summary": tests_registry.summarize_unified_tests(all_tests),
        }
    if uri == "vestra://tests/failing":
        return _tool_list_failing_tests(store, actor, org_id, config, {"include_stale": False})
    if uri == "vestra://connectors":
        return _tool_list_connectors_health(store, actor, org_id, config, {})
    if uri == "vestra://audits":
        return _tool_get_audit_readiness_summary(store, actor, org_id, config, {})
    if uri == "vestra://common-controls":
        return _tool_list_common_controls(store, actor, org_id, config, {"limit": MAX_CONTROLS_LIMIT})
    if uri == "vestra://connectors/catalog":
        return _tool_get_connector_setup_guide(store, actor, org_id, config, {})

    # Dynamic resource template resolution.
    conn_match = _CONNECTOR_URI_RE.match(uri)
    if conn_match:
        provider_id = urllib.parse.unquote(conn_match.group(1)).strip().lower()
        guide = _tool_get_connector_setup_guide(store, actor, org_id, config, {"provider_id": provider_id})
        health = _tool_list_connectors_health(store, actor, org_id, config, {"provider": provider_id})
        health_entry = health["connectors"][0] if health.get("connectors") else None
        return {
            "provider_id": provider_id,
            "setup_guide": guide["connector"],
            "health": health_entry,
        }

    test_match = _TEST_URI_RE.match(uri)
    if test_match:
        test_id = urllib.parse.unquote(test_match.group(1)).strip()
        return _tool_get_test_remediation(store, actor, org_id, config, {"test_id": test_id})

    fw_match = _FRAMEWORK_URI_RE.match(uri)
    if fw_match:
        framework_id = urllib.parse.unquote(fw_match.group(1)).strip()
        readiness = _tool_list_frameworks_readiness(store, actor, org_id, config, {"framework_id": framework_id})
        if not readiness.get("frameworks"):
            raise NotFoundError("Unknown framework '%s'" % framework_id[:80])
        controls = _tool_list_controls_status(
            store, actor, org_id, config, {"framework_id": framework_id, "limit": MAX_CONTROLS_LIMIT}
        )
        return {
            "framework": readiness["frameworks"][0],
            "evidence_counts": readiness["evidence_counts"],
            "controls": controls["controls"],
            "controls_total": controls["total"],
            "truth_note": readiness["truth_note"],
        }

    cc_match = _COMMON_CONTROL_URI_RE.match(uri)
    if cc_match:
        code = urllib.parse.unquote(cc_match.group(1)).strip()
        actor.require("controls:read")
        monitoring = evidence_api.monitoring_view(store, org_id)
        registered = registered_modules()
        items = common_controls_api.list_common_controls(
            store, actor, org_id, monitoring=monitoring, registered=registered
        )
        needle = code.lower()
        matched = next(
            (
                item
                for item in items
                if str(item.get("code") or "").lower() == needle or str(item.get("id") or "").lower() == needle
            ),
            None,
        )
        if matched is None:
            raise NotFoundError("Unknown common control '%s'" % code[:80])
        return {"common_control": matched}

    raise NotFoundError("Unknown MCP resource '%s'" % str(uri)[:120])


def read_resource(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    uri: str,
    *,
    scope: str = "read_only",
    transport: str = "http",
    token_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Read a static or templated MCP resource and record an `mcp.resource_read` audit event."""
    try:
        data = _resolve_resource_data(store, actor, org_id, config, uri)
    except PermissionError_:
        _audit_resource_read(
            store, actor, org_id, uri, scope, transport, False,
            token_id=token_id, error_code="forbidden",
        )
        raise
    except Exception as exc:
        _audit_resource_read(
            store, actor, org_id, uri, scope, transport, False,
            token_id=token_id, error_code=type(exc).__name__,
        )
        raise

    _audit_resource_read(store, actor, org_id, uri, scope, transport, True, token_id=token_id)
    return data


# ---------------------------------------------------------------------- prompts


PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "audit_gap_brief",
        "description": (
            "Generate an executive audit gap brief from live framework readiness, failing "
            "tests, and open PBC requests while separating real proof from demo/sample records."
        ),
        "arguments": [
            {
                "name": "framework_id",
                "description": "Optional framework id or key (for example 'pci-dss-4' or 'soc2').",
                "required": False,
            },
        ],
    },
    {
        "name": "remediation_plan",
        "description": (
            "Generate a prioritized remediation plan for a specific failing compliance test "
            "using live failing entities, control mappings, and recommended remediation steps."
        ),
        "arguments": [
            {
                "name": "test_id",
                "description": "Compliance test id (check module name or monitor id).",
                "required": True,
            },
        ],
    },
    {
        "name": "connector_onboarding_guide",
        "description": (
            "Generate a step-by-step read-only onboarding checklist for a specific Vestra "
            "connector using its live configuration state, required scopes, and checks."
        ),
        "arguments": [
            {
                "name": "provider_id",
                "description": "Registered connector provider id (for example 'github', 'aws', or 'mcp').",
                "required": True,
            },
        ],
    },
    {
        "name": "cross_framework_gap_analysis",
        "description": (
            "Analyze cross-framework PCI DSS and SOC 2 common controls to identify "
            "highest-leverage shared gaps that satisfy multiple requirements at once."
        ),
        "arguments": [
            {
                "name": "domain",
                "description": "Optional common control domain filter (for example 'Identity & Access').",
                "required": False,
            },
        ],
    },
]

_PROMPT_NAMES = {item["name"] for item in PROMPTS}


def list_prompts() -> List[Dict[str, Any]]:
    return [dict(item) for item in PROMPTS]


def _build_prompt(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    name: str,
    args: Dict[str, Any],
) -> Dict[str, Any]:
    if name == "audit_gap_brief":
        framework_id = _optional_str(args.get("framework_id"), "framework_id")
        readiness = _tool_list_frameworks_readiness(
            store, actor, org_id, config, {"framework_id": framework_id} if framework_id else {}
        )
        failing = _tool_list_failing_tests(
            store, actor, org_id, config, {"framework": framework_id} if framework_id else {}
        )
        audits = _tool_get_audit_readiness_summary(store, actor, org_id, config, {})
        context_blob = json.dumps(
            {
                "readiness": readiness,
                "failing_tests": failing["tests"][:20],
                "failing_tests_total": failing["total"],
                "audits": audits["audits"],
                "open_pbc_requests": audits["open_pbc_requests"][:20],
            },
            ensure_ascii=False,
            indent=2,
            default=str,
        )
        prompt_text = (
            "Prepare a concise Vestra audit gap brief using the live organization state below.\n"
            "Rules:\n"
            "1. Clearly distinguish verified real evidence from demo check runs or sample records.\n"
            "2. Highlight the highest-impact failing tests, unproven controls, and open PBC requests.\n"
            "3. Propose an ordered action plan with owners and verification steps.\n\n"
            "Live Vestra compliance state (JSON):\n" + context_blob
        )
        return {
            "description": "Structured Vestra audit gap brief grounded in live org readiness and failing tests.",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": prompt_text,
                    },
                },
            ],
        }

    if name == "remediation_plan":
        test_id = _optional_str(args.get("test_id"), "test_id", max_len=120)
        if not test_id:
            raise ValidationError("'test_id' is required for remediation_plan", detail={"field": "test_id"})
        detail = _tool_get_test_remediation(store, actor, org_id, config, {"test_id": test_id})
        context_blob = json.dumps(detail, ensure_ascii=False, indent=2, default=str)
        prompt_text = (
            "Create a prioritized remediation plan for the Vestra compliance test below.\n"
            "Include:\n"
            "1. Root cause summary and affected controls.\n"
            "2. Step-by-step fix sequence for each failing entity.\n"
            "3. How to verify the fix with a live connector sync (never demo mode).\n"
            "4. Whether to call create_remediation_ticket to track follow-up work.\n\n"
            "Live Vestra test detail (JSON):\n" + context_blob
        )
        return {
            "description": "Prioritized Vestra remediation plan for test '%s'." % test_id,
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": prompt_text,
                    },
                },
            ],
        }

    if name == "connector_onboarding_guide":
        provider_id = _optional_str(args.get("provider_id"), "provider_id", max_len=64)
        if not provider_id:
            raise ValidationError(
                "'provider_id' is required for connector_onboarding_guide",
                detail={"field": "provider_id"},
            )
        clean_pid = provider_id.lower()
        guide = _tool_get_connector_setup_guide(store, actor, org_id, config, {"provider_id": clean_pid})
        health = _tool_list_connectors_health(store, actor, org_id, config, {"provider": clean_pid})
        context_blob = json.dumps(
            {
                "setup_guide": guide["connector"],
                "current_health": health["connectors"][0] if health.get("connectors") else None,
            },
            ensure_ascii=False,
            indent=2,
            default=str,
        )
        prompt_text = (
            "Write a concise, security-reviewed onboarding guide to connect '%s' to Vestra.\n"
            "Rules:\n"
            "1. Enforce strictly read-only credentials and remind the operator to save secrets only in Vestra Admin > Connectors.\n"
            "2. Walk through every required scope, config field, and verification step.\n"
            "3. Note how to verify live proof via test_connector_connection and trigger_connector_sync (mode='live').\n\n"
            "Vestra connector setup metadata and health (JSON):\n" % clean_pid
            + context_blob
        )
        return {
            "description": "Step-by-step Vestra connector onboarding guide for '%s'." % clean_pid,
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": prompt_text,
                    },
                },
            ],
        }

    domain = _optional_str(args.get("domain"), "domain", max_len=120)
    common_controls = _tool_list_common_controls(
        store, actor, org_id, config, {"domain": domain, "limit": MAX_CONTROLS_LIMIT} if domain else {"limit": MAX_CONTROLS_LIMIT}
    )
    readiness = _tool_list_frameworks_readiness(store, actor, org_id, config, {})
    failing = _tool_list_failing_tests(store, actor, org_id, config, {"limit": 25})
    context_blob = json.dumps(
        {
            "domain_filter": domain,
            "common_controls_summary": common_controls["summary"],
            "common_controls": common_controls["common_controls"][:30],
            "frameworks": readiness["frameworks"],
            "failing_tests": failing["tests"][:15],
        },
        ensure_ascii=False,
        indent=2,
        default=str,
    )
    prompt_text = (
        "Perform a Vestra cross-framework gap analysis across PCI DSS and SOC 2 using the live data below.\n"
        "Include:\n"
        "1. Common controls in 'gap' or 'partial' state that unblock multiple frameworks at once.\n"
        "2. Automated checks currently failing or missing real non-demo runs.\n"
        "3. Highest-leverage remediation sequence ranked by cross-framework control impact.\n\n"
        "Live Vestra cross-framework state (JSON):\n" + context_blob
    )
    return {
        "description": "Vestra cross-framework gap analysis across PCI DSS and SOC 2 common controls.",
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": prompt_text,
                },
            },
        ],
    }


def get_prompt(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    scope: str = "read_only",
    transport: str = "http",
    token_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Render a named MCP prompt and record an `mcp.prompt_get` audit event."""
    if name not in _PROMPT_NAMES:
        raise ValidationError("Unknown MCP prompt '%s'" % str(name)[:80], detail={"field": "name"})
    args = arguments if arguments is not None else {}
    if not isinstance(args, dict):
        raise ValidationError("'arguments' must be a JSON object", detail={"field": "arguments"})
    arg_keys = sorted(str(key) for key in args.keys())

    try:
        result = _build_prompt(store, actor, org_id, config, name, args)
    except PermissionError_:
        _audit_prompt_get(
            store, actor, org_id, name, scope, transport, arg_keys, False,
            token_id=token_id, error_code="forbidden",
        )
        raise
    except Exception as exc:
        _audit_prompt_get(
            store, actor, org_id, name, scope, transport, arg_keys, False,
            token_id=token_id, error_code=type(exc).__name__,
        )
        raise

    _audit_prompt_get(store, actor, org_id, name, scope, transport, arg_keys, True, token_id=token_id)
    return result
