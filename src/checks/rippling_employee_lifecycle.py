"""PCI DSS 8.2.5 / SOC 2 CC6.2: Rippling employee lifecycle and offboarding.

Reads current and terminated employee records from Rippling to verify that:
1. No employee past their recorded endDate remains in ACTIVE roleState.
2. Every TERMINATED employee has a recorded endDate and completed deprovisioning
   with zero remaining active app assignments.

An empty employee inventory returns `check_failed` rather than a false pass so
missing API token scopes never read as compliant.
"""

from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.2.5"
CHECK_MODULE = "rippling_employee_lifecycle"
SCOPE = "Employee termination status and app deprovisioning hygiene across Rippling workforce records"
ENDPOINTS = [
    "GET /platform/api/employees/include_terminated",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Rippling terminated employees are promptly deprovisioned",
    "description": (
        "Verifies that Rippling carries no employees still marked ACTIVE past their "
        "end date and that all terminated personnel have completed access deprovisioning."
    ),
    "category": "People & Access",
    "provider": "rippling",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Rippling and review each flagged employee under People > Offboarding and App Management.",
        "Transition any departed worker still marked ACTIVE to TERMINATED and execute offboarding workflows.",
        "Revoke all remaining assigned SaaS applications for terminated employees and verify deprovisioning completes.",
        "Re-run the Rippling checks in Vestra to confirm timely lifecycle revocation evidence.",
    ],
}


def _parse_iso_date(raw: Any) -> Optional[date]:
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _employee_label(emp: Dict[str, Any], emp_id: str) -> str:
    if emp.get("name"):
        return str(emp["name"]).strip()
    first = str(emp.get("firstName") or "").strip()
    last = str(emp.get("lastName") or "").strip()
    full = ("%s %s" % (first, last)).strip()
    if full:
        return full
    return str(emp.get("workEmail") or emp_id)


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    today = datetime.now(timezone.utc).date()
    try:
        employees = client.list_employees()
        if not isinstance(employees, list) or not all(isinstance(e, dict) for e in employees):
            raise IntegrationError("Rippling employee lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for emp in employees:
            emp_id = str(emp.get("id") or "unknown")
            label = _employee_label(emp, emp_id)
            work_email = str(emp.get("workEmail") or "")
            raw_state = str(emp.get("roleState") or emp.get("employmentStatus") or emp.get("status") or "").strip()
            state_upper = raw_state.upper()
            end_date = _parse_iso_date(emp.get("endDate"))
            deprovisioned = emp.get("isDeprovisioned")
            if deprovisioned is None:
                deprovisioned = emp.get("workEmailDeprovisioned")
            raw_active_apps = emp.get("activeAppCount")
            active_app_count: Optional[int] = None
            if isinstance(raw_active_apps, int):
                active_app_count = raw_active_apps

            reasons: List[str] = []
            if state_upper == "ACTIVE":
                if end_date is not None and end_date <= today:
                    reasons.append(
                        "employee is still ACTIVE past end date %s" % end_date.isoformat()
                    )
            elif state_upper == "TERMINATED":
                if end_date is None:
                    reasons.append("terminated employee record is missing an end date")
                if deprovisioned is False:
                    reasons.append("terminated employee is not yet deprovisioned")
                if active_app_count is not None and active_app_count > 0:
                    reasons.append(
                        "terminated employee still holds %d active app assignment(s)" % active_app_count
                    )
            elif not state_upper:
                reasons.append("employee lifecycle state is missing")

            entity: Dict[str, Any] = {
                "id": emp_id,
                "name": label,
                "resource_type": "rippling_employee",
                "work_email": work_email or None,
                "role_state": state_upper or None,
                "end_date": end_date.isoformat() if end_date else None,
                "is_deprovisioned": deprovisioned if isinstance(deprovisioned, bool) else None,
            }
            if reasons:
                entity["status"] = "failing"
                entity["reason"] = "; ".join(reasons)
                failing_entities.append(entity)
            else:
                entity["status"] = "passing"
                entity["reason"] = ""
                passing_entities.append(entity)

        total = len(employees)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No Rippling employee records were returned, so employee lifecycle posture cannot be verified; verify API token scopes",
                summary="Nothing to evaluate; no Rippling employee records returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Rippling employee record(s) have incomplete offboarding or unrevoked access"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Rippling employee lifecycle record(s) are properly active or deprovisioned" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Rippling employee lifecycle posture could not be checked",
        )
