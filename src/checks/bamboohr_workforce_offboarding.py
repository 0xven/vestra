"""PCI DSS 8.2.5 / SOC 2 CC6.2, CC1.4: BambooHR workforce offboarding hygiene.

Reads employee status and termination dates from BambooHR to verify that:
1. No employee past their recorded termination date remains marked Active.
2. No employee with a terminated employment history status remains marked Active.
3. Every Inactive employee carries a valid recorded termination date for audit traceability.

An empty employee inventory returns `check_failed` rather than a false pass so
an unscoped API key never reads as compliant.
"""

from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.2.5"
CHECK_MODULE = "bamboohr_workforce_offboarding"
TERMINATED_HISTORY_STATES = frozenset({"terminated", "resigned", "separated", "offboarded", "involuntary", "voluntary"})
SCOPE = "Employment status and termination-date offboarding hygiene across BambooHR workforce records"
ENDPOINTS = [
    "POST /v1/reports/custom?format=JSON&onlyCurrent=false",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "BambooHR departed personnel are promptly marked inactive",
    "description": (
        "Verifies that BambooHR employee records have no departed personnel still marked "
        "Active past their termination date and that inactive records carry a termination date."
    ),
    "category": "People & Access",
    "provider": "bamboohr",
    "sla_hours": 24,
    "remediation_steps": [
        "Open BambooHR and review each flagged employee profile's Job and Employment Status sections.",
        "Mark departed staff as Inactive immediately on separation so downstream SCIM and identity revocation triggers.",
        "Backfill missing termination dates on inactive records so offboarding timeliness is auditable.",
        "Re-run the BambooHR checks in Vestra to confirm clean workforce offboarding evidence.",
    ],
}


def _parse_iso_date(raw: Any) -> Optional[date]:
    if not raw:
        return None
    text = str(raw).strip()
    if not text or text == "0000-00-00":
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    today = datetime.now(timezone.utc).date()
    try:
        employees = client.list_employees()
        if not isinstance(employees, list) or not all(isinstance(e, dict) for e in employees):
            raise IntegrationError("BambooHR employee lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for emp in employees:
            emp_id = str(emp.get("id") or "unknown")
            display_name = str(emp.get("displayName") or emp.get("workEmail") or emp_id)
            work_email = str(emp.get("workEmail") or "")
            raw_status = str(emp.get("status") or "").strip()
            status_lower = raw_status.lower()
            history_raw = str(emp.get("employmentHistoryStatus") or "").strip()
            history_lower = history_raw.lower()
            term_raw = str(emp.get("terminationDate") or "").strip()
            term_date = _parse_iso_date(term_raw)

            reasons: List[str] = []
            if status_lower == "active":
                if term_date is not None and term_date <= today:
                    reasons.append(
                        "employee is still marked Active past termination date %s" % term_date.isoformat()
                    )
                if history_lower in TERMINATED_HISTORY_STATES:
                    reasons.append(
                        "employment history status is %s while record remains Active" % history_raw
                    )
            elif status_lower == "inactive":
                if term_date is None:
                    reasons.append("Inactive employee record is missing a valid termination date")
            elif not status_lower:
                reasons.append("employment status is missing")

            entity: Dict[str, Any] = {
                "id": emp_id,
                "name": display_name,
                "resource_type": "bamboohr_employee",
                "work_email": work_email or None,
                "employment_status": raw_status or None,
                "termination_date": term_date.isoformat() if term_date else None,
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
            "company_domain": getattr(client, "company_domain", "unknown"),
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
                error="No BambooHR employee records were returned, so workforce offboarding cannot be verified; check API key permissions",
                summary="Nothing to evaluate; no BambooHR employee records returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d BambooHR employee record(s) have incomplete or overdue offboarding state"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d BambooHR workforce record(s) reflect consistent active and offboarded status" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "BambooHR workforce offboarding posture could not be checked",
        )
