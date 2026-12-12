"""Sample continuity exercise records, tagged origin='sample' (see seed_soc2.py).

Each one goes through the domain module, so the seed obeys the same gates a
person would. Dates are relative to today so the coverage strip always shows a
realistic mix of states.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore import continuity as continuity_api
from src.appstore import documents as document_api
from src.appstore import risks as risk_api
from src.appstore.store import AppStore

# Tables holding this feature's sample rows, in delete order.
PURGE_TABLES: Tuple[str, ...] = ("continuity_exercises",)

REPORT_TITLE = "Incident response tabletop record"
FOLLOW_UP_RISK = "Extended outage of a critical cloud region"


def _on(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


EXERCISES: List[Dict[str, Any]] = [
    {"title": "Ransomware on a payments host: incident response tabletop",
     "kind": "incident_response_tabletop", "performed": -120, "facilitator": "security",
     "scope": "Payments platform and the on-call rotation",
     "scenario": "A payments host is encrypted overnight and the extortion note names customer data.",
     "participants": "Security, engineering, support, and legal leads",
     "outcome": "passed",
     "summary": "The group declared a major incident within 20 minutes, assigned roles from the runbook, "
                "and drafted the customer notice without prompting.",
     "report": REPORT_TITLE},
    {"title": "Primary region failover: disaster recovery test",
     "kind": "disaster_recovery_test", "performed": -345, "facilitator": "engineering",
     "scope": "Payments API and its primary database",
     "scenario": "The primary cloud region is unavailable and traffic fails over to the secondary region.",
     "participants": "Engineering and IT operations",
     "rto_target": 240, "rto_actual": 390, "rpo_target": 15, "rpo_actual": 10,
     "outcome": "passed_with_findings",
     "summary": "Service was restored in the secondary region. Data loss stayed inside the target, "
                "but recovery took longer than the target.",
     "findings": "Promoting the database replica took two hours longer than planned because the failover runbook was out of date.",
     "follow_up": "Update the failover runbook, automate replica promotion, and repeat the failover step next quarter.",
     "risk": FOLLOW_UP_RISK},
    {"title": "Production database snapshot restore: backup restore test",
     "kind": "backup_restore_test", "scheduled": 21, "facilitator": "it",
     "scope": "Nightly snapshots of the production database",
     "scenario": "Restore last night's snapshot into an isolated environment and verify a sample of records.",
     "participants": "IT operations and engineering",
     "rto_target": 120, "rpo_target": 60},
]


def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. An exercise already present (by title) is left alone."""
    admin = store.actor_from_user_id(org_id, "venkatesh")
    existing = {item["title"] for item in continuity_api.list_exercises(store, admin, org_id)}
    documents = {item["title"]: item["id"] for item in document_api.list_documents(store, admin, org_id, include_archived=True)
                 if item["origin"] == "sample"}
    risks = {item["scenario"]: item["id"] for item in risk_api.list_risks(store, admin, org_id, include_closed=True)
             if item["origin"] == "sample"}
    created = 0
    for record in EXERCISES:
        if record["title"] in existing:
            continue
        performed: Optional[int] = record.get("performed")
        exercise = continuity_api.create_exercise(store, admin, org_id, {
            "title": record["title"], "kind": record["kind"],
            "scheduled_for": _on(performed if performed is not None else record["scheduled"]),
            "facilitator_user_id": record["facilitator"], "scope": record["scope"], "scenario": record["scenario"],
            "participants": record["participants"],
            "rto_target_minutes": record.get("rto_target"), "rpo_target_minutes": record.get("rpo_target"),
            "origin": "sample",
        })
        created += 1
        if performed is None:
            continue
        continuity_api.complete(store, admin, org_id, exercise["id"], {
            "performed_at": _on(performed), "outcome": record["outcome"], "summary": record["summary"],
            "findings": record.get("findings", ""), "follow_up": record.get("follow_up", ""),
            "rto_actual_minutes": record.get("rto_actual"), "rpo_actual_minutes": record.get("rpo_actual"),
            # A catalog without the sample report or risk skips the link, not the record.
            "report_document_id": documents.get(record.get("report", "")),
            "follow_up_risk_id": risks.get(record.get("risk", "")),
        })
    return {"continuity_exercises": created}
