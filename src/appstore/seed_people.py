"""Sample personnel, tasks, and access requests."""

from typing import Any, Dict

from src.appstore import access as access_api
from src.appstore import auth as auth_api
from src.appstore import people as people_api
from src.appstore import seed as seeder
from src.appstore.store import Actor, AppStore, utc_now
from src.brand import PRODUCT_NAME

PROFILES = {
    "venkatesh": {"department": "Security", "manager": None, "type": "employee", "check": "cleared", "started": "2023-02-06T09:00:00Z"},
    "alex-kennedy": {"department": "Compliance", "manager": "venkatesh", "type": "employee", "check": "cleared", "started": "2023-09-11T09:00:00Z"},
    "priya-raman": {"department": "Security", "manager": "venkatesh", "type": "employee", "check": "cleared", "started": "2024-04-01T09:00:00Z"},
    "security": {"department": "Security", "manager": "venkatesh", "type": "service", "check": "not_required", "started": "2023-01-03T09:00:00Z"},
    "people": {"department": "People", "manager": None, "type": "service", "check": "not_required", "started": "2023-01-03T09:00:00Z"},
    "engineering": {"department": "Engineering", "manager": None, "type": "service", "check": "not_required", "started": "2023-01-03T09:00:00Z"},
    "it": {"department": "IT", "manager": None, "type": "service", "check": "not_required", "started": "2023-01-03T09:00:00Z"},
    "privacy": {"department": "Legal", "manager": None, "type": "service", "check": "not_required", "started": "2023-01-03T09:00:00Z"},
    "ben-aldridge": {"department": "Revenue", "manager": "alex-kennedy", "type": "employee", "check": "cleared", "started": "2025-06-16T09:00:00Z"},
    "dana-reed": {"department": "Support", "manager": "alex-kennedy", "type": "employee", "check": "cleared", "started": "2025-11-03T09:00:00Z"},
}

NEW_PEOPLE = [
    {"name": "Noor Haddad", "email": "noor.haddad@example.test", "role": "employee", "title": "Platform Engineer",
     "department": "Engineering", "manager_user_id": "venkatesh", "employment_type": "employee", "stage": "onboarding"},
    {"name": "Theo Marsh", "email": "theo.marsh@example.test", "role": "employee", "title": "Data Analyst",
     "department": "Revenue", "manager_user_id": "alex-kennedy", "employment_type": "contractor", "stage": "candidate"},
]

EXTRA_TASKS = [
    {"user_id": "ben-aldridge", "title": "Register a second MFA method", "category": "access",
     "requires_evidence": 0, "due_days": 7,
     "description": "A backup factor keeps you from losing access if your primary device is unavailable."},
    {"user_id": "dana-reed", "title": "Enable full disk encryption on your workstation", "category": "device",
     "requires_evidence": 1, "due_days": -4,
     "description": "The endpoint agent reports encryption is not enabled on one enrolled device."},
    {"user_id": "priya-raman", "title": "Confirm the quarterly access review for Platform", "category": "access",
     "requires_evidence": 1, "due_days": 5,
     "description": "Fourteen privileged assignments need a keep or remove decision with justification."},
]

ACCESS_REQUESTS = [
    {"requester_name": "Dana Whitfield", "organization": "Northbridge Bank", "email": "dana.whitfield@northbridge.example",
     "resource": "Trust Center private resources", "kind": "trust_center",
     "scope": ["SOC 2 Type II report", "Penetration test summary"],
     "note": "Vendor due diligence for a Q4 renewal.", "outcome": "pending"},
    {"requester_name": "Marco Silveira", "organization": "Halden Payments", "email": "marco.silveira@halden.example",
     "resource": "Trust Center private resources", "kind": "trust_center",
     "scope": ["PCI DSS attestation", "Network diagram"],
     "note": "Requested during a procurement security review.", "outcome": "pending"},
    {"requester_name": "Sam Okafor", "organization": "Ridgeline Audit", "email": "sam.okafor@ridgeline.example",
     "resource": "Audit evidence package", "kind": "evidence_package",
     "scope": ["PCI DSS 4.0.1 evidence", "Observation period Q2"],
     "note": "Auditor access for the current observation window.", "outcome": "approved", "days": 120},
    {"requester_name": "Compliance Review", "organization": "Unverified sender", "email": "compliance.review@gmail.com",
     "resource": "Trust Center private resources", "kind": "trust_center", "scope": ["All documents"],
     "note": "No stated business relationship.", "outcome": "denied",
     "reason": "Unverified requester on a free mail domain with no business relationship."},
    {"requester_name": "Lena Fischer", "organization": "Orbit Retail", "email": "lena.fischer@orbitretail.example",
     "resource": "Trust Center private resources", "kind": "trust_center", "scope": ["ISO 27001 certificate"],
     "note": "Approved access window has closed.", "outcome": "expired"},
    {"requester_name": "Ben Aldridge", "organization": PRODUCT_NAME, "email": "ben.aldridge@example.test",
     "resource": "Vendor contract repository", "kind": "internal_system", "scope": ["Read only"],
     "note": "Needs contract terms for the vendor assessment backlog.", "outcome": "pending"},
]


def seed_people(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. Existing rows are left alone."""
    system = Actor.system()
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    created = {"people": 0, "tasks": 0, "access_requests": 0}

    # Existing sample users predate the personnel columns, so fill them in once.
    with store.write(system, "seed.profiles", "system", "seed", org_id=org_id, summary="Filled personnel profiles") as connection:
        for user_id, profile in PROFILES.items():
            row = connection.execute("SELECT department FROM users WHERE id = %s", (user_id,)).fetchone()
            if row is None or str(row["department"] or "").strip():
                continue
            connection.execute(
                "UPDATE users SET department = %s, manager_user_id = %s, employment_type = %s, "
                "background_check_status = %s, background_check_at = %s, started_at = %s, "
                "employment_status = 'active' WHERE id = %s",
                (profile["department"], profile["manager"], profile["type"], profile["check"],
                 utc_now() if profile["check"] == "cleared" else None, profile["started"], user_id),
            )
        # Same reasoning as above, for sample users that predate password_hash.
        connection.execute(
            "UPDATE users SET password_hash = %s WHERE origin = 'sample' AND password_hash IS NULL AND org_id = %s",
            (auth_api.hash_password(seeder.DEV_PASSWORD), org_id),
        )

    existing_emails = {person["email"] for person in store.users(org_id=org_id)}
    for record in NEW_PEOPLE:
        if record["email"] in existing_emails:
            continue
        person = people_api.create_person(store, admin, org_id, {
            "name": record["name"], "email": record["email"], "role": record["role"],
            "title": record["title"], "department": record["department"],
            "manager_user_id": record["manager_user_id"], "employment_type": record["employment_type"],
            "origin": "sample",
        })
        created["people"] += 1
        if record["stage"] == "onboarding":
            people_api.start_onboarding(store, admin, org_id, person["id"])
            # Resolve part of the checklist so the progress reads realistically.
            for task in people_api.list_tasks(store, admin, org_id, person["id"]):
                if task["category"] in {"policy", "access"}:
                    people_api.complete_task(store, admin, org_id, task["id"])

    with store.read(org_id=org_id) as connection:
        existing_titles = {
            (row["user_id"], row["title"])
            for row in connection.execute("SELECT user_id, title FROM security_tasks").fetchall()
        }
    for record in EXTRA_TASKS:
        if (record["user_id"], record["title"]) in existing_titles:
            continue
        people_api.create_task(store, admin, org_id, {**record, "origin": "sample"})
        created["tasks"] += 1

    if not access_api.list_requests(store, admin, org_id):
        for record in ACCESS_REQUESTS:
            request = access_api.create_request(store, system, org_id, {
                "requester_name": record["requester_name"], "organization": record["organization"],
                "email": record["email"], "resource": record["resource"], "kind": record["kind"],
                "scope": record["scope"], "note": record["note"], "origin": "sample",
            })
            created["access_requests"] += 1
            outcome = record["outcome"]
            if outcome == "approved":
                access_api.approve(store, approver, org_id, request["id"], int(record.get("days", 30)), "Verified requester.")
            elif outcome == "denied":
                access_api.deny(store, approver, org_id, request["id"], record["reason"])
            elif outcome == "expired":
                access_api.approve(store, approver, org_id, request["id"], 30, "Verified requester.")
                # Backdate so the derived state is genuinely expired.
                with store.write(system, "seed.expire_access", "access_request", str(request["id"]),
                                 org_id=org_id, summary="Backdated for demonstration") as connection:
                    connection.execute(
                        "UPDATE access_requests SET expires_at = '2026-07-22T09:00:00Z' WHERE id = %s",
                        (request["id"],),
                    )

    return created
