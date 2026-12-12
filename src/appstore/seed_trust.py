"""Sample customer trust records: answer library, questionnaires, Trust Center.

The answers are written from the sample policies and documents this project
already seeds, so every approved answer has a real source to point at. Wording is
original and deliberately conservative; it is sample content, not audited copy.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.appstore import answers as answer_api
from src.appstore import questionnaires as questionnaire_api
from src.appstore import trust_center as trust_api
from src.appstore.store import Actor, AppStore


def _ahead(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


#  `source` names a seeded policy or document by title, resolved at seed time.
#  `approve` is False where the wording should show as an unapproved draft, so the
#  library has both states visible without anyone having to create one.
ANSWERS: List[Dict[str, Any]] = [
    {"question": "Do you maintain a formally approved information security policy?",
     "answer": "Yes. An information security policy is approved by management, reviewed at least annually "
               "and after material change, and published to all personnel, who acknowledge it on assignment.",
     "category": "Governance", "owner": "security", "source_policy": "Information Security Policy",
     "approve": True},
    {"question": "Is multi-factor authentication required for administrative access?",
     "answer": "Yes. Administrative access requires multi-factor authentication. Coverage is measured by an "
               "automated check against the identity provider rather than attested by hand.",
     "category": "Access control", "owner": "security", "source_control": "8.4.2", "approve": True},
    {"question": "How is data encrypted in transit?",
     "answer": "All external connections require TLS 1.2 or higher. The minimum accepted version is verified "
               "continuously against the edge configuration, and a downgrade is recorded as a failing control.",
     "category": "Data protection", "owner": "engineering", "source_control": "4.2.1", "approve": True},
    {"question": "Do you perform background checks on personnel?",
     "answer": "Background screening is completed before a new joiner receives production access, subject to "
               "local law. Screening status is tracked on the personnel record and gates activation.",
     "category": "Personnel", "owner": "people", "source_policy": "Human Resources Security Policy",
     "approve": True},
    {"question": "What is your vulnerability remediation timeline?",
     "answer": "Remediation windows run from discovery: 7 days for critical, 30 for high, 90 for medium, and "
               "180 for low. Progress against the window is tracked per finding and breaches are visible.",
     "category": "Vulnerability management", "owner": "security", "source_control": "6.3.1", "approve": True},
    {"question": "Are code changes peer reviewed before release?",
     "answer": "Yes. Protected branches require review before merge, and the protection settings are read "
               "directly from the source control provider by an automated check.",
     "category": "Product security", "owner": "engineering", "source_control": "6.2.1", "approve": True},
    {"question": "Do you have a documented incident response plan?",
     "answer": "Yes. An incident response plan defines severity levels, roles, notification paths, and review "
               "after closure. It is exercised and updated at least annually.",
     "category": "Resilience", "owner": "security", "source_policy": "Incident Response Plan", "approve": True},
    {"question": "How long do you retain customer data after termination?",
     "answer": "Retention follows the contracted schedule and the records retention policy. Deletion is "
               "confirmed in writing on request.",
     "category": "Data protection", "owner": "privacy", "source_policy": "Data Management Policy",
     # Left unapproved on purpose: the wording still needs legal review.
     "approve": False},
    {"question": "Do you use subprocessors to process customer data?",
     "answer": "Yes. Subprocessors are recorded in the third party register with their data access, are "
               "assessed before going live, and are listed on the public Trust Center.",
     "category": "Third parties", "owner": "privacy", "source_policy": "Data Management Policy",
     "approve": True},
]

QUESTIONNAIRES: List[Dict[str, Any]] = [
    {"title": "Enterprise customer security review", "requester": "Northwind Retail Group",
     "kind": "document", "owner": "security", "due_in": 12, "stage": "submitted",
     "prompts": [
         "Do you maintain a formally approved information security policy?",
         "Is multi-factor authentication required for administrative access?",
         "How is data encrypted in transit?",
     ]},
    {"title": "Cyber insurance renewal questionnaire", "requester": "Meridian Underwriting",
     "kind": "spreadsheet", "owner": "security", "due_in": 5, "stage": "mostly_approved",
     "prompts": [
         "What is your vulnerability remediation timeline?",
         "Do you have a documented incident response plan?",
         "Are code changes peer reviewed before release?",
         "Do you carry out disaster recovery testing?",
     ]},
    {"title": "Fintech partner due diligence", "requester": "Cedarline Payments",
     "kind": "portal", "owner": "privacy", "due_in": 21, "stage": "started",
     "prompts": [
         "Do you use subprocessors to process customer data?",
         "How long do you retain customer data after termination?",
         "Do you perform background checks on personnel?",
         "Describe your approach to segregation of duties in production changes.",
     ]},
    {"title": "Healthcare vendor assessment", "requester": "Alder Health Systems",
     "kind": "document", "owner": "security", "due_in": -3, "stage": "fresh",
     "prompts": [
         "Do you maintain a formally approved information security policy?",
         "Do you perform background checks on personnel?",
         "Is customer data segregated between tenants?",
     ]},
]

#  What the sample Trust Center publishes. Frameworks and subprocessors are
#  resolved by name because their ids are generated at seed time.
TRUST_FRAMEWORKS = ["PCI DSS"]
TRUST_SUBPROCESSORS = ["Amazon Web Services", "Zendesk"]
TRUST_DOCUMENTS = ["External penetration test report 2026"]
TRUST_ANSWERS = [
    "Do you maintain a formally approved information security policy?",
    "Is multi-factor authentication required for administrative access?",
    "How is data encrypted in transit?",
    "Do you use subprocessors to process customer data?",
]


def _lookup(store: AppStore, org_id: str) -> Dict[str, Dict[str, str]]:
    """Titles to ids for the records the samples reference."""
    index: Dict[str, Dict[str, str]] = {"policy": {}, "document": {}, "control": {}, "framework": {}, "vendor": {}}
    with store.read(org_id=org_id) as connection:
        for row in connection.execute("SELECT id, title FROM policies WHERE org_id = %s", (org_id,)).fetchall():
            index["policy"][row["title"]] = row["id"]
        for row in connection.execute("SELECT id, title FROM documents WHERE org_id = %s", (org_id,)).fetchall():
            index["document"][row["title"]] = row["id"]
        for row in connection.execute("SELECT id, code FROM controls WHERE org_id = %s", (org_id,)).fetchall():
            index["control"][row["code"]] = row["id"]
        for row in connection.execute("SELECT id, name FROM frameworks WHERE org_id = %s", (org_id,)).fetchall():
            index["framework"][row["name"]] = row["id"]
        for row in connection.execute("SELECT id, name FROM vendors WHERE org_id = %s", (org_id,)).fetchall():
            index["vendor"][row["name"]] = row["id"]
    return index


def _source_for(record: Dict[str, Any], index: Dict[str, Dict[str, str]]) -> Optional[tuple]:
    if record.get("source_policy"):
        found = index["policy"].get(record["source_policy"])
        return ("policy", found) if found else None
    if record.get("source_document"):
        found = index["document"].get(record["source_document"])
        return ("document", found) if found else None
    if record.get("source_control"):
        found = index["control"].get(record["source_control"])
        return ("control", found) if found else None
    return None


def seed_trust(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. Existing rows are left alone."""
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    created = {"answers": 0, "questionnaires": 0, "trust_center_items": 0}
    index = _lookup(store, org_id)

    existing_answers = {
        item["question"] for item in answer_api.list_answers(store, admin, org_id, include_archived=True)
    }
    answer_ids: Dict[str, str] = {
        item["question"]: item["id"]
        for item in answer_api.list_answers(store, admin, org_id, include_archived=True)
    }
    for record in ANSWERS:
        if record["question"] in existing_answers:
            continue
        owner = record["owner"]
        answer = answer_api.create_answer(store, admin, org_id, {
            "question": record["question"], "answer": record["answer"], "category": record["category"],
            "owner_user_id": owner, "origin": "sample",
        })
        created["answers"] += 1
        answer_ids[record["question"]] = answer["id"]
        source = _source_for(record, index)
        if source:
            answer_api.link_source(store, admin, org_id, answer["id"], source[0], source[1])
        # Approval needs a source and an approver who does not own the answer.
        if record["approve"] and source:
            answer_api.approve(store, approver, org_id, answer["id"])

    existing_questionnaires = {
        item["title"] for item in questionnaire_api.list_questionnaires(store, admin, org_id)
    }
    for record in QUESTIONNAIRES:
        if record["title"] in existing_questionnaires:
            continue
        questionnaire = questionnaire_api.create_questionnaire(store, admin, org_id, {
            "title": record["title"], "requester": record["requester"], "kind": record["kind"],
            "owner_user_id": record["owner"], "due_at": _ahead(int(record["due_in"])),
            "prompts": record["prompts"], "origin": "sample",
        })
        created["questionnaires"] += 1
        stage = record["stage"]
        if stage == "fresh":
            continue

        items = questionnaire["items"]
        #  How far through the list to answer, and how much of that to approve.
        answered = len(items) if stage in {"submitted", "mostly_approved"} else max(1, len(items) // 2)
        approved = len(items) if stage == "submitted" else max(0, answered - 1)
        for position, item in enumerate(items[:answered]):
            library_id = answer_ids.get(item["prompt"])
            library = answer_api.get_answer(store, admin, org_id, library_id) if library_id else None
            reusable = bool(library and library["status"] == "approved")
            questionnaire_api.answer_item(
                store, admin, org_id, item["id"],
                library["answer"] if reusable else _drafted_response(item["prompt"]),
                library["id"] if reusable else None,
            )
            if position < approved:
                questionnaire_api.approve_item(store, approver, org_id, item["id"])
        if stage == "submitted":
            questionnaire_api.submit(store, approver, org_id, questionnaire["id"])

    created["trust_center_items"] += _seed_trust_center(store, org_id, admin, approver, index, answer_ids)
    return created


def _drafted_response(prompt: str) -> str:
    """Freehand wording for a question the library does not cover yet.

    Kept explicitly provisional so the sample shows an answer awaiting review
    rather than implying every question already has vetted copy.
    """
    return (
        "Draft response pending review. The control owner has been asked to confirm the detail for: %s"
        % prompt
    )


def _seed_trust_center(
    store: AppStore,
    org_id: str,
    admin: Actor,
    approver: Actor,
    index: Dict[str, Dict[str, str]],
    answer_ids: Dict[str, str],
) -> int:
    trust_api.ensure_config(store, admin, org_id)
    config = trust_api.get_config(store, admin, org_id)
    if config["item_count"]:
        return 0

    trust_api.update_config(store, admin, org_id, {
        "headline": "Security you can check, not just read about",
        "intro": "Everything below is drawn from our live compliance record. If a document expires or a "
                 "control stops passing, it stops appearing on this page.",
        "contact_email": "security@example.com",
        "request_access_note": "Private documents are released after a short review of the request.",
    })

    added = 0
    selections = (
        [("framework", index["framework"].get(name)) for name in TRUST_FRAMEWORKS]
        + [("document", index["document"].get(title)) for title in TRUST_DOCUMENTS]
        + [("answer", answer_ids.get(question)) for question in TRUST_ANSWERS]
        + [("subprocessor", index["vendor"].get(name)) for name in TRUST_SUBPROCESSORS]
    )
    for kind, ref_id in selections:
        if not ref_id:
            continue
        try:
            trust_api.select_item(store, admin, org_id, kind, ref_id)
        except Exception:
            #  A sample selection whose record is not publishable is skipped
            #  rather than forcing it past the rule that would refuse it.
            continue
        added += 1

    if added:
        trust_api.publish(store, approver, org_id)
    return added
