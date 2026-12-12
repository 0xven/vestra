"""Sample program records for the surfaces that were local prototypes (KLR-077).

Every record is written through its domain module with origin='sample', so the
seed obeys the same rules a person would, and `purge_samples` removes it.
"""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from src.appstore import ai_systems as ai_api
from src.appstore import assets as asset_api
from src.appstore import privacy as privacy_api
from src.appstore import roadmap as roadmap_api
from src.appstore.store import AppStore
from src.brand import PRODUCT_NAME

PCI = "pci-dss-4"
SOC2 = "soc2"
ISO = "iso-27001"


def _control(org_id: str, code: str) -> str:
    return "%s-%s::%s" % (PCI, code, org_id)


AI_SYSTEMS: List[Dict[str, object]] = [
    {"name": "Questionnaire answer suggestion", "vendor": "%s internal" % PRODUCT_NAME, "hosting": "self_hosted",
     "purpose": "Ranks approved library answers against a question by stemmed term overlap. No model is involved.",
     "data_classes": ["Approved answers", "Policy text"], "owner": "alex-kennedy", "risk": "low",
     "human_review": True, "trains": False, "outcome": "approved", "controls": ["12.3.1"]},
    {"name": "Support reply assistant", "vendor": "Zendesk", "hosting": "vendor_hosted",
     "purpose": "Suggests replies to inbound customer support conversations.",
     "data_classes": ["Customer contact data", "Support content"], "owner": "dana-reed", "risk": "high",
     "human_review": True, "trains": False, "outcome": "in_review", "controls": ["12.8.4"]},
    {"name": "Code completion", "vendor": "GitHub Copilot", "hosting": "vendor_hosted",
     "purpose": "Suggests code inline in developer editors.",
     "data_classes": ["Source code"], "owner": "engineering", "risk": "medium",
     "human_review": True, "trains": False, "outcome": "approved", "controls": ["6.2.2"]},
    {"name": "Meeting transcription", "vendor": "Unapproved consumer tool", "hosting": "vendor_hosted",
     "purpose": "Records and summarizes internal meetings.",
     "data_classes": ["Employee voice", "Meeting content"], "owner": None, "risk": "critical",
     "human_review": False, "trains": True, "outcome": "restricted", "controls": [],
     "reason": "Consumer terms allow training on recordings, and no owner has accepted the risk."},
    {"name": "Marketing copy generation", "vendor": "OpenAI", "hosting": "vendor_hosted",
     "purpose": "Drafts public marketing and website copy.",
     "data_classes": ["Public content"], "owner": "ben-aldridge", "risk": "low",
     "human_review": True, "trains": False, "outcome": "approved", "controls": []},
    {"name": "Fraud scoring model", "vendor": "%s internal" % PRODUCT_NAME, "hosting": "self_hosted",
     "purpose": "Scores transactions for review by the fraud operations team.",
     "data_classes": ["Transaction metadata", "Account identifiers"], "owner": "engineering", "risk": "critical",
     "human_review": True, "trains": True, "outcome": "in_review", "controls": ["3.5.1", "10.2.1"]},
    {"name": "Contract clause extraction", "vendor": "Ironclad", "hosting": "vendor_hosted",
     "purpose": "", "data_classes": [], "owner": None, "risk": "medium",
     "human_review": False, "trains": False, "outcome": "not_reviewed", "controls": []},
]


def seed_ai_systems(store: AppStore, org_id: str) -> int:
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    existing = {system["name"] for system in ai_api.list_systems(store, admin, org_id)}
    created = 0
    for record in AI_SYSTEMS:
        if record["name"] in existing:
            continue
        owner: Optional[str] = record["owner"]  # type: ignore[assignment]
        system = ai_api.create_system(store, admin, org_id, {
            "name": record["name"], "vendor": record["vendor"], "hosting": record["hosting"],
            "purpose": record["purpose"], "data_classes": record["data_classes"], "owner_user_id": owner,
            "risk": record["risk"], "human_review": record["human_review"],
            "trains_on_customer_data": record["trains"], "origin": "sample",
        })
        created += 1
        for code in record["controls"]:  # type: ignore[attr-defined]
            try:
                ai_api.link_control(store, admin, org_id, system["id"], _control(org_id, str(code)))
            except Exception:
                # A catalog without this control skips the link rather than the record.
                continue
        outcome = record["outcome"]
        if outcome == "not_reviewed":
            continue
        ai_api.start_review(store, admin, org_id, system["id"])
        if outcome == "approved":
            decider = admin if owner == approver.user_id else approver
            ai_api.approve(store, decider, org_id, system["id"], "Sample approval")
        elif outcome == "restricted":
            ai_api.restrict(store, approver, org_id, system["id"], str(record["reason"]))
    return created


def _in_days(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


#  Due dates are relative to today so the seeded board always shows a realistic
#  mix of overdue, due soon, and on track. `after` names earlier entries by key.
MILESTONES: List[Dict[str, object]] = [
    {"key": "scope-cde", "title": "Confirm cardholder data environment boundary", "framework": PCI, "phase": "scope",
     "owner": "venkatesh", "due": -150, "outcome": "complete", "controls": ["1.2.1", "1.3.1"], "after": [],
     "detail": "Document in-scope systems, network segments, and data flows that store, process, or transmit account data."},
    {"key": "segment", "title": "Segment the CDE from corporate networks", "framework": PCI, "phase": "implement",
     "owner": "security", "due": 40, "outcome": "in_progress", "controls": ["1.3.2", "1.4.1"], "after": ["scope-cde"],
     "detail": "Apply deny by default rulesets between corporate subnets and the cardholder data environment, then validate with segmentation testing."},
    {"key": "mfa", "title": "Enforce MFA on all administrative access", "framework": PCI, "phase": "implement",
     "owner": "security", "due": 9, "outcome": "in_progress", "controls": ["8.4.1", "8.4.2"], "after": ["scope-cde"],
     "detail": "Every administrator must register a phishing resistant method. The registered Entra check reports coverage on every run."},
    {"key": "logs", "title": "Centralize audit log retention for 12 months", "framework": PCI, "phase": "implement",
     "owner": "engineering", "due": 70, "outcome": "planned", "controls": ["10.5.1"], "after": ["segment"],
     "detail": "Route cloud and application audit logs into a retention tier with twelve months kept and three immediately available."},
    {"key": "access-review", "title": "Collect quarterly access review evidence", "framework": PCI, "phase": "collect_evidence",
     "owner": "it", "due": -6, "outcome": "in_progress", "controls": ["7.2.4"], "after": [],
     "detail": "Produce reviewer sign off for every privileged role, including justification for retained access."},
    {"key": "vendors", "title": "Close vendor assessment gaps for critical processors", "framework": SOC2, "phase": "collect_evidence",
     "owner": "alex-kennedy", "due": 21, "outcome": "blocked", "controls": [], "after": [],
     "note": "Two critical vendors have not supplied a current SOC 2 report. Procurement is waiting on signed NDAs.",
     "detail": "Obtain a current assurance report from every critical processor and record the assessment."},
    {"key": "readiness", "title": "Run internal readiness review with the GRC owner", "framework": SOC2, "phase": "readiness_review",
     "owner": "venkatesh", "due": 95, "outcome": "planned", "controls": [], "after": ["access-review", "vendors"],
     "detail": "Walk every control with its owner, confirm evidence currency, and record exceptions before the audit window opens."},
    {"key": "iso-owners", "title": "Baseline ISO Annex A control ownership", "framework": ISO, "phase": "scope",
     "owner": "priya-raman", "due": None, "outcome": "planned", "controls": [], "after": [],
     "detail": "Assign an accountable owner to every applicable Annex A control and record justified exclusions."},
]


def seed_roadmap(store: AppStore, org_id: str) -> int:
    admin = store.actor_from_user_id(org_id, "venkatesh")
    with store.read(org_id=org_id) as connection:
        frameworks = {row["id"] for row in connection.execute(
            "SELECT id FROM frameworks WHERE org_id = %s", (org_id,)
        ).fetchall()}
    existing = {item["title"]: item["id"] for item in roadmap_api.list_milestones(store, admin, org_id)}
    ids: Dict[str, int] = {}
    created = 0
    for record in MILESTONES:
        if record["title"] in existing:
            ids[str(record["key"])] = existing[str(record["title"])]
            continue
        framework_id = "%s::%s" % (record["framework"], org_id)
        due = record["due"]
        milestone = roadmap_api.create_milestone(store, admin, org_id, {
            "title": record["title"], "detail": record["detail"], "phase": record["phase"],
            "framework_id": framework_id if framework_id in frameworks else None,
            "owner_user_id": record["owner"], "due_date": _in_days(int(due)) if due is not None else None,  # type: ignore[arg-type]
            "origin": "sample",
        })
        created += 1
        ids[str(record["key"])] = milestone["id"]
        for code in record["controls"]:  # type: ignore[attr-defined]
            try:
                roadmap_api.link_control(store, admin, org_id, milestone["id"], _control(org_id, str(code)))
            except Exception:
                continue
        for key in record["after"]:  # type: ignore[attr-defined]
            if key in ids:
                roadmap_api.add_dependency(store, admin, org_id, milestone["id"], ids[key])
        outcome = record["outcome"]
        if outcome in {"in_progress", "complete"}:
            roadmap_api.start(store, admin, org_id, milestone["id"])
        if outcome == "complete":
            try:
                roadmap_api.complete(store, admin, org_id, milestone["id"])
            except Exception:
                # A catalog whose controls are not implemented leaves it in progress,
                # which is the truthful state.
                pass
        if outcome == "blocked":
            roadmap_api.block(store, admin, org_id, milestone["id"], str(record["note"]))
    return created


ASSETS: List[Dict[str, object]] = [
    {"name": "nullexpert-production", "kind": "cloud_account", "environment": "production", "source": "AWS",
     "owner": "engineering", "criticality": "critical", "internet_facing": False, "encryption": True, "reviewed": True,
     "controls": ["1.2.1", "10.2.1"],
     "description": "Primary AWS organization account hosting production workloads and shared security services."},
    {"name": "customer-data-primary", "kind": "database", "environment": "production", "source": "AWS",
     "owner": "engineering", "criticality": "critical", "internet_facing": False, "encryption": False, "reviewed": True,
     "controls": ["3.5.1"],
     "description": "Production PostgreSQL cluster holding customer account and compliance evidence metadata."},
    {"name": "nullexpert/app", "kind": "repository", "environment": "production", "source": "GitHub",
     "owner": "security", "criticality": "high", "internet_facing": False, "encryption": True, "reviewed": True,
     "controls": ["6.2.1"],
     "description": "Core application repository with protected branches and dependency scanning."},
    {"name": "payments-api", "kind": "application", "environment": "production", "source": "AWS",
     "owner": "engineering", "criticality": "critical", "internet_facing": True, "encryption": True, "reviewed": False,
     "controls": ["4.2.1"],
     "description": "Public payments API behind the managed edge. Findings recorded against it appear here."},
    {"name": "corp-device-fleet", "kind": "endpoint", "environment": "corporate", "source": "Microsoft Intune",
     "owner": "it", "criticality": "high", "internet_facing": False, "encryption": True, "reviewed": True,
     "controls": ["5.2.1"],
     "description": "Managed employee endpoint fleet with disk encryption, screen lock, and EDR."},
    {"name": "analytics-staging", "kind": "database", "environment": "staging", "source": "Snowflake",
     "owner": None, "criticality": "medium", "internet_facing": False, "encryption": True, "reviewed": False,
     "controls": [],
     "description": "Staging analytics warehouse found during an SSO review and not yet assigned an owner."},
    {"name": "nullexpert-marketing", "kind": "domain", "environment": "production", "source": "Cloudflare",
     "owner": "ben-aldridge", "criticality": "low", "internet_facing": True, "encryption": True, "reviewed": True,
     "controls": [], "out_of_scope": "Public marketing site. Holds no customer or cardholder data.",
     "description": "Public marketing property with managed DNS, CDN, and TLS."},
]


def seed_assets(store: AppStore, org_id: str) -> int:
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    existing = {asset["name"] for asset in asset_api.list_assets(store, admin, org_id)}
    created = 0
    for record in ASSETS:
        if record["name"] in existing:
            continue
        asset = asset_api.create_asset(store, admin, org_id, {
            "name": record["name"], "kind": record["kind"], "environment": record["environment"],
            "source": record["source"], "description": record["description"], "owner_user_id": record["owner"],
            "criticality": record["criticality"], "internet_facing": record["internet_facing"],
            "encryption_confirmed": record["encryption"], "origin": "sample",
        })
        created += 1
        for code in record["controls"]:  # type: ignore[attr-defined]
            try:
                asset_api.link_control(store, admin, org_id, asset["id"], _control(org_id, str(code)))
            except Exception:
                continue
        if record["reviewed"]:
            asset_api.record_review(store, admin, org_id, asset["id"], "Sample review")
        if record.get("out_of_scope"):
            asset_api.set_scope(store, approver, org_id, asset["id"], False, str(record["out_of_scope"]))
    return created


ACTIVITIES: List[Dict[str, object]] = [
    {"name": "Employee management", "responsible_group": "People", "owner": "people", "basis": "legal_obligation",
     "purpose": "Run payroll, benefits, and employment records for the workforce.",
     "subjects": ["Employees", "Contractors"], "categories": ["Identity", "Contact", "Payroll", "Health"],
     "special": True, "locations": ["United States"], "retention": "Seven years after employment ends",
     "assets": [], "vendors": [], "dpia": True, "outcome": "active"},
    {"name": "Issue resolution", "responsible_group": "Support", "owner": "dana-reed", "basis": "contract",
     "purpose": "Answer customer support requests and track them to resolution.",
     "subjects": ["Customers"], "categories": ["Contact", "Support content"], "special": False,
     "locations": ["United States", "European Union"], "retention": "Three years after the ticket closes",
     "assets": [], "vendors": ["Zendesk"], "dpia": False, "outcome": "active"},
    {"name": "Lead generation", "responsible_group": "Marketing", "owner": "ben-aldridge", "basis": "legitimate_interests",
     "purpose": "Contact prospective customers who asked for product information.",
     "subjects": ["Prospects"], "categories": ["Contact", "Company"], "special": False,
     "locations": ["United States"], "retention": "Two years without engagement",
     "assets": [], "vendors": ["Northwind Analytics"], "dpia": False, "outcome": "draft"},
    {"name": "Provide automated compliance monitoring", "responsible_group": "Engineering", "owner": "engineering",
     "basis": "contract", "purpose": "Collect configuration evidence from customer systems to operate the service.",
     "subjects": ["Customer administrators"], "categories": ["Account", "System configuration"], "special": False,
     "locations": ["United States"], "retention": "For the life of the contract plus ninety days",
     "assets": ["customer-data-primary", "nullexpert-production"], "vendors": ["Amazon Web Services"], "dpia": False, "outcome": "active"},
    {"name": "Subscription billing", "responsible_group": "Finance", "owner": None, "basis": "contract",
     "purpose": "Invoice customers and collect payment.", "subjects": ["Customers"], "categories": ["Billing"],
     "special": False, "locations": [], "retention": "", "assets": [], "vendors": [], "dpia": False, "outcome": "draft"},
]


def seed_privacy(store: AppStore, org_id: str) -> int:
    from src.appstore import documents as document_api

    admin = store.actor_from_user_id(org_id, "venkatesh")
    privacy_officer = store.actor_from_user_id(org_id, "privacy")
    existing = {item["name"] for item in privacy_api.list_activities(store, admin, org_id)}
    with store.read(org_id=org_id) as connection:
        vendors = {row["name"]: row["id"] for row in connection.execute(
            "SELECT id, name FROM vendors WHERE org_id = %s", (org_id,)
        ).fetchall()}
        assets = {row["name"]: row["id"] for row in connection.execute(
            "SELECT id, name FROM assets WHERE org_id = %s", (org_id,)
        ).fetchall()}
        dpia = connection.execute(
            "SELECT id FROM documents WHERE org_id = %s AND title = %s", (org_id, "Workforce data protection impact assessment")
        ).fetchone()
    dpia_id = dpia["id"] if dpia else None
    created = 0
    for record in ACTIVITIES:
        if record["name"] in existing:
            continue
        if record["dpia"] and dpia_id is None:
            document = document_api.create_document(store, privacy_officer, org_id, {
                "title": "Workforce data protection impact assessment", "category": "Assessment",
                "owner_user_id": "privacy", "content": "Assessment of payroll and health data processing, with safeguards.",
                "source_name": "dpia-workforce-2026.pdf", "origin": "sample",
                "description": "Sample assessment seeded for demonstration.",
            })
            document_api.activate(store, privacy_officer, org_id, document["id"])
            dpia_id = document["id"]
        activity = privacy_api.create_activity(store, admin, org_id, {
            "name": record["name"], "purpose": record["purpose"], "lawful_basis": record["basis"],
            "data_subjects": record["subjects"], "data_categories": record["categories"],
            "special_categories": record["special"], "locations": record["locations"], "retention": record["retention"],
            "responsible_group": record["responsible_group"], "owner_user_id": record["owner"],
            "assessment_document_id": dpia_id if record["dpia"] else None, "origin": "sample",
        })
        created += 1
        for name in record["assets"]:  # type: ignore[attr-defined]
            if name in assets:
                privacy_api.link_asset(store, admin, org_id, activity["id"], assets[name])
        for name in record["vendors"]:  # type: ignore[attr-defined]
            if name in vendors:
                privacy_api.link_vendor(store, admin, org_id, activity["id"], vendors[name])
        if record["outcome"] == "active":
            privacy_api.activate(store, privacy_officer, org_id, activity["id"])
    return created


def seed_program(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. Existing rows are left alone so edits survive a re-seed."""
    return {
        "ai_systems": seed_ai_systems(store, org_id),
        "milestones": seed_roadmap(store, org_id),
        "assets": seed_assets(store, org_id),
        "processing_activities": seed_privacy(store, org_id),
    }


PURGE_TABLES = ("ai_systems", "roadmap_milestones", "processing_activities", "assets", "custom_tests")
