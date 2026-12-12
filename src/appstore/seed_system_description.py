"""Sample system description records, tagged origin='sample' (see seed_soc2.py).

The text is short and describes a fictional service, so nobody mistakes it for
a real description. Sections go through the same save, submit, and approve
rules as a person's would: Priya Raman writes and submits, Alex Kennedy
approves some of them, and the rest are left as drafts or in review.

The sample vendors come from `seed_risk.py`; the subservice organizations point
at two of them. The Amazon Web Services subservice organization has a current
SOC 2 Type 2 report on file, so its report state reads `current`; the second
vendor has none, so it reads `none`. The report row carries no stored bytes
(the sample seed has no file store), so it is listed but cannot be downloaded.
"""

import hashlib
from datetime import date, datetime, timedelta, timezone
from typing import Dict, Tuple

from src.appstore import system_description as api
from src.appstore.store import Actor, AppStore

# Tables holding this feature's sample rows, in delete order. `soc2_csocs` has no
# origin column: its rows go with their subservice organization (ON DELETE CASCADE).
PURGE_TABLES: Tuple[str, ...] = (
    "soc2_system_changes", "soc2_subservice_orgs", "soc2_cuecs", "system_description_sections",
)

AUTHOR = "priya-raman"
APPROVER = "alex-kennedy"
SAMPLE_NOTE = "This is sample text about a fictional service."

# (section, text, how far the sample takes it): "approved", "in_review", or "draft".
SECTION_TEXT = (
    ("DC1", "The sample company provides a hosted invoicing and ledger service to small business customers. "
            "Customers use a web application and an API to create invoices, record payments, and export statements. "
            + SAMPLE_NOTE, "approved"),
    ("DC2", "The sample company commits to 99.9 percent monthly availability of the web application, to encrypt "
            "customer data in transit and at rest, and to tell affected customers about a confirmed security incident "
            "within 72 hours. System requirements include single sign-on for staff, logged administrator access, and "
            "tested backups. " + SAMPLE_NOTE, "approved"),
    ("DC3", "Infrastructure is a set of container clusters in one cloud provider account. Software is the web "
            "application, the API, and background workers. People are the engineering, support, and security teams. "
            "Procedures cover change management, access reviews, and incident response. Data is customer account and "
            "invoice data. The production environment and the corporate identity provider are inside the boundary; the "
            "marketing website is outside it. " + SAMPLE_NOTE, "in_review"),
    ("DC4", "No incident during the sample period caused a significant failure to meet the commitments in DC2. "
            + SAMPLE_NOTE, "draft"),
    ("DC5", "This description covers the Security category and the Availability category. The control matrix lists "
            "the controls that address each criterion. " + SAMPLE_NOTE, "draft"),
    ("DC6", "The service was designed on the assumption that customers operate the controls listed below. "
            + SAMPLE_NOTE, "draft"),
    ("DC7", "The sample company uses the carve-out method for its cloud hosting provider and the inclusive method for "
            "its endpoint security vendor. " + SAMPLE_NOTE, "draft"),
)

CUECS = (
    {"description": "Customers are responsible for keeping their own user accounts, passwords, and API keys secure, "
                    "and for removing access for people who leave.", "criteria": ["CC6.1", "CC6.2"]},
    {"description": "Customers are responsible for reviewing the permissions they give to their own users in the "
                    "application.", "criteria": ["CC6.3"]},
    {"description": "Customers are responsible for telling the sample company promptly about suspected unauthorized "
                    "use of their accounts.", "criteria": ["CC7.3"]},
)

# vendor name, services, method, criteria, monitoring approach, CSOCs (description, criteria).
SUBSERVICE_ORGS = (
    {
        "vendor": "Amazon Web Services",
        "services_provided": "Hosts the production infrastructure: compute, storage, and the physical and network "
                             "security of the data centers.",
        "method": "carve_out",
        "criteria": ["CC6.4", "CC6.6", "A1.2"],
        "monitoring_approach": "Annual review of the provider's SOC 2 Type 2 report and bridge letter, with follow-up "
                               "on any exception that affects the sample company.",
        "csocs": (
            ("The provider restricts physical access to the data centers to authorized personnel.", ["CC6.4"]),
            ("The provider operates environmental protections and backup power for the data centers.", ["A1.2"]),
        ),
        "report": {"title": "Sample SOC 2 Type 2 report (fictional)", "days_valid": 200},
    },
    {
        "vendor": "CrowdStrike",
        "services_provided": "Provides the endpoint security agent and its cloud console for company workstations.",
        "method": "inclusive",
        "criteria": ["CC6.8", "CC7.1"],
        "monitoring_approach": "Quarterly review of the console's coverage report by IT operations.",
        "csocs": (),
        "report": None,
    },
)

CHANGES = (
    {"days_ago": 75, "title": "Moved the API to a new container cluster",
     "description": "The API service moved to a new cluster with the same network controls and the same access "
                    "reviews. Rollback was tested before cutover.", "criteria": ["CC8.1"]},
    {"days_ago": 30, "title": "Changed the single sign-on provider",
     "description": "Staff sign-in moved to a new identity provider. Multi-factor authentication stayed required and "
                    "access was re-reviewed after the move.", "criteria": ["CC6.1", "CC6.2"]},
)


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _seed_sections(store: AppStore, org_id: str) -> int:
    author = store.actor_from_user_id(org_id, AUTHOR)
    approver = store.actor_from_user_id(org_id, APPROVER)
    with store.read(org_id=org_id) as connection:
        present = {row["section_id"] for row in connection.execute(
            "SELECT section_id FROM system_description_sections WHERE org_id = %s", (org_id,)
        ).fetchall()}
    created = 0
    for section_id, text, stage in SECTION_TEXT:
        if section_id in present:
            continue
        api.save_section(store, author, org_id, section_id, text, origin="sample")
        created += 1
        if stage in {"in_review", "approved"}:
            api.submit_section(store, author, org_id, section_id)
        if stage == "approved":
            api.approve_section(store, approver, org_id, section_id)
    return created


def _seed_cuecs(store: AppStore, org_id: str) -> int:
    author = store.actor_from_user_id(org_id, AUTHOR)
    with store.read(org_id=org_id) as connection:
        if connection.execute("SELECT 1 FROM soc2_cuecs WHERE org_id = %s LIMIT 1", (org_id,)).fetchone():
            return 0
    for record in CUECS:
        api.create_cuec(store, author, org_id, {**record, "origin": "sample"})
    return len(CUECS)


def _seed_report(store: AppStore, org_id: str, vendor_id: str, title: str, days_valid: int) -> None:
    """A sample vendor report row, dated so it reads as current. The digest names the
    sample text and no bytes are stored, so the row can be listed but not downloaded."""
    digest = hashlib.sha256(("sample-vendor-report:%s:%s" % (org_id, vendor_id)).encode("utf-8")).hexdigest()
    with store.write(
        Actor.system(), "seed.vendor_file", "vendor", vendor_id, org_id=org_id,
        summary="Added a sample vendor report row", detail={"title": title},
    ) as connection:
        connection.execute(
            "INSERT INTO vendor_files (org_id, vendor_id, kind, title, sha256, size_bytes, content_type, filename, "
            "valid_until, uploaded_by_user_id, uploaded_at) "
            "VALUES (%s, %s, 'soc2_type2', %s, %s, 1024, 'application/pdf', 'sample-soc2-type2-report.pdf', %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (org_id, vendor_id, title, digest, _today() + timedelta(days=days_valid), None,
             (datetime.now(timezone.utc) - timedelta(days=20)).isoformat(timespec="seconds").replace("+00:00", "Z")),
        )


def _seed_subservice_orgs(store: AppStore, org_id: str) -> Dict[str, int]:
    author = store.actor_from_user_id(org_id, AUTHOR)
    counts = {"soc2_subservice_orgs": 0, "soc2_csocs": 0}
    for record in SUBSERVICE_ORGS:
        with store.read(org_id=org_id) as connection:
            vendor = connection.execute(
                "SELECT id FROM vendors WHERE org_id = %s AND name = %s", (org_id, record["vendor"])
            ).fetchone()
            recorded = vendor is not None and connection.execute(
                "SELECT 1 FROM soc2_subservice_orgs WHERE org_id = %s AND vendor_id = %s", (org_id, vendor["id"])
            ).fetchone()
        if vendor is None or recorded:
            continue
        if record["report"]:
            _seed_report(store, org_id, vendor["id"], record["report"]["title"], record["report"]["days_valid"])
        created = api.create_subservice_org(store, author, org_id, {
            "vendor_id": vendor["id"], "services_provided": record["services_provided"], "method": record["method"],
            "criteria": record["criteria"], "monitoring_approach": record["monitoring_approach"], "origin": "sample",
        })
        counts["soc2_subservice_orgs"] += 1
        for description, criteria in record["csocs"]:
            api.add_csoc(store, author, org_id, created["id"], {"description": description, "criteria": criteria})
            counts["soc2_csocs"] += 1
    return counts


def _seed_changes(store: AppStore, org_id: str) -> int:
    author = store.actor_from_user_id(org_id, AUTHOR)
    with store.read(org_id=org_id) as connection:
        if connection.execute("SELECT 1 FROM soc2_system_changes WHERE org_id = %s LIMIT 1", (org_id,)).fetchone():
            return 0
    for record in CHANGES:
        api.create_change(store, author, org_id, {
            "changed_on": (_today() - timedelta(days=record["days_ago"])).isoformat(), "title": record["title"],
            "description": record["description"], "criteria": record["criteria"], "origin": "sample",
        })
    return len(CHANGES)


def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. A record that is already there, including one a person wrote, is left alone."""
    counts: Dict[str, int] = {}
    # The registers go first: a register write returns its section to draft, and
    # the sections are written, submitted, and approved last, so they end as seeded.
    counts["soc2_cuecs"] = _seed_cuecs(store, org_id)
    counts.update(_seed_subservice_orgs(store, org_id))
    counts["soc2_system_changes"] = _seed_changes(store, org_id)
    counts["system_description_sections"] = _seed_sections(store, org_id)
    return counts
