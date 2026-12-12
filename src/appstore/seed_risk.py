"""Sample risk operations records: vulnerabilities, vendors, risks."""

from datetime import datetime, timedelta, timezone
from typing import Dict

from src.appstore import risks as risk_api
from src.appstore import vendors as vendor_api
from src.appstore import vulnerabilities as vuln_api
from src.appstore.store import Actor, AppStore, utc_now


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


#  `days_ago` is chosen relative to the severity window so the seeded register has
#  a realistic mix of on-track, due-soon, and breached findings.
FINDINGS = [
    {"identifier": "CVE-2026-21841", "title": "Remote code execution in image processing library",
     "component": "libwebp 1.3.2", "asset": "payments-api (prod)", "source": "Amazon Web Services",
     "severity": "critical", "days_ago": 2, "owner": "engineering", "control": "6.3.1",
     "remediation": "Upgrade to libwebp 1.4.1 and redeploy the affected container images.",
     "outcome": "in_progress"},
    {"identifier": "KLR-2026-0051", "title": "Publicly reachable management port",
     "component": "security group sg-0f21", "asset": "bastion (prod)", "source": "Amazon Web Services",
     "severity": "critical", "days_ago": 9, "owner": "security", "control": "1.3.1",
     "remediation": "", "outcome": "open"},
    {"identifier": "CVE-2026-19003", "title": "Certificate validation bypass",
     "component": "openssl 3.0.11", "asset": "ledger-worker (prod)", "source": "Amazon Web Services",
     "severity": "high", "days_ago": 1, "owner": "engineering", "control": "4.2.1",
     "remediation": "Patch to openssl 3.0.14 in the base image and rebuild dependent services.",
     "outcome": "open"},
    {"identifier": "CVE-2026-15522", "title": "Privilege escalation in container runtime",
     "component": "containerd 1.7.9", "asset": "cluster-nodes (prod)", "source": "CrowdStrike",
     "severity": "high", "days_ago": 25, "owner": "it", "control": None,
     "remediation": "Roll the node pool onto the patched runtime during the next maintenance window.",
     "outcome": "in_progress"},
    {"identifier": "KLR-2026-0047", "title": "Endpoint agent out of date",
     "component": "endpoint agent 7.12", "asset": "12 workstations", "source": "CrowdStrike",
     "severity": "high", "days_ago": 34, "owner": "it", "control": "5.2.1",
     "remediation": "Push the current agent build and confirm a healthy check in.",
     "outcome": "resolved"},
    {"identifier": "KLR-2026-0043", "title": "Cross site scripting in admin console",
     "component": "internal admin UI", "asset": "admin-console (staging)", "source": "Static analysis",
     "severity": "medium", "days_ago": 49, "owner": "engineering", "control": "6.2.1",
     "remediation": "", "outcome": "open"},
    {"identifier": "CVE-2026-11288", "title": "Denial of service in JSON parser",
     "component": "fastjson 2.0.44", "asset": "reporting-service (prod)", "source": "Amazon Web Services",
     "severity": "medium", "days_ago": 82, "owner": "engineering", "control": None,
     "remediation": "", "outcome": "deferred",
     "reason": "The parser is not exposed to untrusted input. Compensating control recorded."},
    {"identifier": "KLR-2026-0018", "title": "Verbose error response leaks stack trace",
     "component": "reporting-service", "asset": "reporting-service (prod)", "source": "Static analysis",
     "severity": "low", "days_ago": 124, "owner": "engineering", "control": None,
     "remediation": "Return a generic error body in production and keep detail in server side logs.",
     "outcome": "verified"},
    {"identifier": "KLR-2026-0009", "title": "Dependency pin missing in the build pipeline",
     "component": "build pipeline", "asset": "ci (shared)", "source": "Static analysis",
     "severity": "low", "days_ago": 164, "owner": "engineering", "control": None,
     "remediation": "", "outcome": "false_positive",
     "reason": "The lock file is committed. The scanner read a vendored fixture."},
]

VENDORS = [
    {"name": "Amazon Web Services", "category": "Cloud provider", "criticality": "critical",
     "data": ["Customer records", "Account data", "Logs"], "subprocessor": True,
     "security_owner": "engineering", "business_owner": "venkatesh",
     "document": "External penetration test report 2026", "stage": "active"},
    {"name": "Ridgeline Audit", "category": "Assurance", "criticality": "medium",
     "data": ["Evidence extracts"], "subprocessor": False,
     "security_owner": "alex-kennedy", "business_owner": "venkatesh",
     "document": None, "stage": "active"},
    {"name": "CrowdStrike", "category": "Endpoint security", "criticality": "high",
     "data": ["Device telemetry"], "subprocessor": False,
     "security_owner": "it", "business_owner": "it",
     "document": "Anti-malware deployment report", "stage": "active"},
    {"name": "Northwind Analytics", "category": "Analytics", "criticality": "high",
     "data": ["Customer contact data", "Usage events"], "subprocessor": True,
     "security_owner": "priya-raman", "business_owner": "alex-kennedy",
     "document": None, "stage": "prospective",
     "findings": [
         {"title": "No independent assurance report available", "severity": "high",
          "detail": "The vendor has not completed a SOC 2 Type II examination."},
         {"title": "Subprocessor list is not published", "severity": "medium",
          "detail": "Downstream processors are named on request only."},
     ]},
    {"name": "Zendesk", "category": "Support", "criticality": "medium",
     "data": ["Customer contact data", "Support content"], "subprocessor": True,
     "security_owner": "alex-kennedy", "business_owner": "people",
     "document": None, "stage": "prospective"},
]

RISKS = [
    {"scenario": "Unauthorized access to the cardholder data environment",
     "description": "An attacker reaches account data through a compromised administrative credential.",
     "category": "Security", "owner": "security", "inherent": (4, 5), "residual": (2, 5),
     "treatment": "mitigate", "plan": "Enforce MFA on all administrative access, restrict standing privilege, and review access quarterly.",
     "controls": ["8.4.2", "7.2.4"], "outcome": "approved"},
    {"scenario": "Extended outage of a critical cloud region",
     "description": "A regional failure at the primary cloud provider interrupts the payments service.",
     "category": "Operational", "owner": "engineering", "inherent": (3, 5), "residual": (2, 4),
     "treatment": "mitigate", "plan": "Multi region failover for the payments path with quarterly restore testing.",
     "controls": ["12.10.1"], "vendors": ["amazon-web-services"], "outcome": "approved"},
    {"scenario": "Third party processor mishandles customer contact data",
     "description": "A subprocessor without independent assurance exposes customer contact details.",
     "category": "Third party", "owner": "priya-raman", "inherent": (3, 4), "residual": (3, 4),
     "treatment": "accept", "plan": "Continue with contractual protections while assurance is obtained.",
     "controls": ["12.8.4"], "vendors": ["northwind-analytics"], "outcome": "in_review"},
    {"scenario": "Unpatched dependency exploited in a production service",
     "description": "A known vulnerability in a third party library is exploited before remediation.",
     "category": "Security", "owner": "engineering", "inherent": (4, 4), "residual": (2, 4),
     "treatment": "mitigate", "plan": "Automated dependency scanning with severity based remediation windows.",
     "controls": ["6.3.1"], "outcome": "approved"},
    {"scenario": "Loss of a key person in the security function",
     "description": "Concentrated knowledge leaves the organization with no documented handover.",
     "category": "Operational", "owner": "venkatesh", "inherent": (3, 3), "residual": (2, 3),
     "treatment": "mitigate", "plan": "Document runbooks and cross train a second owner for every control area.",
     "controls": [], "outcome": "draft"},
]

PCI = "pci-dss-4"


def seed_risk(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. Existing rows are left alone."""
    system = Actor.system()
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    created = {"vulnerabilities": 0, "vendors": 0, "vendor_findings": 0, "risks": 0}

    existing = {(item["identifier"], item["asset"]) for item in vuln_api.list_findings(store, admin, org_id)}
    for record in FINDINGS:
        if (record["identifier"], record["asset"]) in existing:
            continue
        owner = store.actor_from_user_id(org_id, record["owner"])
        finding = vuln_api.create_finding(store, owner, org_id, {
            "identifier": record["identifier"], "title": record["title"], "component": record["component"],
            "asset": record["asset"], "source": record["source"], "severity": record["severity"],
            "owner_user_id": record["owner"], "remediation": record["remediation"],
            "control_id": ("%s-%s::%s" % (PCI, record["control"], org_id)) if record["control"] else None,
            "discovered_at": _ago(int(record["days_ago"])), "origin": "sample",
        })
        created["vulnerabilities"] += 1
        outcome = record["outcome"]
        if outcome == "open":
            continue
        if outcome in {"in_progress", "resolved", "verified"}:
            vuln_api.start(store, owner, org_id, finding["id"])
        if outcome in {"resolved", "verified"}:
            vuln_api.resolve(store, owner, org_id, finding["id"])
        if outcome == "verified":
            vuln_api.verify(store, owner, org_id, finding["id"])
        if outcome == "deferred":
            vuln_api.defer(store, approver, org_id, finding["id"], record["reason"])
        if outcome == "false_positive":
            vuln_api.dismiss(store, approver, org_id, finding["id"], record["reason"])

    existing_vendors = {item["name"] for item in vendor_api.list_vendors(store, admin, org_id, include_terminated=True)}
    documents_by_title = {}
    with store.read(org_id=org_id) as connection:
        for row in connection.execute("SELECT id, title FROM documents").fetchall():
            documents_by_title[row["title"]] = row["id"]

    for record in VENDORS:
        if record["name"] in existing_vendors:
            continue
        vendor = vendor_api.create_vendor(store, admin, org_id, {
            "name": record["name"], "category": record["category"], "criticality": record["criticality"],
            "data_access": record["data"], "is_subprocessor": record["subprocessor"],
            "security_owner_user_id": record["security_owner"],
            "business_owner_user_id": record["business_owner"], "origin": "sample",
        })
        created["vendors"] += 1
        for finding in record.get("findings", []):
            vendor_api.add_finding(store, admin, org_id, vendor["id"], finding)
            created["vendor_findings"] += 1

        document_id = documents_by_title.get(record["document"]) if record["document"] else None
        if record["stage"] == "active":
            if document_id:
                vendor_api.link_document(store, admin, org_id, vendor["id"], document_id)
                vendor_api.start_assessment(store, admin, org_id, vendor["id"])
                vendor_api.complete_assessment(store, admin, org_id, vendor["id"], "Independent assurance reviewed and accepted.")
            elif record["criticality"] in vendor_api.ASSESSMENT_REQUIRED:
                # Cannot go live without assurance, which is the point of the rule.
                continue
            try:
                vendor_api.activate(store, admin, org_id, vendor["id"])
            except Exception:
                continue

    if not risk_api.list_risks(store, admin, org_id, include_closed=True):
        for record in RISKS:
            owner = store.actor_from_user_id(org_id, record["owner"])
            risk = risk_api.create_risk(store, owner, org_id, {
                "scenario": record["scenario"], "description": record["description"],
                "category": record["category"], "owner_user_id": record["owner"], "origin": "sample",
            })
            created["risks"] += 1
            risk_api.update_risk(store, owner, org_id, risk["id"], {
                "inherent_likelihood": record["inherent"][0], "inherent_impact": record["inherent"][1],
                "residual_likelihood": record["residual"][0], "residual_impact": record["residual"][1],
                "treatment": record["treatment"], "treatment_plan": record["plan"],
                "acceptance_note": ("Contractual protections and monitoring accepted by the risk owner."
                                    if record["treatment"] == "accept" else ""),
            })
            for code in record.get("controls", []):
                try:
                    risk_api.link_control(store, owner, org_id, risk["id"], "%s-%s" % (PCI, code))
                except Exception:
                    continue
            for vendor_id in record.get("vendors", []):
                try:
                    risk_api.link_vendor(store, owner, org_id, risk["id"], vendor_id)
                except Exception:
                    continue
            if record["outcome"] == "draft":
                continue
            risk_api.submit(store, owner, org_id, risk["id"])
            if record["outcome"] == "approved":
                reviewer = approver if owner.user_id != approver.user_id else admin
                risk_api.approve(store, reviewer, org_id, risk["id"])

    return created
