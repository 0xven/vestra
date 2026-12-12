"""Sample incident records, tagged origin='sample' (see seed_soc2.py).

Four incidents at four points of the lifecycle, so every state, gate, and
derived figure on the page has something to show: a closed security incident
with its review, a significant availability incident waiting on its review, an
open security event, and a fresh report awaiting triage.

The records are written straight to the tables rather than through the domain
module, because a sample has to sit in the past (a person cannot report an
incident that was reported two months ago) and the module stamps reports with
the current time. Each record keeps the module's rules: timestamps in order,
and every gate the incident has passed satisfied. The dates are relative to
the day the sample is seeded, so the derived figures (the 90 day mean time to
contain, the overdue triage) stay meaningful.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore.incidents import next_seq
from src.appstore.store import Actor, AppStore

# Deleting an incident cascades to its timeline notes.
PURGE_TABLES: Tuple[str, ...] = ("incidents",)


def _fmt(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _records(now: datetime) -> List[Dict[str, Any]]:
    def at(detected: datetime, **offset: float) -> str:
        return _fmt(detected + timedelta(**offset))

    closed_detected = now - timedelta(days=62)
    outage_detected = now - timedelta(days=19)
    event_detected = now - timedelta(days=3)
    report_detected = now - timedelta(hours=29)

    return [
        {
            "title": "Credential phishing reached the finance mailbox",
            "description": "A finance colleague entered their password on a lookalike sign-in page "
                           "after an invoice email, then told the security team.",
            "suggested_severity": "high", "severity": "high", "category": "security",
            "classification": "security_incident",
            "classification_rationale": "A finance user entered credentials on a lookalike sign-in page, "
                                        "so an account was exposed.",
            "status": "closed", "detected_at": _fmt(closed_detected),
            "reported_at": at(closed_detected, minutes=30), "reported_by": ["ben-aldridge", "dana-reed"],
            "owner": ["priya-raman", "security"], "triaged_at": at(closed_detected, hours=2),
            "contained_at": at(closed_detected, hours=4),
            "containment_summary": "Reset the account password, revoked active sessions, and blocked the "
                                   "sending domain at the mail gateway.",
            "resolved_at": at(closed_detected, hours=30),
            "root_cause": "Phishing-resistant sign-in was not enforced for finance staff, and the lookalike "
                          "domain was newly registered so reputation filters did not flag it.",
            "resolution_summary": "Enforced phishing-resistant multi-factor sign-in for finance, added the "
                                  "domain to the block list, and reviewed sign-in logs for the exposed window. "
                                  "No data access was found.",
            "closed_at": at(closed_detected, days=6), "closed_by": ["alex-kennedy", "venkatesh"],
            "customer_impact": "None identified. No customer data was accessed.",
            "customer_notification_required": 0, "customers_notified_at": None,
            "regulators_notification_required": 0, "regulators_notified_at": None,
            "post_incident_review": "What went well: the report came within an hour and containment took under "
                                    "five hours. To improve: finance was not covered by the phishing-resistant "
                                    "sign-in rollout. Actions: extend the rollout to every group, run a monthly "
                                    "phishing exercise, and review gateway rules for newly registered domains.",
            "post_incident_review_at": at(closed_detected, days=5),
            "significant": 0, "affected_systems": "Microsoft 365 mailbox, finance workstation",
            "vendor": None,
            "updates": [
                (["priya-raman", "security"], dict(hours=2, minutes=10),
                 "Confirmed one finance account entered credentials. Sessions revoked and password reset."),
                (["priya-raman", "security"], dict(hours=26),
                 "Sign-in logs reviewed for the exposed window. No access from outside the user's usual locations."),
                (["alex-kennedy", "venkatesh"], dict(days=5, hours=2),
                 "Post-incident review held with finance and IT. Actions agreed and assigned."),
            ],
        },
        {
            "title": "Payments API outage during a provider failover",
            "description": "Card payments failed in the primary region while traffic failed over to the standby "
                           "region. Alerts fired, and the engineering on-call took over.",
            "suggested_severity": "critical", "severity": "critical", "category": "availability",
            "classification": "security_incident",
            "classification_rationale": "A production service failed to meet its availability commitment to "
                                        "customers, which is an incident under the availability criteria.",
            "status": "resolved", "detected_at": _fmt(outage_detected),
            "reported_at": at(outage_detected, minutes=10), "reported_by": ["engineering", "venkatesh"],
            "owner": ["engineering", "priya-raman"], "triaged_at": at(outage_detected, minutes=25),
            "contained_at": at(outage_detected, hours=1, minutes=30),
            "containment_summary": "Moved traffic to the standby region by hand after the automatic failover stalled.",
            "resolved_at": at(outage_detected, hours=6),
            "root_cause": "A failover runbook step relied on a certificate that had expired in the standby "
                          "region, so traffic could not be served there until it was replaced.",
            "resolution_summary": "Renewed the certificate, added expiry monitoring for every standby region, "
                                  "and repeated the failover in a test window.",
            "closed_at": None, "closed_by": None,
            "customer_impact": "Card payments failed for about 40 minutes for customers served by the primary region.",
            "customer_notification_required": 1, "customers_notified_at": at(outage_detected, hours=2),
            "regulators_notification_required": 0, "regulators_notified_at": None,
            "post_incident_review": "", "post_incident_review_at": None,
            "significant": 1, "affected_systems": "payments-api (production), regional load balancer",
            "vendor": "Amazon Web Services",
            "updates": [
                (["engineering", "venkatesh"], dict(minutes=40),
                 "Standby region is serving traffic. Primary region still failing health checks."),
                (["priya-raman", "venkatesh"], dict(hours=2),
                 "Status page updated and affected customers emailed."),
                (["engineering", "venkatesh"], dict(hours=6),
                 "Certificate renewed and failover repeated successfully. Review to be scheduled."),
            ],
        },
        {
            "title": "Spike of failed sign-ins from one network range",
            "description": "The identity provider logged several hundred failed sign-ins against staff accounts "
                           "from one hosting provider's address range over two hours.",
            "suggested_severity": "medium", "severity": "medium", "category": "security",
            "classification": "security_event",
            "classification_rationale": "Rate limits blocked the attempts and no account was accessed, so this is "
                                        "an event to watch rather than a confirmed incident.",
            "status": "triaged", "detected_at": _fmt(event_detected),
            "reported_at": at(event_detected, minutes=20), "reported_by": ["it", "security"],
            "owner": ["priya-raman", "security"], "triaged_at": at(event_detected, hours=3),
            "contained_at": None, "containment_summary": "", "resolved_at": None, "root_cause": "",
            "resolution_summary": "", "closed_at": None, "closed_by": None,
            "customer_impact": "", "customer_notification_required": 0, "customers_notified_at": None,
            "regulators_notification_required": 0, "regulators_notified_at": None,
            "post_incident_review": "", "post_incident_review_at": None,
            "significant": 0, "affected_systems": "Identity provider sign-in",
            "vendor": None,
            "updates": [
                (["priya-raman", "security"], dict(hours=4),
                 "Blocked the address range at the identity provider. Watching for the attempts to move elsewhere."),
            ],
        },
        {
            "title": "Unexpected sign-in approval prompts on my phone",
            "description": "I was asked to approve a sign-in on my phone that I did not start, three times, "
                           "around lunchtime. I declined each one.",
            "suggested_severity": "low", "severity": None, "category": "security",
            "classification": None, "classification_rationale": "",
            "status": "reported", "detected_at": _fmt(report_detected),
            "reported_at": _fmt(now - timedelta(hours=28)), "reported_by": ["dana-reed", "ben-aldridge"],
            "owner": None, "triaged_at": None, "contained_at": None, "containment_summary": "",
            "resolved_at": None, "root_cause": "", "resolution_summary": "", "closed_at": None, "closed_by": None,
            "customer_impact": "", "customer_notification_required": 0, "customers_notified_at": None,
            "regulators_notification_required": 0, "regulators_notified_at": None,
            "post_incident_review": "", "post_incident_review_at": None,
            "significant": 0, "affected_systems": "", "vendor": None, "updates": [],
        },
    ]


def _user(connection, org_id: str, candidates: Optional[List[str]]) -> Optional[str]:
    """The first of `candidates` that is a person in this workspace."""
    for user_id in candidates or []:
        if connection.execute("SELECT 1 FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone():
            return user_id
    return None


def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent: an incident whose title is already recorded is left alone."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    created = notes = 0
    with store.write(
        Actor.system(), "seed.incidents", "system", "seed", org_id=org_id, summary="Seeded sample incidents"
    ) as connection:
        existing = {row["title"] for row in connection.execute(
            "SELECT title FROM incidents WHERE org_id = %s", (org_id,)
        ).fetchall()}
        for record in _records(now):
            if record["title"] in existing:
                continue
            reporter = _user(connection, org_id, record["reported_by"])
            if reporter is None:
                # No sample people in this workspace: nobody to have reported it.
                continue
            vendor_id = None
            if record["vendor"]:
                match = connection.execute(
                    "SELECT id FROM vendors WHERE name = %s AND org_id = %s", (record["vendor"], org_id)
                ).fetchone()
                vendor_id = match["id"] if match else None
            seq = next_seq(connection, org_id)
            last_touch = max(
                value for value in (
                    record["reported_at"], record["triaged_at"], record["contained_at"], record["resolved_at"],
                    record["closed_at"],
                ) if value
            )
            incident_id = connection.execute(
                "INSERT INTO incidents (org_id, seq, title, description, suggested_severity, severity, category, "
                "classification, classification_rationale, status, detected_at, reported_at, reported_by, "
                "owner_user_id, triaged_at, contained_at, containment_summary, resolved_at, root_cause, "
                "resolution_summary, closed_at, closed_by, customer_impact, customer_notification_required, "
                "customers_notified_at, regulators_notification_required, regulators_notified_at, "
                "post_incident_review, post_incident_review_at, significant, affected_systems, related_vendor_id, "
                "origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, "
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'sample', %s, %s) RETURNING id",
                (
                    org_id, seq, record["title"], record["description"], record["suggested_severity"],
                    record["severity"], record["category"], record["classification"],
                    record["classification_rationale"], record["status"], record["detected_at"],
                    record["reported_at"], reporter, _user(connection, org_id, record["owner"]),
                    record["triaged_at"], record["contained_at"], record["containment_summary"],
                    record["resolved_at"], record["root_cause"], record["resolution_summary"],
                    record["closed_at"], _user(connection, org_id, record["closed_by"]) if record["closed_by"] else None,
                    record["customer_impact"], record["customer_notification_required"],
                    record["customers_notified_at"], record["regulators_notification_required"],
                    record["regulators_notified_at"], record["post_incident_review"],
                    record["post_incident_review_at"], record["significant"], record["affected_systems"], vendor_id,
                    record["reported_at"], last_touch,
                ),
            ).fetchone()["id"]
            created += 1
            detected = datetime.strptime(record["detected_at"], "%Y-%m-%dT%H:%M:%SZ")
            for authors, offset, text in record["updates"]:
                author = _user(connection, org_id, authors)
                connection.execute(
                    "INSERT INTO incident_updates (org_id, incident_id, author_user_id, kind, note, created_at) "
                    "VALUES (%s, %s, %s, 'note', %s, %s)",
                    (org_id, incident_id, author, text, _fmt(detected + timedelta(**offset))),
                )
                notes += 1
    return {"incidents": created, "incident_updates": notes}
