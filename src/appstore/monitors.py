"""Control monitors: tests evaluated on read over the organization's own records.

A monitor is a rule over NullExpert's registers (policies, personnel, tasks,
access requests, vendors, risks, vulnerabilities, assets, controls). It is
declared once in `MONITORS` with the criteria it gives evidence for, and it is
evaluated every time it is read. Nothing here is stored, so a monitor cannot
drift from the records it describes.

A result is `{id, title, status, population, failing, failing_count,
sample_based, evaluated_at}`:

    status        "passing" when the population is not empty and nothing fails,
                  "failing" when something fails, "no_data" when the
                  population is empty
    population    how many records the rule was applied to
    failing       up to `MAX_FAILING` items, each `{kind, id, label, reason}`
    failing_count how many items fail in all (the list is capped)
    sample_based  true when any record the verdict depends on is sample data

Truth boundary (KLR-099): a monitor counts as proof for the controls it maps to
only when `is_proof(result)`: passing, a non-empty population, and not
sample-based. An empty or sample-backed monitor proves nothing, the same way a
demo check run proves nothing.

Adding a monitor is one new entry in `MONITORS` plus its `check` function. A
check receives an open connection, the org id, and one `now` for the whole
evaluation, and returns an `Evaluation`. Evaluate every monitor once per
request, in one read transaction (`evaluate_all`), never once per control.

Monitors over incidents, business continuity exercises and access reviews are
declared the same way as every other: one `Monitor(...)` entry in `MONITORS`
and one check function. Nothing else changes: the routes, the control objects'
`monitors` list, and the proof rule in `controls.py` all read `MONITORS`.

Each check reads only the registers it names and only rows of its own org, so
a monitor can say what is recorded here and nothing about other systems.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from src.appstore import continuity, incidents, vendor_files, vulnerabilities
from src.appstore.errors import NotFoundError, PermissionError_
from src.appstore.store import Actor, AppStore
from src.brand import PRODUCT_NAME

MAX_FAILING = 50
#  "Within 12 months" for every annual rule below.
ANNUAL_MONTHS = 12

PASSING, FAILING, NO_DATA = "passing", "failing", "no_data"


# ---------------------------------------------------------------------- shapes


@dataclass(frozen=True)
class Evaluation:
    """What one check found, before it is shaped into a result."""

    population: int
    failing: Tuple[Dict[str, str], ...]
    sample_based: bool


@dataclass(frozen=True)
class Monitor:
    id: str
    title: str
    #  Exactly what is evaluated: the registers read, the rule, and what is left out.
    description: str
    #  Why the monitor is evidence for each criterion it maps to.
    rationale: str
    #  {"soc2": ("CC1.1", ...), "pci-dss-4": ("12.6.3", ...)}. A PCI id appears
    #  only where the requirement is the same obligation.
    criteria: Mapping[str, Tuple[str, ...]]
    check: Callable[[Any, str, datetime], Evaluation]

    def evaluate(self, connection, org_id: str, now: datetime) -> Dict[str, Any]:
        found = self.check(connection, org_id, now)
        ordered = sorted(found.failing, key=lambda item: (item["label"].lower(), item["id"], item["reason"]))
        if found.population == 0:
            status = NO_DATA
        elif ordered:
            status = FAILING
        else:
            status = PASSING
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "rationale": self.rationale,
            "criteria": {framework: list(codes) for framework, codes in self.criteria.items()},
            "status": status,
            "population": found.population,
            "failing": ordered[:MAX_FAILING],
            "failing_count": len(ordered),
            "sample_based": found.sample_based,
            "evaluated_at": _stamp(now),
        }


def is_proof(result: Mapping[str, Any]) -> bool:
    """The one rule for "this monitor proves a control": passing, over a
    non-empty population, with no sample record behind it."""
    return result["status"] == PASSING and result["population"] > 0 and not result["sample_based"]


# --------------------------------------------------------------------- helpers


def utc_now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(stamp: Any) -> Optional[datetime]:
    """An application timestamp (`2026-08-21T10:00:00Z`) as an aware datetime, or
    None when it is missing or not one."""
    if not stamp:
        return None
    try:
        return datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _shift_months(moment: datetime, months: int) -> datetime:
    """`moment` moved by whole calendar months (negative is earlier), the day clamped to the month."""
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    day = min(moment.day, [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return moment.replace(year=year, month=month, day=day)


def _months_before(moment: datetime, months: int) -> datetime:
    return _shift_months(moment, -months)


def _day(stamp: Any) -> str:
    return str(stamp)[:10]


def _item(kind: str, record_id: Any, label: str, reason: str, **extra: str) -> Dict[str, str]:
    item = {"kind": kind, "id": str(record_id)[:160], "label": str(label)[:160], "reason": str(reason)[:300]}
    item.update(extra)
    return item


def _sample(*origins: Any) -> bool:
    return any(origin == "sample" for origin in origins)


def framework_key(framework_id: str) -> str:
    """The catalog id a framework row stands for (`soc2::<org id>` is `soc2`)."""
    return str(framework_id).split("::", 1)[0]


#  An active person: signed in able, and past onboarding. Service accounts are not
#  people (no training, no policy to read), so the workforce rules leave them out.
_ACTIVE = "u.active = 1 AND u.employment_status = 'active'"
_WORKFORCE = _ACTIVE + " AND u.employment_type <> 'service'"


# --------------------------------------------------------------------- monitors


def _policy_acknowledgements(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT a.policy_id, a.user_id, a.policy_version_id, a.due_at, a.acknowledged_at, "
        "p.title AS policy_title, p.origin AS policy_origin, u.name AS user_name, u.origin AS user_origin "
        "FROM policy_assignments a "
        "JOIN policies p ON p.id = a.policy_id AND p.org_id = a.org_id "
        "JOIN policy_versions v ON v.id = a.policy_version_id AND v.org_id = a.org_id "
        "JOIN users u ON u.id = a.user_id AND u.org_id = a.org_id "
        "WHERE a.org_id = %s AND p.status <> 'archived' AND v.published_at IS NOT NULL AND " + _WORKFORCE +
        " ORDER BY a.policy_id, a.user_id, a.policy_version_id",
        (org_id,),
    ).fetchall()
    #  A person holds one assignment per published revision. Only the latest
    #  revision's counts: acknowledging the current text is what is owed.
    latest: Dict[Tuple[str, str], Any] = {}
    for row in rows:
        latest[(row["policy_id"], row["user_id"])] = row
    failing = []
    for row in latest.values():
        if row["acknowledged_at"]:
            continue
        due = _parse(row["due_at"])
        if due is None:
            when = "no due date"
        elif due < now:
            when = "overdue since %s" % _day(row["due_at"])
        else:
            when = "due %s" % _day(row["due_at"])
        failing.append(_item(
            "person", row["user_id"], row["user_name"],
            "Has not acknowledged \"%s\" (%s)" % (row["policy_title"], when),
        ))
    sample = any(_sample(row["policy_origin"], row["user_origin"]) for row in latest.values())
    return Evaluation(len(latest), tuple(failing), sample)


def _security_training(connection, org_id: str, now: datetime) -> Evaluation:
    people = connection.execute(
        "SELECT u.id, u.name, u.origin FROM users u WHERE u.org_id = %s AND " + _WORKFORCE + " ORDER BY u.name, u.id",
        (org_id,),
    ).fetchall()
    tasks = connection.execute(
        "SELECT user_id, completed_at, origin FROM security_tasks "
        "WHERE org_id = %s AND category = 'training' AND status = 'completed' AND completed_at IS NOT NULL",
        (org_id,),
    ).fetchall()
    newest: Dict[str, Tuple[datetime, str, Any]] = {}
    for task in tasks:
        moment = _parse(task["completed_at"])
        if moment is None:
            continue
        held = newest.get(task["user_id"])
        if held is None or moment > held[0]:
            newest[task["user_id"]] = (moment, task["completed_at"], task["origin"])
    cutoff = _months_before(now, ANNUAL_MONTHS)
    failing, sample = [], False
    for person in people:
        done = newest.get(person["id"])
        sample = sample or _sample(person["origin"])
        if done is not None and done[0] >= cutoff:
            sample = sample or _sample(done[2])
            continue
        failing.append(_item(
            "person", person["id"], person["name"],
            "No security training completed in the last 12 months" if done is None
            else "Last completed security training on %s, more than 12 months ago" % _day(done[1]),
        ))
    return Evaluation(len(people), tuple(failing), sample)


def _background_checks(connection, org_id: str, now: datetime) -> Evaluation:
    people = connection.execute(
        "SELECT u.id, u.name, u.origin, u.background_check_status FROM users u "
        "WHERE u.org_id = %s AND " + _ACTIVE + " AND u.background_check_status <> 'not_required' "
        "ORDER BY u.name, u.id",
        (org_id,),
    ).fetchall()
    failing = [
        _item(
            "person", person["id"], person["name"],
            "Background check is pending" if person["background_check_status"] == "pending"
            else "Background check did not clear",
        )
        for person in people if person["background_check_status"] != "cleared"
    ]
    return Evaluation(len(people), tuple(failing), any(_sample(person["origin"]) for person in people))


def _offboarding(connection, org_id: str, now: datetime) -> Evaluation:
    people = connection.execute(
        "SELECT u.id, u.name, u.origin, u.active, u.employment_status FROM users u "
        "WHERE u.org_id = %s AND u.employment_status IN ('offboarding', 'offboarded') "
        "AND u.employment_type <> 'service' ORDER BY u.name, u.id",
        (org_id,),
    ).fetchall()
    open_tasks: Dict[str, List[Any]] = {}
    for task in connection.execute(
        "SELECT user_id, due_at, origin FROM security_tasks "
        "WHERE org_id = %s AND source = 'offboarding' AND status = 'open'",
        (org_id,),
    ).fetchall():
        open_tasks.setdefault(task["user_id"], []).append(task)
    failing, sample = [], False
    for person in people:
        tasks = open_tasks.get(person["id"], [])
        late = sorted(
            (task for task in tasks if (_parse(task["due_at"]) or now) < now), key=lambda task: task["due_at"]
        )
        problems = []
        if person["employment_status"] == "offboarded" and person["active"]:
            problems.append("Has left but the account is still active")
        if late:
            problems.append("%d offboarding task%s past due, the oldest due %s" % (
                len(late), "" if len(late) == 1 else "s", _day(late[0]["due_at"]),
            ))
        sample = sample or _sample(person["origin"], *(task["origin"] for task in tasks))
        if problems:
            failing.append(_item("person", person["id"], person["name"], ". ".join(problems)))
    return Evaluation(len(people), tuple(failing), sample)


def _access_grants(connection, org_id: str, now: datetime) -> Evaluation:
    grants = connection.execute(
        "SELECT id, requester_name, resource, expires_at, origin FROM access_requests "
        "WHERE org_id = %s AND status = 'approved' AND kind = 'internal_system' ORDER BY id",
        (org_id,),
    ).fetchall()
    failing = []
    for grant in grants:
        expires = _parse(grant["expires_at"])
        label = "%s, %s" % (grant["requester_name"], grant["resource"])
        if expires is None:
            failing.append(_item("access_request", grant["id"], label, "Approved with no valid expiry date"))
        elif expires < now:
            failing.append(_item(
                "access_request", grant["id"], label,
                "Approved access expired on %s and was never revoked" % _day(grant["expires_at"]),
            ))
    return Evaluation(len(grants), tuple(failing), any(_sample(grant["origin"]) for grant in grants))


def _policy_reviews(connection, org_id: str, now: datetime) -> Evaluation:
    #  The revision in force is the latest one with a publication date, which
    #  stays in force while a newer draft is written (`policies._published_version`).
    rows = connection.execute(
        "SELECT p.id, p.title, p.origin, v.approved_at, v.published_at FROM policies p "
        "JOIN LATERAL (SELECT approved_at, published_at FROM policy_versions "
        "  WHERE policy_id = p.id AND org_id = p.org_id AND published_at IS NOT NULL "
        "  ORDER BY id DESC LIMIT 1) v ON TRUE "
        "WHERE p.org_id = %s AND p.status <> 'archived' ORDER BY p.title, p.id",
        (org_id,),
    ).fetchall()
    cutoff = _months_before(now, ANNUAL_MONTHS)
    failing = []
    for row in rows:
        dates = [moment for moment in (_parse(row["approved_at"]), _parse(row["published_at"])) if moment]
        if not dates:
            failing.append(_item("policy", row["id"], row["title"], "No approval or publication date is recorded"))
        elif max(dates) < cutoff:
            stamp = row["published_at"] if max(dates) == _parse(row["published_at"]) else row["approved_at"]
            failing.append(_item(
                "policy", row["id"], row["title"],
                "Last approved or published on %s, more than 12 months ago" % _day(stamp),
            ))
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"]) for row in rows))


def _risk_reviews(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT id, code, scenario, status, approved_at, origin FROM risks "
        "WHERE org_id = %s AND status <> 'closed' ORDER BY code, id",
        (org_id,),
    ).fetchall()
    cutoff = _months_before(now, ANNUAL_MONTHS)
    failing = []
    for row in rows:
        reviewed = _parse(row["approved_at"])
        label = "%s: %s" % (row["code"], row["scenario"])
        if reviewed is None:
            failing.append(_item("risk", row["id"], label, "Not yet approved, so no review is recorded"))
        elif reviewed < cutoff:
            failing.append(_item(
                "risk", row["id"], label, "Last approved on %s, more than 12 months ago" % _day(row["approved_at"]),
            ))
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"]) for row in rows))


def _vendor_assurance(connection, org_id: str, now: datetime) -> Evaluation:
    vendors = connection.execute(
        "SELECT id, name, criticality, assessment_status, assessed_at, next_review_at, review_cadence_months, origin "
        "FROM vendors WHERE org_id = %s AND status = 'active' AND criticality IN ('critical', 'high') "
        "ORDER BY name, id",
        (org_id,),
    ).fetchall()
    assured = {
        row["vendor_id"] for row in connection.execute(
            "SELECT DISTINCT vendor_id FROM vendor_files "
            "WHERE org_id = %s AND kind = ANY(%s) AND valid_until >= %s",
            (org_id, list(vendor_files.ASSURANCE_KINDS), now.date()),
        ).fetchall()
    }
    failing = []
    for vendor in vendors:
        if vendor["id"] in assured:
            continue
        due = _parse(vendor["next_review_at"])
        if due is None and vendor["assessed_at"]:
            assessed = _parse(vendor["assessed_at"])
            due = _shift_months(assessed, int(vendor["review_cadence_months"] or ANNUAL_MONTHS)) if assessed else None
        if vendor["assessment_status"] == "complete" and due is not None and due >= now:
            continue
        if vendor["assessment_status"] == "complete" and due is not None:
            reason = "Assessment review was due %s and no SOC 2 or ISO 27001 report is current" % due.date().isoformat()
        elif vendor["assessment_status"] == "complete":
            reason = "Assessment has no review date and no SOC 2 or ISO 27001 report is current"
        else:
            reason = "No completed assessment and no current SOC 2 or ISO 27001 report"
        failing.append(_item("vendor", vendor["id"], "%s (%s)" % (vendor["name"], vendor["criticality"]), reason))
    return Evaluation(len(vendors), tuple(failing), any(_sample(vendor["origin"]) for vendor in vendors))


def _vulnerability_windows(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT id, identifier, title, severity, discovered_at, origin FROM vulnerabilities "
        "WHERE org_id = %s AND status IN ('open', 'in_progress') ORDER BY id",
        (org_id,),
    ).fetchall()
    failing = []
    for row in rows:
        window = vulnerabilities.SLA_DAYS[row["severity"]]
        discovered = _parse(row["discovered_at"])
        label = "%s: %s" % (row["identifier"], row["title"])
        if discovered is None:
            failing.append(_item("vulnerability", row["id"], label, "No valid discovery date, so the window cannot be met"))
            continue
        due = discovered + timedelta(days=window)
        if due < now:
            failing.append(_item(
                "vulnerability", row["id"], label,
                "%s finding is %d days past its %d day window" % (row["severity"].capitalize(), (now - due).days, window),
            ))
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"]) for row in rows))


def _asset_owners(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT a.id, a.name, a.owner_user_id, a.origin, u.active AS owner_active, u.origin AS owner_origin "
        "FROM assets a LEFT JOIN users u ON u.id = a.owner_user_id AND u.org_id = a.org_id "
        "WHERE a.org_id = %s AND a.in_scope = 1 ORDER BY a.name, a.id",
        (org_id,),
    ).fetchall()
    failing = []
    for row in rows:
        if not row["owner_user_id"]:
            failing.append(_item("asset", row["id"], row["name"], "No owner assigned"))
        elif not row["owner_active"]:
            failing.append(_item("asset", row["id"], row["name"], "The owner is no longer an active person"))
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"], row["owner_origin"]) for row in rows))


def _control_owners(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT c.id, c.code, c.title, c.framework_id, c.owner_user_id, f.name AS framework_name, "
        "u.active AS owner_active, u.origin AS owner_origin FROM controls c "
        "JOIN frameworks f ON f.id = c.framework_id AND f.org_id = c.org_id "
        "LEFT JOIN users u ON u.id = c.owner_user_id AND u.org_id = c.org_id "
        "WHERE c.org_id = %s AND c.implementation_status <> 'not_applicable' ORDER BY c.framework_id, c.code",
        (org_id,),
    ).fetchall()
    failing = []
    for row in rows:
        framework = framework_key(row["framework_id"])
        label = "%s %s: %s" % (row["framework_name"], row["code"], row["title"])
        if not row["owner_user_id"]:
            reason = "No owner assigned"
        elif not row["owner_active"]:
            reason = "The owner is no longer an active person"
        else:
            continue
        failing.append(_item("control", row["id"], label, reason, framework=framework, code=row["code"]))
    #  A catalog control row is created by the catalog sync in every workspace
    #  (origin `catalog`; a database from before migration 0034 may still say
    #  `sample`), so its own origin says nothing about the ownership claim.
    #  Whether a person really owns it depends on that person's record.
    return Evaluation(len(rows), tuple(failing), any(_sample(row["owner_origin"]) for row in rows))


#  A high or critical incident still open this many days after it was detected is stuck.
INCIDENT_STUCK_DAYS = 30
#  A completed access review campaign counts as current for this many days.
ACCESS_REVIEW_CURRENT_DAYS = 90


def _incident_reviews(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT id, seq, title, post_incident_review, origin FROM incidents "
        "WHERE org_id = %s AND status = 'closed' AND classification = 'security_incident' ORDER BY seq",
        (org_id,),
    ).fetchall()
    failing = [
        _item("incident", row["id"], "%s: %s" % (incidents.reference(row["seq"]), row["title"]),
              "Closed security incident has no post-incident review")
        for row in rows if not str(row["post_incident_review"] or "").strip()
    ]
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"]) for row in rows))


def _incidents_not_stuck(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT id, seq, title, severity, status, detected_at, origin FROM incidents "
        "WHERE org_id = %s AND status = ANY(%s) AND severity IN ('critical', 'high') ORDER BY seq",
        (org_id, list(incidents.OPEN_STATES)),
    ).fetchall()
    failing = []
    for row in rows:
        detected = _parse(row["detected_at"])
        label = "%s: %s" % (incidents.reference(row["seq"]), row["title"])
        if detected is None:
            failing.append(_item("incident", row["id"], label, "No valid detection time, so its age cannot be shown"))
        elif now - detected > timedelta(days=INCIDENT_STUCK_DAYS):
            failing.append(_item(
                "incident", row["id"], label,
                "%s incident has been %s for %d days (limit %d)" % (
                    row["severity"].capitalize(), row["status"], (now - detected).days, INCIDENT_STUCK_DAYS),
            ))
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"]) for row in rows))


def _exercise_current(kind: str) -> Callable[[Any, str, datetime], Evaluation]:
    def check(connection, org_id: str, now: datetime) -> Evaluation:
        rows = connection.execute(
            "SELECT id, kind, status, performed_at, completed_at, outcome, origin FROM continuity_exercises "
            "WHERE org_id = %s AND status <> 'cancelled'",
            (org_id,),
        ).fetchall()
        if not rows:
            return Evaluation(0, (), False)
        floor = _months_before(now, continuity.CADENCE_MONTHS).date()
        title = continuity.KINDS[kind]["title"]
        # The latest completed exercise decides, the same row the coverage strip uses.
        mine = [row for row in rows if row["kind"] == kind]
        last = continuity.latest_completed(mine)
        if last is not None and last["outcome"] != "failed" and last["performed_at"] >= floor:
            recent = [row for row in mine if row["status"] == "completed" and row["outcome"] != "failed"
                      and row["performed_at"] and row["performed_at"] >= floor]
            return Evaluation(1, (), all(_sample(row["origin"]) for row in recent))
        if last is None:
            reason = "Never performed"
        elif last["outcome"] == "failed":
            reason = "The last exercise (%s) failed and has not been retested" % last["performed_at"].isoformat()
        else:
            reason = "Last performed %s, more than %d months ago" % (last["performed_at"].isoformat(), continuity.CADENCE_MONTHS)
        return Evaluation(1, (_item("exercise_kind", kind, title, reason),), False)
    return check


def _access_review_current(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT id, system_name, status, completed_at, origin FROM access_reviews "
        "WHERE org_id = %s AND status <> 'cancelled'",
        (org_id,),
    ).fetchall()
    systems: Dict[str, str] = {}
    for row in rows:
        systems.setdefault(row["system_name"].strip().lower(), row["system_name"])
    floor = now - timedelta(days=ACCESS_REVIEW_CURRENT_DAYS)
    failing, sample = [], False
    for key in sorted(systems):
        done = [
            row for row in rows
            if row["system_name"].strip().lower() == key and row["status"] == "completed"
            and (_parse(row["completed_at"]) or floor) >= floor and _parse(row["completed_at"]) is not None
        ]
        if done:
            sample = sample or any(_sample(row["origin"]) for row in done)
        else:
            failing.append(_item(
                "system", key, systems[key],
                "No access review campaign completed in the last %d days" % ACCESS_REVIEW_CURRENT_DAYS,
            ))
    return Evaluation(len(systems), tuple(failing), sample)


def _access_review_remediation(connection, org_id: str, now: datetime) -> Evaluation:
    rows = connection.execute(
        "SELECT i.id, i.subject_name, i.account_identifier, i.decision, i.remediation_confirmed_at, "
        "r.title, r.system_name, r.origin FROM access_review_items i "
        "JOIN access_reviews r ON r.id = i.review_id AND r.org_id = i.org_id "
        "WHERE i.org_id = %s AND r.status = 'completed' AND i.decision IN ('revoke', 'modify') "
        "ORDER BY r.id, i.id",
        (org_id,),
    ).fetchall()
    failing = [
        _item(
            "access_review_item", row["id"], "%s on %s" % (row["subject_name"], row["system_name"]),
            "%s decision in the completed campaign \"%s\" has no confirmed remediation" % (
                row["decision"].capitalize(), row["title"]),
        )
        for row in rows if not row["remediation_confirmed_at"]
    ]
    return Evaluation(len(rows), tuple(failing), any(_sample(row["origin"]) for row in rows))


MONITORS: Tuple[Monitor, ...] = (
    Monitor(
        id="policy_acknowledgements_current",
        title="Policy acknowledgements are current",
        description=(
            "Takes every policy that has a published revision and is not archived. For each active person "
            "(service accounts are left out) it takes their latest assignment of that policy and checks that it "
            "has been acknowledged. Each person and policy pair is one record. Policies are assigned when they are "
            "published or assigned by hand, so a person who was never assigned a policy is not counted here."
        ),
        rationale=(
            "CC1.1: an acknowledgement is the recorded acceptance of the conduct and security expectations a policy "
            "sets out. CC2.2: it is the record that a policy reached the person who has to follow it."
        ),
        criteria={"soc2": ("CC1.1", "CC2.2")},
        check=_policy_acknowledgements,
    ),
    Monitor(
        id="security_training_current",
        title="Security training is current",
        description=(
            "Takes every active person (service accounts are left out) and checks for a training task, completed "
            "rather than waived, with a completion date in the last 12 months. Each person is one record."
        ),
        rationale=(
            "CC1.4: current training is how the organization develops and keeps competent people. CC2.2: training "
            "is how security responsibilities are communicated to staff. PCI 12.6.3: the requirement is security "
            "awareness training at least once every 12 months, which is the same window."
        ),
        criteria={"soc2": ("CC1.4", "CC2.2"), "pci-dss-4": ("12.6.3",)},
        check=_security_training,
    ),
    Monitor(
        id="background_checks_cleared",
        title="Background checks are cleared",
        description=(
            "Takes every active person whose personnel record says a background check is required (anyone not "
            "marked as not required) and checks that it is cleared. A pending or failed check fails. "
            "Each person is one record. People in onboarding are not active yet and are not counted."
        ),
        rationale=(
            "CC1.4: screening is part of attracting and keeping competent people. PCI 12.7.1: the requirement is "
            "screening before people get access, and this checks every person who is marked as screened, which "
            "includes anyone with access to the cardholder data environment."
        ),
        criteria={"soc2": ("CC1.4",), "pci-dss-4": ("12.7.1",)},
        check=_background_checks,
    ),
    Monitor(
        id="offboarding_completed",
        title="Offboarding is completed",
        description=(
            "Takes everyone who is offboarding or has left, service accounts excluded. A person fails when they have left but their "
            "%s account is still active, or when they hold offboarding tasks that are open and past their "
            "due date. Each person is one record. Accounts in other systems are outside what %s records."
            % (PRODUCT_NAME, PRODUCT_NAME)
        ),
        rationale=(
            "CC6.2: removing access when someone leaves is part of managing credentials and access removal. "
            "PCI 8.2.5: the requirement is that access for terminated users is revoked, which is what an active "
            "account after departure and an overdue revoke task show."
        ),
        criteria={"soc2": ("CC6.2",), "pci-dss-4": ("8.2.5",)},
        check=_offboarding,
    ),
    Monitor(
        id="access_grants_within_expiry",
        title="Access grants stay within their expiry",
        description=(
            "Takes every approved, not revoked access request for an internal system (Trust Center and evidence package "
            "requests are left out). A grant fails when its expiry date has "
            "passed, because the approval is still standing, or when it has no valid expiry date. Each approved "
            "grant is one record."
        ),
        rationale=(
            "CC6.2: a time limited grant that is not revoked at its end is access that was never removed. "
            "CC6.3: access is meant to be limited to what was authorized and for how long."
        ),
        criteria={"soc2": ("CC6.2", "CC6.3")},
        check=_access_grants,
    ),
    Monitor(
        id="policies_reviewed_annually",
        title="Policies are reviewed annually",
        description=(
            "Takes every policy that has a published revision and is not archived. It uses the date that revision "
            "was last approved or published, and fails a policy when that date is more than 12 months ago. "
            "Each policy is one record."
        ),
        rationale=(
            "CC5.3: policies that set out expectations stay in effect only while they are reviewed and kept "
            "current, and approval is the recorded review."
        ),
        criteria={"soc2": ("CC5.3",)},
        check=_policy_reviews,
    ),
    Monitor(
        id="risks_reviewed_annually",
        title="Risks are reviewed annually",
        description=(
            "Takes every risk that is not closed. A risk fails when it has not been approved, because no review is "
            "recorded, or when its last approval is more than 12 months ago. Each risk is one record."
        ),
        rationale=(
            "CC3.2: identifying and analyzing risk is an ongoing process, and an approved treatment is the "
            "recorded assessment of a risk."
        ),
        criteria={"soc2": ("CC3.2",)},
        check=_risk_reviews,
    ),
    Monitor(
        id="critical_vendors_assured",
        title="Critical vendors have current assurance",
        description=(
            "Takes every active vendor rated critical or high. A vendor passes with a completed assessment that "
            "is not overdue for review, or with a SOC 2 or ISO 27001 report on file that is still valid. "
            "Each vendor is one record. Vendor files carry no sample marker, so a report on file is never "
            "treated as sample data; the vendor record's own origin decides whether the result is sample based."
        ),
        rationale=(
            "CC9.2: assessing and managing the risks of vendors means the vendors that matter most carry a "
            "current assessment or independent assurance report."
        ),
        criteria={"soc2": ("CC9.2",)},
        check=_vendor_assurance,
    ),
    Monitor(
        id="vulnerabilities_within_sla",
        title="Vulnerabilities stay within their remediation window",
        description=(
            "Takes every vulnerability that is open or in progress. A finding fails when it is past the "
            "remediation window its severity implies (7 days critical, 30 high, 90 medium, 180 low), counted from "
            "the day it was discovered. Each open finding is one record."
        ),
        rationale=(
            "CC7.1: detecting and remediating vulnerabilities is how the organization keeps its configuration "
            "from drifting into known weaknesses, and the window is the remediation commitment."
        ),
        criteria={"soc2": ("CC7.1",)},
        check=_vulnerability_windows,
    ),
    Monitor(
        id="assets_have_owners",
        title="Assets have owners",
        description=(
            "Takes every asset that is in scope. An asset fails when it has no owner, or when its owner is no "
            "longer an active person. Each in scope asset is one record."
        ),
        rationale=(
            "CC6.1: an asset inventory with a named owner for each asset is one of the ways logical access "
            "controls are tied to the things they protect."
        ),
        criteria={"soc2": ("CC6.1",)},
        check=_asset_owners,
    ),
    Monitor(
        id="controls_have_owners",
        title="Controls have owners",
        description=(
            "Takes every control in every framework that is not marked not applicable. A control fails when it "
            "has no owner, or when its owner is no longer an active person. Each applicable control is one record. "
            "Whether the ownership is real depends on the owner's record, so a control owned by a sample person "
            "makes this monitor sample based."
        ),
        rationale=(
            "CC1.3: assigning each control to an accountable person is how management sets responsibilities "
            "and authorities."
        ),
        criteria={"soc2": ("CC1.3",)},
        check=_control_owners,
    ),
    Monitor(
        id="incident_reviews",
        title="Closed security incidents have a post-incident review",
        description=(
            "Takes every incident that is closed and classified as a security incident. An incident fails when its "
            "post-incident review is empty. Security events and incidents still open are left out."
        ),
        rationale=(
            "CC7.4 and CC7.5: a written review of each closed incident is how the organization shows it "
            "identified what happened and what to change afterwards."
        ),
        criteria={"soc2": ("CC7.4", "CC7.5")},
        check=_incident_reviews,
    ),
    Monitor(
        id="incidents_not_stuck",
        title="High and critical incidents are not stuck open",
        description=(
            "Takes every incident with high or critical severity that is not yet resolved or closed (reported, "
            "triaged or contained). An incident fails when it was detected more than %d days ago. Incidents "
            "without a severity yet are left out." % INCIDENT_STUCK_DAYS
        ),
        rationale=(
            "CC7.4: an incident response program is only effective if serious incidents are driven to "
            "resolution rather than left open."
        ),
        criteria={"soc2": ("CC7.4",)},
        check=_incidents_not_stuck,
    ),
    Monitor(
        id="exercise_backup_restore_test",
        title='Backup restore test performed in the last 12 months',
        description=(
            "Looks at the continuity exercise register. It has one record: a backup restore test completed within the last "
            "12 months (a failed exercise does not count until it is retested). It has no data until "
            "any exercise is recorded, and cancelled exercises are left out."
        ),
        rationale='A1.2: restoring from backup on a schedule is how the organization shows its recovery capability works.',
        criteria={"soc2": ('A1.2', 'A1.3')},
        check=_exercise_current('backup_restore_test'),
    ),
    Monitor(
        id="exercise_disaster_recovery_test",
        title='Disaster recovery test performed in the last 12 months',
        description=(
            "Looks at the continuity exercise register. It has one record: a disaster recovery test completed within the last "
            "12 months (a failed exercise does not count until it is retested). It has no data until "
            "any exercise is recorded, and cancelled exercises are left out."
        ),
        rationale='A1.3: testing recovery plan procedures is the evidence that the plan can be carried out.',
        criteria={"soc2": ('A1.3', 'CC7.5')},
        check=_exercise_current('disaster_recovery_test'),
    ),
    Monitor(
        id="exercise_incident_response_tabletop",
        title='Incident response tabletop performed in the last 12 months',
        description=(
            "Looks at the continuity exercise register. It has one record: an incident response tabletop completed within the last "
            "12 months (a failed exercise does not count until it is retested). It has no data until "
            "any exercise is recorded, and cancelled exercises are left out."
        ),
        rationale='CC7.5: exercising the incident response plan shows the organization can respond to and recover from incidents.',
        criteria={"soc2": ('CC7.4', 'CC7.5')},
        check=_exercise_current('incident_response_tabletop'),
    ),
    Monitor(
        id="exercise_business_continuity_walkthrough",
        title='Business continuity walkthrough performed in the last 12 months',
        description=(
            "Looks at the continuity exercise register. It has one record: a business continuity walkthrough completed within the last "
            "12 months (a failed exercise does not count until it is retested). It has no data until "
            "any exercise is recorded, and cancelled exercises are left out."
        ),
        rationale='CC9.1: walking through continuity plans is how management shows it mitigates the risk of business disruption.',
        criteria={"soc2": ('CC9.1',)},
        check=_exercise_current('business_continuity_walkthrough'),
    ),
    Monitor(
        id="access_reviews_current",
        title="Access reviews completed in the last 90 days",
        description=(
            "Takes each system that has an access review campaign that is not cancelled. A system fails when it "
            "has no campaign completed in the last %d days. Systems are matched by name, ignoring case." % ACCESS_REVIEW_CURRENT_DAYS
        ),
        rationale=(
            "CC6.1, CC6.2 and CC6.3: a periodic review of who has access to each system is how the organization "
            "confirms access is still authorized and still appropriate."
        ),
        criteria={"soc2": ("CC6.1", "CC6.2", "CC6.3")},
        check=_access_review_current,
    ),
    Monitor(
        id="access_review_remediation",
        title="Access review revoke decisions are confirmed",
        description=(
            "Takes every item decided revoke or modify in a completed access review campaign. An item fails "
            "when its remediation has not been confirmed. Keep decisions and campaigns not yet completed are "
            "left out."
        ),
        rationale=(
            "CC6.2 and CC6.3: a review only removes access when the revoke it decides is carried out, so the "
            "decision and its confirmation are read together."
        ),
        criteria={"soc2": ("CC6.2", "CC6.3")},
        check=_access_review_remediation,
    ),
)

MONITORS_BY_ID: Dict[str, Monitor] = {monitor.id: monitor for monitor in MONITORS}

#  (framework key, control code) to the monitors that give it evidence.
_BY_CRITERION: Dict[Tuple[str, str], Tuple[Monitor, ...]] = {}
for _monitor in MONITORS:
    for _framework, _codes in _monitor.criteria.items():
        for _code in _codes:
            _BY_CRITERION[(_framework, _code)] = _BY_CRITERION.get((_framework, _code), ()) + (_monitor,)


def for_control(framework_id: str, code: str) -> Tuple[Monitor, ...]:
    """The monitors mapped to one control, by the framework's catalog id and the control's code."""
    return _BY_CRITERION.get((framework_key(framework_id), str(code)), ())


# ----------------------------------------------------------------- evaluation


def evaluate_all(
    connection, org_id: str, now: Optional[datetime] = None, only: Optional[Iterable[Monitor]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Every monitor's result, keyed by monitor id, in one pass over one connection.

    `only` narrows the pass to some monitors (a single control's mapped
    monitors). A request that shapes many controls calls this once and hands
    the result to each of them.
    """
    moment = now or utc_now_dt()
    return {monitor.id: monitor.evaluate(connection, org_id, moment) for monitor in (MONITORS if only is None else only)}


def evaluate_for_control(
    connection, org_id: str, framework_id: str, code: str, now: Optional[datetime] = None,
) -> Dict[str, Dict[str, Any]]:
    return evaluate_all(connection, org_id, now, for_control(framework_id, code))


def blocking(results: Mapping[str, Mapping[str, Any]], framework_id: str, code: str) -> List[str]:
    """Titles of the mapped monitors that are failing over real data.

    A monitor over sample records, or one with no data, is not a verdict about
    the organization, so it never blocks. A failing one over real records does.
    """
    return [
        monitor.title for monitor in for_control(framework_id, code)
        if monitor.id in results
        and results[monitor.id]["status"] == FAILING
        and not results[monitor.id]["sample_based"]
    ]


def proves(results: Mapping[str, Mapping[str, Any]], framework_id: str, code: str) -> bool:
    """Whether the monitors mapped to this control prove it, in `results`.

    At least one is proof (`is_proof`) and none over real data is failing: a
    control cannot be proven by one passing monitor while another says it fails.
    """
    return any(
        monitor.id in results and is_proof(results[monitor.id]) for monitor in for_control(framework_id, code)
    ) and not blocking(results, framework_id, code)


def summarize(results: Mapping[str, Mapping[str, Any]], framework_id: str, code: str) -> List[Dict[str, Any]]:
    """The monitors mapped to one control, as a control object carries them."""
    return [
        {
            "id": monitor.id, "title": monitor.title, "status": results[monitor.id]["status"],
            "sample_based": results[monitor.id]["sample_based"],
        }
        for monitor in for_control(framework_id, code) if monitor.id in results
    ]


# ------------------------------------------------------------------------ reads


def _require_read(actor: Actor) -> None:
    #  Failing items name people, so the register is guarded in the module as
    #  well as by the route table.
    if not actor.can("monitors:read"):
        raise PermissionError_("Role '%s' cannot read control monitors" % actor.role)


#  Failing-item kinds whose label and reason name records a viewer may not be
#  allowed to read, and the permission each one needs.
_ITEM_PERMISSION = (("incident", "incidents:read"), ("access_review", "access_reviews:read"))


def _redact(actor: Actor, result: Dict[str, Any]) -> Dict[str, Any]:
    """Failing items for incidents or access reviews show only kind and id to a
    viewer who cannot read those registers. Counts and status stay."""
    items = []
    for item in result["failing"]:
        needed = next((perm for prefix, perm in _ITEM_PERMISSION if str(item["kind"]).startswith(prefix)), None)
        if needed and not actor.can(needed):
            items.append({"kind": item["kind"], "id": item["id"]})
        else:
            items.append(item)
    return {**result, "failing": items}


def list_monitors(store: AppStore, actor: Actor, org_id: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    _require_read(actor)
    with store.read(org_id=org_id) as connection:
        return [_redact(actor, result) for result in evaluate_all(connection, org_id, now).values()]


def get_monitor(
    store: AppStore, actor: Actor, org_id: str, monitor_id: str, now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _require_read(actor)
    monitor = MONITORS_BY_ID.get(monitor_id)
    if monitor is None:
        raise NotFoundError("No control monitor with id '%s'" % monitor_id[:80])
    with store.read(org_id=org_id) as connection:
        return _redact(actor, monitor.evaluate(connection, org_id, now or utc_now_dt()))
