"""Sample access review records, tagged origin='sample' (see seed_soc2.py).

Written through `access_reviews`, so the seed obeys the rules a person would:
nobody decides their own account, a revoke carries a reason and is remediated
before the review completes, and a completed review is read-only. Two campaigns:

- a completed quarterly review of NullExpert's own accounts, with one revoke
  that was carried out and confirmed
- an in-progress review of a support platform, populated from a CSV, in which a
  contractor who has already left is still marked keep (the audit finding)

The sample contractor is added to Personnel and offboarded, so the flag comes
from what Personnel says and not from a value typed into the review.
"""

from datetime import datetime, timedelta, timezone
from typing import Dict, Tuple

from src.appstore import access_reviews as api
from src.appstore import people as people_api
from src.appstore.store import Actor, AppStore
from src.brand import PRODUCT_NAME

# access_review_items go with their campaign (ON DELETE CASCADE).
PURGE_TABLES: Tuple[str, ...] = ("access_reviews",)

QUARTERLY_TITLE = "Quarterly user access review: %s accounts" % PRODUCT_NAME
SUPPORT_TITLE = "Support platform access review"
LEAVER_EMAIL = "jordan.pike@example.test"

SUPPORT_CSV = (
    "account,name,email,access_level\r\n"
    "alex.kennedy@example.test,Alex Kennedy,alex.kennedy@example.test,Administrator\r\n"
    "priya.raman@example.test,Priya Raman,priya.raman@example.test,Administrator\r\n"
    "dana.reed@example.test,Dana Reed,dana.reed@example.test,Agent\r\n"
    "ben.aldridge@example.test,Ben Aldridge,ben.aldridge@example.test,Agent\r\n"
    "jordan.pike@example.test,Jordan Pike,jordan.pike@example.test,Agent\r\n"
    "svc-reporting,Reporting integration,,API key (read only)\r\n"
)


def _stamp(days_ago: int) -> str:
    moment = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _day(days_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%d")


def _ahead(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


def _item_by_email(review: Dict[str, object], email: str) -> Dict[str, object]:
    return next(item for item in review["items"] if item["account_identifier"] == email)  # type: ignore[index, union-attr]


def _quarterly(store: AppStore, org_id: str, admin: Actor, approver: Actor) -> int:
    created = api.create_review(store, admin, org_id, {
        "title": QUARTERLY_TITLE, "system_name": PRODUCT_NAME, "source": "nullexpert_users",
        "reviewer_user_id": approver.user_id, "due_on": _ahead(30), "origin": "sample",
        "notes": "Every account, active or not, with its role and how it signs in. Sample record.",
    })
    review = api.populate(store, admin, org_id, created["id"])
    review = api.start_review(store, admin, org_id, review["id"])
    for item in review["items"]:
        # The reviewer never decides their own account; an admin does.
        decider = admin if item["subject_user_id"] == approver.user_id else approver
        if item["subject_email"] == "engineering@example.test":
            api.decide(store, decider, org_id, review["id"], item["id"], "revoke",
                       "Shared team account. Individual accounts already cover this access.")
            api.confirm_remediation(store, admin, org_id, review["id"], item["id"],
                                    "Sign-in disabled and role removed. Recorded in the sample change log.")
        else:
            api.decide(store, decider, org_id, review["id"], item["id"], "keep", "Access matches the person's role.")
    api.complete_review(store, approver, org_id, review["id"])

    # A completed review reads as last quarter's work, so move its dates back.
    with store.write(
        Actor.system(), "seed.backdate_access_review", "access_review", str(review["id"]), org_id=org_id,
        summary="Backdated for demonstration",
    ) as connection:
        connection.execute(
            "UPDATE access_reviews SET due_on = %s, created_at = %s, started_at = %s, completed_at = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (_day(60), _stamp(80), _stamp(75), _stamp(66), _stamp(66), review["id"], org_id),
        )
        connection.execute(
            "UPDATE access_review_items SET decided_at = %s WHERE review_id = %s AND org_id = %s",
            (_stamp(70), review["id"], org_id),
        )
        connection.execute(
            "UPDATE access_review_items SET remediation_confirmed_at = %s WHERE review_id = %s AND org_id = %s "
            "AND remediation_confirmed_at IS NOT NULL",
            (_stamp(68), review["id"], org_id),
        )
    return len(review["items"])


def _add_leaver(store: AppStore, org_id: str, admin: Actor) -> None:
    """A contractor who has finished offboarding, so Personnel says they left."""
    with store.read(org_id=org_id) as connection:
        if connection.execute(
            "SELECT 1 FROM users WHERE org_id = %s AND lower(email) = %s", (org_id, LEAVER_EMAIL)
        ).fetchone():
            return
    person = people_api.create_person(store, admin, org_id, {
        "name": "Jordan Pike", "email": LEAVER_EMAIL, "role": "employee", "title": "Support Contractor",
        "department": "Support", "manager_user_id": "alex-kennedy", "employment_type": "contractor", "origin": "sample",
    })
    with store.write(
        Actor.system(), "seed.offboard", "person", person["id"], org_id=org_id, summary="Marked offboarded for demonstration",
    ) as connection:
        connection.execute(
            "UPDATE users SET employment_status = 'offboarded', active = 0, ended_at = %s WHERE id = %s AND org_id = %s",
            (_stamp(21), person["id"], org_id),
        )


def _support(store: AppStore, org_id: str, admin: Actor, reviewer: Actor) -> int:
    _add_leaver(store, org_id, admin)
    created = api.create_review(store, admin, org_id, {
        "title": SUPPORT_TITLE, "system_name": "Support platform", "source": "csv_import",
        "reviewer_user_id": reviewer.user_id, "due_on": _ahead(9), "origin": "sample",
        "notes": "Accounts exported from the support platform's admin console. Sample record.",
    })
    api.import_items(store, admin, org_id, created["id"], SUPPORT_CSV, dry_run=False)
    review = api.start_review(store, admin, org_id, created["id"])

    def decide(email: str, decision: str, reason: str) -> None:
        api.decide(store, reviewer, org_id, review["id"], _item_by_email(review, email)["id"], decision, reason)  # type: ignore[arg-type]

    decide("alex.kennedy@example.test", "keep", "Compliance lead administers the queue.")
    decide("dana.reed@example.test", "keep", "Handles customer conversations.")
    # The finding: Personnel says this contractor left, and the review keeps the account.
    decide(LEAVER_EMAIL, "keep", "Checked against the open support queue. No change needed.")
    decide("ben.aldridge@example.test", "revoke", "Moved to Revenue and no longer answers customers.")
    # The reviewer's own account stays undecided: someone else has to decide it.
    return len(review["items"])


def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. A campaign that already exists is left alone."""
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    reviewer = store.actor_from_user_id(org_id, "priya-raman")
    with store.read(org_id=org_id) as connection:
        existing = {row["title"] for row in connection.execute(
            "SELECT title FROM access_reviews WHERE org_id = %s", (org_id,)
        ).fetchall()}

    counts = {"access_reviews": 0, "access_review_items": 0}
    if QUARTERLY_TITLE not in existing:
        counts["access_review_items"] += _quarterly(store, org_id, admin, approver)
        counts["access_reviews"] += 1
    if SUPPORT_TITLE not in existing:
        counts["access_review_items"] += _support(store, org_id, admin, reviewer)
        counts["access_reviews"] += 1
    return counts
