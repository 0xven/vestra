"""A fresh org with one record in each SOC 2 register the bell and the calendar read."""

from datetime import datetime, timedelta, timezone

from src.appstore.store import utc_now


def make_register_org(owner_store, name):
    """A fresh org with one admin and one record in each new register (incident, exercise, review, program)."""
    today = datetime.now(timezone.utc).date()
    with owner_store.read(org_id=None) as connection:
        org = str(connection.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", (name,)).fetchone()["id"])
        connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
            "VALUES (%s, %s, 'Register Admin', %s, 'admin', 1, 'user', %s)",
            ("reg-admin-" + org[:8], org, "reg-admin-%s@example.test" % org[:8], utc_now()),
        )
        admin = "reg-admin-" + org[:8]
        stamp = (datetime.now(timezone.utc) - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for seq, severity, status, owner in ((1, "critical", "triaged", admin), (2, "high", "reported", None),
                                             (3, "low", "triaged", admin), (4, "high", "closed", admin)):
            connection.execute(
                "INSERT INTO incidents (org_id, seq, title, severity, status, detected_at, reported_at, reported_by, "
                "owner_user_id, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'n', 'n')",
                (org, seq, "Reg incident %d" % seq, severity, status, stamp, stamp, admin, owner),
            )
        for key, scheduled in (("late", today - timedelta(days=3)), ("soon", today + timedelta(days=10)),
                               ("far", today + timedelta(days=120))):
            connection.execute(
                "INSERT INTO continuity_exercises (id, org_id, title, kind, status, scheduled_for, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'disaster_recovery_test', 'planned', %s, 'n', 'n')",
                ("reg-ex-%s-%s" % (key, org[:8]), org, "Reg exercise %s" % key, scheduled),
            )
        for key, due, status in (("late", today - timedelta(days=2), "in_progress"), ("far", today + timedelta(days=90), "draft"),
                                 ("done", today - timedelta(days=9), "cancelled")):
            connection.execute(
                "INSERT INTO access_reviews (org_id, title, system_name, source, reviewer_user_id, due_on, status, "
                "started_at, cancelled_at, cancelled_reason, created_at, updated_at) VALUES (%s, %s, 'Okta', "
                "'csv_import', %s, %s, %s, 'n', %s, %s, 'n', 'n')",
                (org, "Reg review %s" % key, admin, due, status, "n" if status == "cancelled" else None,
                 "Not needed" if status == "cancelled" else ""),
            )
        connection.execute(
            "INSERT INTO soc2_programs (org_id, report_type, period_start, period_end, categories, status, "
            "created_at, updated_at) VALUES (%s, 'type_2', %s, %s, %s, 'observation', 'n', 'n')",
            (org, today - timedelta(days=150), today + timedelta(days=20), ["security"]),
        )
        connection.commit()
    return org, admin
