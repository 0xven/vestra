"""First-run sample data.

Everything written here is tagged origin='sample' so the UI can badge it and
`scripts/nullexpert.sh purge-samples` can remove it. Sample records must never be
mistaken for real audit evidence.

The one exception is the framework and control rows synced from
`catalogs/*.json` (see `seed_compliance.sync_catalogs`): they are real content in
a sample and a real workspace alike, carry origin='catalog', and a purge keeps
them.
"""

from typing import Any, Dict, List

from src.appstore import auth as auth_api
from src.appstore.errors import ValidationError
from src.appstore.store import Actor, AppStore, utc_now

# Local development only. Every seeded sample user shares this password so a
# fresh checkout can log in without a manual bootstrap step. Never use this
# outside local development; RUNBOOK.md says so loudly.
DEV_PASSWORD = "nullexpert-dev-only"

SAMPLE_USERS: List[Dict[str, str]] = [
    {"id": "venkatesh", "name": "Venkatesh C", "email": "venkatesh@example.test", "role": "admin", "title": "Chief Information Security Officer"},
    {"id": "alex-kennedy", "name": "Alex Kennedy", "email": "alex.kennedy@example.test", "role": "approver", "title": "Compliance Lead"},
    {"id": "priya-raman", "name": "Priya Raman", "email": "priya.raman@example.test", "role": "owner", "title": "Security Engineer"},
    {"id": "security", "name": "Security Team", "email": "security@example.test", "role": "owner", "title": "Security"},
    {"id": "people", "name": "People Team", "email": "people@example.test", "role": "owner", "title": "People Operations"},
    {"id": "engineering", "name": "Engineering", "email": "engineering@example.test", "role": "owner", "title": "Engineering"},
    {"id": "it", "name": "IT Operations", "email": "it@example.test", "role": "owner", "title": "IT"},
    {"id": "privacy", "name": "Privacy Office", "email": "privacy@example.test", "role": "approver", "title": "Privacy"},
    {"id": "ben-aldridge", "name": "Ben Aldridge", "email": "ben.aldridge@example.test", "role": "employee", "title": "Account Manager"},
    {"id": "dana-reed", "name": "Dana Reed", "email": "dana.reed@example.test", "role": "employee", "title": "Support Specialist"},
]

#  Mirrors the records the prototype UI used to hold in React state.
SAMPLE_POLICIES: List[Dict[str, Any]] = [
    {"title": "Access Control Policy", "owner": "alex-kennedy", "state": "published", "controls": ["7.2.4", "8.4.2"]},
    {"title": "Asset Management Policy", "owner": "it", "state": "published", "controls": []},
    {"title": "Business Continuity and Disaster Recovery Plan", "owner": "security", "state": "published", "controls": ["12.10.1"]},
    {"title": "Code of Conduct", "owner": "people", "state": "needs_review", "controls": []},
    {"title": "Cryptography Policy", "owner": "security", "state": "published", "controls": ["4.2.1", "3.5.1"]},
    {"title": "Data Management Policy", "owner": "privacy", "state": "published", "controls": ["3.2.1"]},
    {"title": "Human Resources Security Policy", "owner": "people", "state": "published", "controls": []},
    {"title": "Incident Response Plan", "owner": "security", "state": "needs_review", "controls": ["12.10.1"]},
    {"title": "Information Security Policy", "owner": "security", "state": "draft", "controls": ["12.1.1"]},
    {"title": "Operations Security Policy", "owner": "engineering", "state": "published", "controls": ["6.2.1"]},
]

BODY = (
    "Purpose\n\n"
    "This policy defines the requirements, ownership, and evidence needed to operate "
    "this control area consistently.\n\n"
    "Scope\n\n"
    "It applies to all personnel and to every system that stores, processes, or "
    "transmits company or customer information.\n\n"
    "Requirements\n\n"
    "Access follows least privilege. Control owners review exceptions and evidence on "
    "a recurring schedule. Deviations are recorded with a compensating control and an "
    "expiry date.\n\n"
    "Review\n\n"
    "This policy is reviewed annually and after any material change.\n"
)


def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. Existing rows are left alone so user edits survive a re-seed."""
    from src.appstore import policies as policy_api

    system = Actor.system()
    created_users = 0
    now = utc_now()

    dev_password_hash = auth_api.hash_password(DEV_PASSWORD)
    with store.write(system, "seed.users", "system", "seed", org_id=org_id, summary="Seeded sample users") as connection:
        for person in SAMPLE_USERS:
            if connection.execute("SELECT 1 FROM users WHERE id = %s AND org_id = %s", (person["id"], org_id)).fetchone():
                # A workspace seeded before the 0007 migration added password_hash
                # has this column NULL on rows that already existed. Backfill the
                # dev password on sample rows only; a real user's password is
                # never invented for them.
                connection.execute(
                    "UPDATE users SET password_hash = %s "
                    "WHERE id = %s AND origin = 'sample' AND password_hash IS NULL",
                    (dev_password_hash, person["id"]),
                )
                continue
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at, password_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s, 1, 'sample', %s, %s)",
                (person["id"], org_id, person["name"], person["email"], person["role"], person["title"], now, dev_password_hash),
            )
            created_users += 1

    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    created_policies = 0
    #  A policy to control mapping now points at a control row, and the catalog is
    #  seeded further down, so the mappings are collected here and applied once the
    #  controls exist. See KLR-045.
    pending_control_maps: List[Dict[str, Any]] = []

    with store.read(org_id=org_id) as connection:
        existing_titles = {row["title"]: row["id"] for row in connection.execute("SELECT id, title FROM policies").fetchall()}
        linked_policies = {row["policy_id"] for row in connection.execute("SELECT DISTINCT policy_id FROM control_policies").fetchall()}

    for record in SAMPLE_POLICIES:
        if record["title"] in existing_titles:
            #  A workspace seeded before the mapping fix has the policy but no links.
            #  Backfill once; a policy that already has any link is left alone.
            existing_id = existing_titles[record["title"]]
            if record["controls"] and existing_id not in linked_policies:
                pending_control_maps.append({"policy_id": existing_id, "controls": record["controls"]})
            continue
        author = store.actor_from_user_id(org_id, record["owner"])
        policy = policy_api.create_policy(
            store,
            author,
            org_id,
            {
                "title": record["title"],
                "body": BODY,
                "summary": "Sample policy seeded for demonstration.",
                "owner_user_id": record["owner"],
                "origin": "sample",
            },
        )
        created_policies += 1
        if record["controls"]:
            pending_control_maps.append({"policy_id": policy["id"], "controls": record["controls"]})
        if record["state"] == "draft":
            continue
        policy_api.submit(store, author, org_id, policy["id"])
        # The seeded author is never the approver, matching the real rule.
        reviewer = approver if author.user_id != approver.user_id else admin
        policy_api.approve(store, reviewer, org_id, policy["id"])
        policy_api.publish(store, reviewer, org_id, policy["id"])
        # Acknowledge most assignments so acceptance percentages are meaningful.
        # Deterministic, so a re-seed on a fresh database produces the same numbers.
        with store.write(system, "seed.acknowledge", "policy", policy["id"], org_id=org_id, summary="Seeded acknowledgements") as connection:
            pending = connection.execute(
                "SELECT id FROM policy_assignments WHERE policy_id = %s ORDER BY id", (policy["id"],)
            ).fetchall()
            keep_open = 1 + (len(record["title"]) % 3)
            for assignment in pending[: max(0, len(pending) - keep_open)]:
                connection.execute(
                    "UPDATE policy_assignments SET acknowledged_at = %s WHERE id = %s", (utc_now(), assignment["id"])
                )

        if record["state"] == "needs_review":
            with store.write(system, "policy.review_due", "policy", policy["id"], org_id=org_id, summary="Review window elapsed") as connection:
                connection.execute(
                    "UPDATE policies SET status = 'needs_review', updated_at = %s WHERE id = %s",
                    (utc_now(), policy["id"]),
                )

    from src.appstore import controls as control_api
    from src.appstore.seed_compliance import seed_compliance
    from src.appstore.seed_people import seed_people
    from src.appstore.seed_program import seed_program
    from src.appstore.seed_risk import seed_risk
    from src.appstore.seed_trust import seed_trust
    compliance = seed_compliance(store, org_id)

    #  Now that the catalog exists, the collected mappings resolve to control rows
    #  and become real proof for those controls. A sample referring to a control the
    #  catalog no longer carries is skipped rather than aborting the seed.
    for pending in pending_control_maps:
        with store.read(org_id=org_id) as connection:
            resolved = []
            for reference in pending["controls"]:
                try:
                    resolved.append(control_api.resolve_control_ref(connection, org_id, reference))
                except ValidationError:
                    continue
        for control_id in resolved:
            control_api.link_policy(store, admin, org_id, control_id, pending["policy_id"])

    people = seed_people(store, org_id)
    risk = seed_risk(store, org_id)
    # Program records link to seeded controls, vendors, and documents.
    program = seed_program(store, org_id)
    # Customer trust runs last: its answers point at seeded policies, documents,
    # and controls, and its Trust Center lists seeded subprocessors.
    trust = seed_trust(store, org_id)
    # The SOC 2 surfaces point at all of the above.
    from src.appstore.seed_soc2 import seed_soc2
    soc2 = seed_soc2(store, org_id)

    return {
        "users": created_users, "policies": created_policies,
        **compliance, **people, **risk, **program, **trust, **soc2,
    }


def purge_samples(store: AppStore, org_id: str) -> Dict[str, int]:
    """Removes sample records. Audit history is append-only and is preserved."""
    system = Actor.system()
    with store.write(system, "seed.purge", "system", "seed", org_id=org_id, summary="Purged sample records") as connection:
        from src.appstore.seed_program import PURGE_TABLES
        from src.appstore.seed_soc2 import PURGE_TABLES as SOC2_PURGE_TABLES
        # SOC 2 surfaces, then program records: they reference controls,
        # vendors, people, and documents.
        for table in SOC2_PURGE_TABLES + PURGE_TABLES:
            connection.execute("DELETE FROM %s WHERE origin = 'sample' AND org_id = %%s" % table, (org_id,))
        connection.execute("DELETE FROM questionnaires WHERE origin = 'sample' AND org_id = %s", (org_id,))
        connection.execute("DELETE FROM answers WHERE origin = 'sample' AND org_id = %s", (org_id,))
        connection.execute("DELETE FROM vulnerabilities WHERE origin = 'sample' AND org_id = %s", (org_id,))
        connection.execute("DELETE FROM risks WHERE origin = 'sample' AND org_id = %s", (org_id,))
        connection.execute("DELETE FROM vendors WHERE origin = 'sample' AND org_id = %s", (org_id,))
        connection.execute("DELETE FROM security_tasks WHERE origin = 'sample' AND org_id = %s", (org_id,))
        connection.execute("DELETE FROM access_requests WHERE origin = 'sample' AND org_id = %s", (org_id,))
        for table in ("audits", "documents", "controls", "frameworks"):
            connection.execute("DELETE FROM %s WHERE origin = 'sample' AND org_id = %%s" % table, (org_id,))
        has_common_controls = bool(
            connection.execute("SELECT to_regclass('public.common_controls') IS NOT NULL AS exists").fetchone()["exists"]
        )
        if has_common_controls:
            connection.execute("DELETE FROM common_controls WHERE origin = 'sample' AND org_id = %s", (org_id,))
        # Trust Center selections reference records by id without a foreign key,
        # because one column points at four different tables. A selection whose
        # record has gone is dropped here rather than left to be withheld forever.
        for kind, table, column in (
            ("framework", "frameworks", "id"), ("document", "documents", "id"),
            ("answer", "answers", "id"), ("subprocessor", "vendors", "id"),
        ):
            connection.execute(
                "DELETE FROM trust_center_items WHERE kind = %%s AND org_id = %%s AND ref_id NOT IN "
                "(SELECT %s FROM %s WHERE org_id = %%s)" % (column, table),
                (kind, org_id, org_id),
            )
        # `answer_sources.ref_id` is polymorphic for the same reason and needs the
        # same cleanup, or an answer keeps a source row pointing at nothing.
        for kind, table in (("policy", "policies"), ("document", "documents"), ("control", "controls")):
            connection.execute(
                "DELETE FROM answer_sources WHERE kind = %%s AND org_id = %%s AND ref_id NOT IN "
                "(SELECT id FROM %s WHERE org_id = %%s)" % table,
                (kind, org_id, org_id),
            )
        policy_ids = [
            row["id"] for row in connection.execute(
                "SELECT id FROM policies WHERE origin = 'sample' AND org_id = %s", (org_id,)
            ).fetchall()
        ]
        for policy_id in policy_ids:
            connection.execute("DELETE FROM policy_assignments WHERE policy_id = %s AND org_id = %s", (policy_id, org_id))
            connection.execute("DELETE FROM control_policies WHERE policy_id = %s AND org_id = %s", (policy_id, org_id))
            connection.execute("DELETE FROM policy_versions WHERE policy_id = %s AND org_id = %s", (policy_id, org_id))
            connection.execute("DELETE FROM policies WHERE id = %s AND org_id = %s", (policy_id, org_id))

        # KLR-103: `seed_compliance` marks catalog controls implemented with
        # sample documents and sample owners. Once sample records are purged,
        # reset any catalog control still marked 'implemented' without real
        # (non-sample, non-demo) proof back to 'not_started', and clear sample
        # owners from catalog/common-control rows so sample users are not pinned.
        from src.appstore import controls as controls_api

        now = utc_now()
        reset_controls = 0
        implemented_catalog = connection.execute(
            "SELECT * FROM controls "
            "WHERE org_id = %s AND origin = 'catalog' AND implementation_status = 'implemented'",
            (org_id,),
        ).fetchall()
        for ctrl in implemented_catalog:
            docs_count, policies_count = controls_api._proving_counts(connection, org_id, ctrl["id"])
            if docs_count > 0 or policies_count > 0:
                continue
            has_live_pass = connection.execute(
                "SELECT 1 FROM evidence_snapshots es "
                "JOIN check_runs r ON r.id = es.run_id AND r.org_id = es.org_id "
                "WHERE es.org_id = %s AND r.trigger != 'demo' AND es.status = 'pass' "
                "AND es.control_id = %s "
                "AND (es.check_module = ANY(%s::text[]) OR es.check_module = %s) "
                "LIMIT 1",
                (org_id, ctrl["code"], ctrl["check_modules"] or [], ctrl["check_module"]),
            ).fetchone()
            if has_live_pass:
                continue
            monitor_proof, monitor_blockers = controls_api._monitor_standing(connection, org_id, ctrl)
            if monitor_proof and not monitor_blockers:
                continue
            connection.execute(
                "UPDATE controls SET implementation_status = 'not_started', updated_at = %s "
                "WHERE id = %s AND org_id = %s",
                (now, ctrl["id"], org_id),
            )
            reset_controls += 1

        owner_tables = ("controls", "frameworks", "common_controls") if has_common_controls else ("controls", "frameworks")
        for table in owner_tables:
            connection.execute(
                "UPDATE %s SET owner_user_id = NULL, updated_at = %%s "
                "WHERE org_id = %%s AND owner_user_id IN "
                "(SELECT id FROM users WHERE origin = 'sample' AND org_id = %%s)" % table,
                (now, org_id, org_id),
            )
        # A sample user may still be referenced by policies, controls, tasks,
        # access decisions, or the append-only audit trail. Enumerating tables by
        # hand went stale every phase, so the references are derived from the
        # schema: every foreign key that points at users is followed.
        referenced = set()
        tables = [
            row["tablename"] for row in connection.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            ).fetchall()
        ]
        for table in tables:
            fk_rows = connection.execute(
                "SELECT kcu.column_name AS from_column "
                "FROM information_schema.table_constraints tc "
                "JOIN information_schema.key_column_usage kcu "
                "  ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema "
                "JOIN information_schema.constraint_column_usage ccu "
                "  ON tc.constraint_name = ccu.constraint_name AND tc.table_schema = ccu.table_schema "
                "WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_name = %s AND ccu.table_name = 'users'",
                (table,),
            ).fetchall()
            for key in fk_rows:
                column = key["from_column"]
                for row in connection.execute(
                    "SELECT DISTINCT %s AS id FROM %s WHERE %s IS NOT NULL AND org_id = %%s"
                    % (column, table, column),
                    (org_id,),
                ).fetchall():
                    referenced.add(row["id"])

        deleted, deactivated = 0, 0
        for person in connection.execute(
            "SELECT id FROM users WHERE origin = 'sample' AND org_id = %s", (org_id,)
        ).fetchall():
            if person["id"] in referenced:
                connection.execute("UPDATE users SET active = 0 WHERE id = %s AND org_id = %s", (person["id"], org_id))
                deactivated += 1
            else:
                connection.execute("DELETE FROM users WHERE id = %s AND org_id = %s", (person["id"], org_id))
                deleted += 1
    return {
        "policies": len(policy_ids),
        "users_deleted": deleted,
        "users_deactivated": deactivated,
        "controls_reset": reset_controls,
    }
