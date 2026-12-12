"""Workspace onboarding progress derived truthfully from real records.

Every milestone is computed on read inside one tenant-scoped transaction.
Sample records (`origin = 'sample'`) and demo check runs (`trigger = 'demo'`)
never satisfy a milestone or impersonate real setup progress.
"""

from typing import Any, Dict, List, Optional

from src.appstore.errors import PermissionError_
from src.appstore.store import Actor, AppStore, utc_now

TOTAL_STEPS = 6


def _require_manage(actor: Actor) -> None:
    if not actor.can("org_settings:manage"):
        raise PermissionError_(
            "Role '%s' cannot manage onboarding settings" % actor.role,
            detail={"permission": "org_settings:manage"},
        )


def get_onboarding_status(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Derive the 6 workspace setup milestones in one read transaction."""
    del actor, config

    with store.read(org_id=org_id) as connection:
        settings_row = connection.execute(
            "SELECT onboarding_dismissed_at FROM org_settings WHERE org_id = %s",
            (org_id,),
        ).fetchone()
        dismissed_at = settings_row["onboarding_dismissed_at"] if settings_row else None

        soc2_row = connection.execute(
            "SELECT EXISTS ("
            "SELECT 1 FROM soc2_programs WHERE org_id = %s AND origin != 'sample'"
            ") AS has_soc2_program",
            (org_id,),
        ).fetchone()
        has_soc2_program = bool(soc2_row and soc2_row["has_soc2_program"])

        framework_row = connection.execute(
            "SELECT "
            "COUNT(*) AS applicable_frameworks, "
            "COUNT(*) FILTER ("
            "  WHERE EXISTS ("
            "    SELECT 1 FROM users u "
            "    WHERE u.id = f.owner_user_id "
            "      AND u.org_id = f.org_id "
            "      AND u.origin != 'sample'"
            "  )"
            ") AS owned_applicable_frameworks "
            "FROM frameworks f "
            "WHERE f.org_id = %s "
            "  AND f.origin != 'sample' "
            "  AND EXISTS ("
            "    SELECT 1 FROM controls c "
            "    WHERE c.org_id = f.org_id "
            "      AND c.framework_id = f.id "
            "      AND c.origin != 'sample' "
            "      AND c.implementation_status != 'not_applicable'"
            "  )",
            (org_id,),
        ).fetchone()
        applicable_frameworks = int(framework_row["applicable_frameworks"]) if framework_row else 0
        owned_applicable_frameworks = int(framework_row["owned_applicable_frameworks"]) if framework_row else 0

        connector_row = connection.execute(
            "SELECT COUNT(*) AS count FROM connector_credentials "
            "WHERE org_id = %s AND secret IS NOT NULL",
            (org_id,),
        ).fetchone()
        configured_connectors = int(connector_row["count"]) if connector_row else 0

        runs_row = connection.execute(
            "SELECT "
            "COUNT(*) FILTER (WHERE trigger != 'demo') AS live_runs, "
            "COUNT(*) FILTER (WHERE trigger = 'demo') AS demo_runs, "
            "COUNT(*) FILTER ("
            "  WHERE trigger != 'demo' "
            "    AND (status = 'completed' OR (status = 'completed_with_errors' AND checks_completed > 0))"
            ") AS succeeded_live_runs "
            "FROM check_runs "
            "WHERE org_id = %s",
            (org_id,),
        ).fetchone()
        live_runs = int(runs_row["live_runs"]) if runs_row else 0
        demo_runs = int(runs_row["demo_runs"]) if runs_row else 0
        succeeded_live_runs = int(runs_row["succeeded_live_runs"]) if runs_row else 0

        policies_row = connection.execute(
            "SELECT "
            "COUNT(*) FILTER (WHERE origin != 'sample' AND status = 'published') AS published_real, "
            "COUNT(*) FILTER (WHERE origin = 'sample' AND status = 'published') AS published_sample "
            "FROM policies "
            "WHERE org_id = %s",
            (org_id,),
        ).fetchone()
        published_real_policies = int(policies_row["published_real"]) if policies_row else 0
        published_sample_policies = int(policies_row["published_sample"]) if policies_row else 0

        users_row = connection.execute(
            "SELECT COUNT(*) AS count FROM users "
            "WHERE org_id = %s AND active = 1 AND origin != 'sample'",
            (org_id,),
        ).fetchone()
        active_real_users = int(users_row["count"]) if users_row else 0

        trust_row = connection.execute(
            "SELECT published_at, slug FROM trust_center WHERE org_id = %s",
            (org_id,),
        ).fetchone()
        trust_slug = str(trust_row["slug"]).strip() if (trust_row and trust_row["slug"]) else ""
        trust_published = bool(trust_row and trust_row["published_at"] and trust_slug)

    frameworks_scoped = applicable_frameworks > 0 and (owned_applicable_frameworks > 0 or has_soc2_program)
    connector_configured = configured_connectors > 0 or succeeded_live_runs > 0
    policies_published = published_real_policies >= 1
    team_onboarded = active_real_users >= 2
    live_checks_run = live_runs >= 1
    has_demo_only_runs = live_runs == 0 and demo_runs > 0

    if frameworks_scoped:
        if owned_applicable_frameworks > 0 and has_soc2_program:
            frameworks_detail = "%d owned framework%s and SOC 2 program scope saved." % (
                owned_applicable_frameworks,
                "" if owned_applicable_frameworks == 1 else "s",
            )
        elif owned_applicable_frameworks > 0:
            frameworks_detail = "%d scoped framework%s assigned to an owner." % (
                owned_applicable_frameworks,
                "" if owned_applicable_frameworks == 1 else "s",
            )
        else:
            frameworks_detail = "SOC 2 program scope saved with applicable controls."
    else:
        frameworks_detail = "Assign a framework owner or save your SOC 2 program scope."

    if connector_configured:
        if configured_connectors > 0:
            connector_detail = "%d connector%s configured with encrypted credentials." % (
                configured_connectors,
                "" if configured_connectors == 1 else "s",
            )
        else:
            connector_detail = "Verified by a completed live check run."
    else:
        connector_detail = "No connector credentials stored yet."

    if policies_published:
        policies_detail = "%d published polic%s." % (
            published_real_policies,
            "y" if published_real_policies == 1 else "ies",
        )
    elif published_sample_policies > 0:
        policies_detail = "Only sample policies exist. Publish a real organization policy."
    else:
        policies_detail = "No published policies yet."

    if team_onboarded:
        team_detail = "%d active team members onboarded." % active_real_users
    else:
        team_detail = "%d of 2 active non-sample users added." % active_real_users

    if live_checks_run:
        checks_detail = "%d live check run%s recorded." % (
            live_runs,
            "" if live_runs == 1 else "s",
        )
    elif has_demo_only_runs:
        checks_detail = "Only demo check runs exist. Demo runs do not count as live evidence."
    else:
        checks_detail = "No live check runs recorded yet."

    if trust_published:
        trust_detail = "Published at /trust/%s." % trust_slug
    else:
        trust_detail = "Not published with a public address slug yet."

    steps: List[Dict[str, Any]] = [
        {
            "id": "frameworks_scoped",
            "title": "Scope your compliance frameworks",
            "description": "Assign a framework owner or save your SOC 2 program scope with applicable controls.",
            "completed": frameworks_scoped,
            "cta_label": "Open frameworks",
            "href": "/frameworks",
            "detail": frameworks_detail,
        },
        {
            "id": "connector_configured",
            "title": "Connect a cloud or identity provider",
            "description": "Store encrypted credentials for your cloud, identity, source control, or security providers.",
            "completed": connector_configured,
            "cta_label": "Configure integrations",
            "href": "/integrations",
            "detail": connector_detail,
        },
        {
            "id": "policies_published",
            "title": "Publish your first security policy",
            "description": "Draft, approve, and publish at least one non-sample policy for your organization.",
            "completed": policies_published,
            "cta_label": "Manage policies",
            "href": "/policies",
            "detail": policies_detail,
        },
        {
            "id": "team_onboarded",
            "title": "Add your compliance team",
            "description": "Add at least two active team members to support ownership and approval separation.",
            "completed": team_onboarded,
            "cta_label": "Invite team",
            "href": "/personnel",
            "detail": team_detail,
        },
        {
            "id": "live_checks_run",
            "title": "Run live automated checks",
            "description": "Run a manual or scheduled check against connected providers to record real evidence.",
            "completed": live_checks_run,
            "cta_label": "Run live checks",
            "href": "/monitoring",
            "detail": checks_detail,
        },
        {
            "id": "trust_center_published",
            "title": "Publish your Trust Center",
            "description": "Set a public slug and publish your Trust Center so customers can review live posture.",
            "completed": trust_published,
            "cta_label": "Configure Trust Center",
            "href": "/trust-center",
            "detail": trust_detail,
        },
    ]

    completed_count = sum(1 for step in steps if step["completed"])
    percent = round(completed_count * 100 / TOTAL_STEPS)

    return {
        "completed_count": completed_count,
        "total_count": TOTAL_STEPS,
        "percent": percent,
        "all_complete": completed_count == TOTAL_STEPS,
        "dismissed": dismissed_at is not None,
        "dismissed_at": dismissed_at,
        "has_demo_only_runs": has_demo_only_runs,
        "steps": steps,
    }


def dismiss_onboarding(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """Record onboarding dismissal for this organization."""
    _require_manage(actor)
    now = utc_now()
    with store.write(
        actor,
        "onboarding.dismiss",
        "org_settings",
        org_id,
        org_id=org_id,
        summary="Dismissed onboarding checklist",
    ) as connection:
        connection.execute(
            "INSERT INTO org_settings (org_id, onboarding_dismissed_at, updated_at, updated_by_user_id) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (org_id) DO UPDATE "
            "SET onboarding_dismissed_at = EXCLUDED.onboarding_dismissed_at, "
            "    updated_at = EXCLUDED.updated_at, "
            "    updated_by_user_id = EXCLUDED.updated_by_user_id",
            (org_id, now, now, actor.user_id),
        )
    return get_onboarding_status(store, actor, org_id)


def restore_onboarding(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """Clear onboarding dismissal for this organization."""
    _require_manage(actor)
    now = utc_now()
    with store.write(
        actor,
        "onboarding.restore",
        "org_settings",
        org_id,
        org_id=org_id,
        summary="Restored onboarding checklist",
    ) as connection:
        connection.execute(
            "UPDATE org_settings "
            "SET onboarding_dismissed_at = NULL, updated_at = %s, updated_by_user_id = %s "
            "WHERE org_id = %s",
            (now, actor.user_id, org_id),
        )
    return get_onboarding_status(store, actor, org_id)
