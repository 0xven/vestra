"""PCI DSS 6.5.1 / SOC 2 CC8.1: production changes are tracked and approved in Linear.

Reads recent issues from the configured Linear team via GraphQL and verifies
that every active non-canceled issue carries both an assignee and a reviewed,
approved, or completed workflow state (or approval label).
"""

from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.5.1"
CHECK_MODULE = "linear_change_tracking"
SCOPE = (
    "Recent non-canceled change and release issues in the configured Linear team "
    "must be assigned and carry a reviewed, approved, or completed workflow state"
)
ENDPOINTS = [
    "POST /graphql (issues)",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Linear change issues are assigned and approved",
    "description": (
        "Verifies that recent change and release issues in the configured Linear team "
        "have an assigned owner and carry a reviewed, approved, or completed workflow state."
    ),
    "category": "Change Management",
    "provider": "linear",
    "sla_hours": 48,
    "remediation_steps": [
        "Open the configured Linear team board and inspect each flagged change or release issue.",
        "Assign an accountable owner to every unassigned Linear change issue.",
        "Complete peer review or change approval and transition each issue to a reviewed, approved, or completed state.",
        "Re-run the Linear checks in Vestra to confirm change tracking compliance.",
    ],
}

APPROVED_STATES = frozenset({
    "approved",
    "cab approved",
    "change approved",
    "completed",
    "deployed",
    "done",
    "in review",
    "merged",
    "peer review",
    "peer reviewed",
    "ready for deploy",
    "ready for release",
    "released",
    "reviewed",
    "verified",
})

APPROVED_LABELS = frozenset({
    "approved",
    "cab-approved",
    "change-approved",
    "peer-reviewed",
    "reviewed",
})

CANCELED_STATES = frozenset({"canceled", "cancelled", "duplicate"})


def _extract_assignee(raw_assignee: Any) -> Optional[str]:
    if isinstance(raw_assignee, str):
        cleaned = raw_assignee.strip()
        return cleaned or None
    if isinstance(raw_assignee, dict):
        for key in ("name", "email", "id"):
            val = raw_assignee.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()
    return None


def _extract_state(raw_state: Any) -> Tuple[str, str]:
    if isinstance(raw_state, dict):
        return (
            str(raw_state.get("name") or "").strip(),
            str(raw_state.get("type") or "").strip().lower(),
        )
    if raw_state is None:
        return "", ""
    return str(raw_state).strip(), ""


def _extract_labels(raw_labels: Any) -> List[str]:
    nodes: Any = raw_labels
    if isinstance(raw_labels, dict):
        nodes = raw_labels.get("nodes") or []
    if not isinstance(nodes, list):
        return []
    out: List[str] = []
    for entry in nodes:
        if isinstance(entry, dict):
            name = str(entry.get("name") or "").strip()
            if name:
                out.append(name)
        elif isinstance(entry, str) and entry.strip():
            out.append(entry.strip())
    return out


def _is_approved_or_reviewed(state_name: str, state_type: str, labels: List[str], completed_at: Any) -> bool:
    if state_type == "completed":
        return True
    if completed_at is not None and str(completed_at).strip():
        return True
    if state_name.lower() in APPROVED_STATES:
        return True
    for label in labels:
        if label.lower() in APPROVED_LABELS:
            return True
    return False


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        issues = client.list_team_issues()
        if not isinstance(issues, list) or not all(isinstance(item, dict) for item in issues):
            raise IntegrationError(
                "Linear team issue lookup did not return a valid list of issue objects",
                kind="malformed_response",
            )

        team_key = str(getattr(client, "team_key", "") or "unknown")
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        canceled_skipped = 0

        for issue in issues:
            state_name, state_type = _extract_state(issue.get("state"))
            if state_type == "canceled" or state_name.lower() in CANCELED_STATES:
                canceled_skipped += 1
                continue

            identifier = str(issue.get("identifier") or issue.get("id") or "unknown").strip()
            title = str(issue.get("title") or "").strip()[:160]
            label_name = ("%s: %s" % (identifier, title)) if title else identifier
            assignee = _extract_assignee(issue.get("assignee"))
            labels = _extract_labels(issue.get("labels"))
            approved = _is_approved_or_reviewed(state_name, state_type, labels, issue.get("completedAt"))

            reasons: List[str] = []
            if not assignee:
                reasons.append("no assignee recorded")
            if not approved:
                reasons.append("workflow state '%s' lacks review or approval" % (state_name or "unknown"))

            if reasons:
                failing_entities.append({
                    "id": identifier,
                    "name": label_name,
                    "resource_type": "linear_issue",
                    "status": "failing",
                    "reason": "; ".join(reasons),
                    "workflow_state": state_name or "unknown",
                    "assignee": assignee,
                })
            else:
                passing_entities.append({
                    "id": identifier,
                    "name": label_name,
                    "resource_type": "linear_issue",
                    "status": "passing",
                    "reason": "",
                    "workflow_state": state_name or "unknown",
                    "assignee": assignee,
                })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "team_key": team_key,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "canceled_skipped": canceled_skipped,
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No active Linear issues were returned for team %s; verify team_key and API key read permissions"
                    % team_key
                ),
                summary="Nothing to evaluate; no active Linear issues returned for team %s" % team_key,
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Linear issues in team %s lack assignment or review approval"
                % (len(failing_entities), total, team_key),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Linear issues in team %s are assigned and reviewed or completed" % (total, team_key),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Linear change tracking could not be checked",
        )
