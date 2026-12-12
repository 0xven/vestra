"""PCI DSS 6.5.1 / SOC 2 CC8.1: production changes are tracked and approved in Jira.

Reads recent change and release issues from the configured Jira project and
verifies that each issue carries both an assignee and an approved or reviewed
status. Fails visibly when unapproved or unassigned tickets exist, or when no
change issues are found in the project.

Vendor documentation:
https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/
"""

from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "6.5.1"
CHECK_MODULE = "jira_change_tracking"
SCOPE = (
    "Recent change and release issues in the configured Jira project must be "
    "assigned and carry an approved or reviewed status"
)
ENDPOINTS = [
    "GET /rest/api/3/search/jql",
]

APPROVED_STATUSES = frozenset({
    "approved",
    "cab approved",
    "change approved",
    "peer reviewed",
    "reviewed",
    "in review",
    "ready for release",
    "ready for deploy",
    "released",
    "deployed",
    "done",
    "closed",
    "resolved",
    "completed",
    "verified",
})

APPROVED_LABELS = frozenset({
    "approved",
    "cab-approved",
    "change-approved",
    "peer-reviewed",
    "reviewed",
})


def _extract_assignee(raw_assignee: Any) -> Optional[str]:
    if isinstance(raw_assignee, str):
        cleaned = raw_assignee.strip()
        return cleaned or None
    if isinstance(raw_assignee, dict):
        for key in ("displayName", "emailAddress", "name", "accountId"):
            value = raw_assignee.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
    return None


def _extract_status_name(raw_status: Any) -> str:
    if isinstance(raw_status, dict):
        return str(raw_status.get("name") or "").strip()
    if raw_status is None:
        return ""
    return str(raw_status).strip()


def _has_approval_decision(raw_approvals: Any) -> bool:
    if isinstance(raw_approvals, dict):
        cycles = raw_approvals.get("completedCycles") or raw_approvals.get("cycles") or []
        if isinstance(cycles, list):
            for cycle in cycles:
                if isinstance(cycle, dict) and str(cycle.get("finalDecision") or "").strip().lower() == "approved":
                    return True
    if isinstance(raw_approvals, list):
        for entry in raw_approvals:
            if isinstance(entry, dict):
                decision = str(entry.get("finalDecision") or entry.get("decision") or entry.get("status") or "").strip().lower()
                if decision == "approved":
                    return True
    return False


def _is_approved_or_reviewed(fields: Dict[str, Any], status_name: str) -> bool:
    explicit = fields.get("approved")
    if isinstance(explicit, bool):
        return explicit

    if _has_approval_decision(fields.get("approvals")):
        return True

    if status_name.lower() in APPROVED_STATUSES:
        return True

    raw_labels = fields.get("labels")
    if isinstance(raw_labels, list):
        for label in raw_labels:
            if str(label or "").strip().lower() in APPROVED_LABELS:
                return True

    return False


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        issues = client.list_recent_change_issues()
        if not isinstance(issues, list):
            raise ValueError("Jira client returned a non-list issues payload")

        project_key = str(getattr(client, "project_key", "") or "unknown")
        findings: List[Dict[str, Any]] = []
        compliant: List[str] = []

        for issue in issues:
            if not isinstance(issue, dict):
                raise ValueError("Jira issue entry must be an object")
            issue_key = str(issue.get("key") or issue.get("id") or "unknown")
            fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else issue
            summary = str(fields.get("summary") or "").strip()[:160]
            assignee = _extract_assignee(fields.get("assignee"))
            status_name = _extract_status_name(fields.get("status"))
            approved = _is_approved_or_reviewed(fields, status_name)

            reasons: List[str] = []
            if not assignee:
                reasons.append("no assignee recorded")
            if not approved:
                reasons.append("status '%s' lacks approval or review" % (status_name or "unknown"))

            if reasons:
                findings.append({
                    "key": issue_key,
                    "summary": summary,
                    "status": status_name or "unknown",
                    "assignee": assignee,
                    "reason": "; ".join(reasons),
                })
            else:
                compliant.append(issue_key)

        total = len(issues)
        listed_findings, findings_truncated = capped(findings)
        listed_compliant, compliant_truncated = capped(compliant)
        evidence = {
            "scope": SCOPE,
            "project_key": project_key,
            "total": total,
            "issues_evaluated": total,
            "compliant_count": len(compliant),
            "compliant_issues": listed_compliant,
            "finding_count": len(findings),
            "findings": listed_findings,
            "lists_truncated": findings_truncated or compliant_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="No change issues were found in Jira project %s, so change tracking could not be evidenced" % project_key,
            )

        if findings:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Jira change issues in %s lack assignment or approval"
                % (len(findings), total, project_key),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Jira change issues in %s are assigned and approved or reviewed" % (total, project_key),
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Jira change tracking could not be checked",
        )
