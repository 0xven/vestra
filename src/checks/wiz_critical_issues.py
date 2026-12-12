"""PCI DSS 11.3.1 / SOC 2 CC7.1, CC7.2: Wiz open critical and high security issues.

Queries Wiz for connected cloud accounts and open or in-progress security
issues. Any open or in-progress CRITICAL or HIGH issue fails the control.

When Wiz returns zero cloud accounts and zero failing issues, the check returns
`check_failed` rather than a false pass so an unscoped service account or empty
tenant cannot appear compliant.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "11.3.1"
CHECK_MODULE = "wiz_critical_issues"
SCOPE = "Open and in-progress CRITICAL and HIGH security issues across Wiz-monitored cloud accounts"
ENDPOINTS = [
    "POST /graphql (cloudAccounts)",
    "POST /graphql (issues: OPEN, IN_PROGRESS)",
]
FAILING_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
OPEN_STATUSES = frozenset({"OPEN", "IN_PROGRESS"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Wiz has zero open critical or high security issues",
    "description": (
        "Verifies that connected Wiz cloud environments carry no unresolved CRITICAL "
        "or HIGH security issues in OPEN or IN_PROGRESS state."
    ),
    "category": "Cloud Security Posture",
    "provider": "wiz",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Wiz console and filter Issues by Status OPEN or IN_PROGRESS and Severity CRITICAL or HIGH.",
        "Triage each flagged cloud resource, remediate the underlying misconfiguration or vulnerability, and verify closure.",
        "Document a time-bound exception with an expiry date in Vestra for any finding under approved mitigation.",
        "Re-run the Wiz checks in Vestra to confirm zero open critical or high issues remain.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        accounts = client.list_cloud_accounts()
        issues = client.list_open_issues()
        if not isinstance(accounts, list) or not all(isinstance(a, dict) for a in accounts):
            raise IntegrationError("Wiz cloud accounts lookup did not return a valid list", kind="malformed_response")
        if not isinstance(issues, list) or not all(isinstance(i, dict) for i in issues):
            raise IntegrationError("Wiz issues lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        critical_count = 0
        high_count = 0

        for issue in issues:
            issue_id = str(issue.get("id") or "unknown")
            severity = str(issue.get("severity") or "UNKNOWN").strip().upper()
            issue_status = str(issue.get("status") or "OPEN").strip().upper()
            rule = issue.get("sourceRule") if isinstance(issue.get("sourceRule"), dict) else {}
            rule_name = str(rule.get("name") or "Security issue")
            snapshot = issue.get("entitySnapshot") if isinstance(issue.get("entitySnapshot"), dict) else {}
            target_name = str(snapshot.get("name") or snapshot.get("id") or issue_id)
            cloud_platform = str(snapshot.get("cloudPlatform") or "")
            label = "%s (%s)" % (target_name, rule_name)

            if issue_status in OPEN_STATUSES and severity in FAILING_SEVERITIES:
                if severity == "CRITICAL":
                    critical_count += 1
                elif severity == "HIGH":
                    high_count += 1
                failing_entities.append({
                    "id": issue_id,
                    "name": label,
                    "resource_type": "wiz_issue",
                    "status": "failing",
                    "severity": severity,
                    "issue_status": issue_status,
                    "cloud_platform": cloud_platform or None,
                    "created_at": issue.get("createdAt"),
                    "reason": "Open %s Wiz issue (%s): %s" % (severity, issue_status, rule_name),
                })
            else:
                passing_entities.append({
                    "id": issue_id,
                    "name": label,
                    "resource_type": "wiz_issue",
                    "status": "passing",
                    "severity": severity,
                    "issue_status": issue_status,
                    "cloud_platform": cloud_platform or None,
                    "created_at": issue.get("createdAt"),
                    "reason": "",
                })

        if len(accounts) == 0 and len(failing_entities) == 0:
            evidence: Dict[str, Any] = {
                "scope": SCOPE,
                "endpoints": list(ENDPOINTS),
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "critical_count": 0,
                "high_count": 0,
                "cloud_accounts_scanned": 0,
                "entities": [],
                "lists_truncated": False,
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No Wiz cloud accounts were returned, so open critical issues cannot be verified; check read:cloud_accounts and read:issues scopes",
                summary="Nothing to evaluate; no Wiz cloud accounts returned",
            )

        # When zero open issues exist across monitored cloud accounts, record the
        # monitored cloud accounts as verified passing entities.
        if not failing_entities and not passing_entities:
            for account in accounts:
                acct_id = str(account.get("id") or account.get("externalId") or "unknown")
                acct_name = str(account.get("name") or acct_id)
                passing_entities.append({
                    "id": acct_id,
                    "name": acct_name,
                    "resource_type": "wiz_cloud_account",
                    "status": "passing",
                    "cloud_provider": account.get("cloudProvider"),
                    "reason": "",
                })

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "critical_count": critical_count,
            "high_count": high_count,
            "cloud_accounts_scanned": len(accounts),
            "entities": listed_entities,
            "lists_truncated": truncated,
        }

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d open critical or high Wiz security issue(s) found (%d critical, %d high)"
                % (len(failing_entities), critical_count, high_count),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="Zero open critical or high Wiz issues across %d connected cloud account(s)"
            % len(accounts),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Wiz open critical security issues could not be checked",
        )
