"""SOC 2 CC6.1: the organization requires two-factor authentication.

Reads the organization object and passes only when GitHub reports
`two_factor_requirement_enabled` as true, which means the organization removes
any member who does not have two-factor authentication enabled.

GitHub returns `two_factor_requirement_enabled` only to organization owners. A
token that cannot see the field gets an organization object without it (or with
null). That is "this token cannot read the setting", not "the setting is off",
so the result is `check_failed` with an explanation rather than a fail or a
pass. Fixing it means using an organization owner's token (a classic token also
needs the admin:org scope); NullExpert only ever sends GET.

Vendor documentation:
https://docs.github.com/en/rest/orgs/orgs#get-an-organization
"""

from typing import Any

from src.checks.base import CheckResult, utc_now
from src.checks.support import check_failed

CONTROL_ID = "CC6.1"
CHECK_MODULE = "github_org_two_factor"
SCOPE = "The organization-wide two-factor authentication requirement on the configured GitHub organization"
ENDPOINTS = ["GET /orgs/{org}"]


def run(client: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        organization = client.get_organization()
        name = str(getattr(client, "organization", None) or organization.get("login") or "unknown")
        setting = organization.get("two_factor_requirement_enabled")

        if setting is None:
            message = (
                "GitHub did not return two_factor_requirement_enabled for %s. Only organization owners can "
                "read that setting, so this token cannot evidence it." % name
            )
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "check_failed", checked_at,
                {
                    "scope": SCOPE,
                    "organization": name,
                    "setting_returned": False,
                    "reason": "The field is visible only to organization owners",
                    "endpoints": ENDPOINTS,
                },
                error=message,
                summary="The two-factor requirement could not be read with this token",
            )
        if not isinstance(setting, bool):
            raise ValueError("GitHub returned a non-boolean two_factor_requirement_enabled value")

        evidence = {
            "scope": SCOPE,
            "organization": name,
            "setting_returned": True,
            "two_factor_requirement_enabled": setting,
            "endpoints": ENDPOINTS,
        }
        if setting:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "pass", checked_at, evidence,
                summary="%s requires two-factor authentication for its members" % name,
            )
        return CheckResult(
            CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
            summary="%s does not require two-factor authentication for its members" % name,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            CONTROL_ID, CHECK_MODULE, checked_at, SCOPE, exc,
            "The organization two-factor requirement could not be checked",
        )
