"""SOC 2 CC6.7 and PCI DSS 4.2.1: every active zone redirects HTTP to HTTPS.

Reads the "Always Use HTTPS" setting of every active Cloudflare zone and passes
only when each zone's value is `on`. The setting redirects plain HTTP requests
to HTTPS at the edge, so data in transit to the zone does not travel in the
clear by default. It is separate from `cloudflare_tls_minimum`, which checks
the minimum TLS version (and reads the same setting as one of its two tests).

A zone for which Cloudflare returns no value cannot be evaluated, so the result
is `check_failed`, never a pass.

Token permission: Zone Settings Read (plus Zone Read to list zones).

Vendor documentation:
https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "CC6.7"
CHECK_MODULE = "cloudflare_always_use_https"
SCOPE = "The Always Use HTTPS setting on every active Cloudflare zone; confirm which zones are in scope"
ENDPOINTS = ["GET /zones", "GET /zones/{zone_id}/settings/always_use_https"]


def run(client: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        every_zone = client.list_zones()
        zones = [zone for zone in every_zone if str(zone.get("status", "")).lower() == "active"]
        findings: List[Dict[str, Any]] = []
        compliant: List[Dict[str, str]] = []

        for zone in zones:
            zone_id = str(zone.get("id", ""))
            name = str(zone.get("name", "unknown"))
            value = client.get_zone_setting(zone_id, "always_use_https").get("value")
            if not isinstance(value, str) or not value.strip():
                raise IntegrationError(
                    "Cloudflare returned no always_use_https value for zone %s" % name, kind="malformed_response"
                )
            if value.strip().lower() == "on":
                compliant.append({"zone": name, "zone_id": zone_id})
            else:
                findings.append({
                    "zone": name, "zone_id": zone_id, "always_use_https": value.strip().lower(),
                    "reason": "Always Use HTTPS is %s" % value.strip().lower(),
                })

        total = len(zones)
        evidence = {
            "scope": SCOPE,
            "zones_listed_total": len(every_zone),
            "zones_checked": total,
            "compliant_zones": compliant,
            "findings": findings,
            "endpoints": ENDPOINTS,
        }
        if total == 0:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "check_failed", checked_at, evidence,
                error="No active zones were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )
        if findings:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
                summary="%d of %d active zones do not redirect HTTP to HTTPS" % (len(findings), total),
            )
        return CheckResult(
            CONTROL_ID, CHECK_MODULE, "pass", checked_at, evidence,
            summary="All %d active zones redirect HTTP to HTTPS" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            CONTROL_ID, CHECK_MODULE, checked_at, SCOPE, exc,
            "The Always Use HTTPS setting could not be checked",
        )
