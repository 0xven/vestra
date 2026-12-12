"""Control 4.2.1: strong cryptography protects data in transit at the edge.

Reads the minimum TLS version and the always-use-HTTPS setting for every active
Cloudflare zone. PCI DSS requires TLS 1.2 or higher, so a zone permitting
TLS 1.0 or 1.1 is a hard failure rather than an advisory finding.

Vendor documentation:
https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now

CONTROL_ID = "4.2.1"
CHECK_MODULE = "cloudflare_tls_minimum"
MINIMUM_TLS = (1, 2)


def _parse_version(value: str) -> tuple:
    parts = str(value).strip().split(".")
    try:
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 else 0)
    except (ValueError, IndexError):
        return (0, 0)


def run(client: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        zones = [zone for zone in client.list_zones() if str(zone.get("status", "")).lower() == "active"]
        findings: List[Dict[str, Any]] = []
        compliant: List[Dict[str, str]] = []

        for zone in zones:
            zone_id = str(zone.get("id", ""))
            name = str(zone.get("name", "unknown"))
            minimum = str(client.get_zone_setting(zone_id, "min_tls_version").get("value", ""))
            https_only = str(client.get_zone_setting(zone_id, "always_use_https").get("value", "")).lower()

            reasons = []
            if _parse_version(minimum) < MINIMUM_TLS:
                reasons.append("minimum TLS version is %s" % (minimum or "unset"))
            if https_only != "on":
                reasons.append("always use HTTPS is %s" % (https_only or "unset"))

            if reasons:
                findings.append({"zone": name, "zone_id": zone_id, "min_tls_version": minimum, "always_use_https": https_only, "reason": "; ".join(reasons)})
            else:
                compliant.append({"zone": name, "min_tls_version": minimum})

        total = len(zones)
        status = "pass" if total > 0 and not findings else "fail"
        evidence = {
            "scope": "Every active Cloudflare zone; confirm which zones are in the cardholder data environment",
            "required_minimum_tls": "1.2",
            "zones_checked": total,
            "compliant_zones": compliant,
            "findings": findings,
            "endpoints": [
                "GET /zones",
                "GET /zones/{zone_id}/settings/min_tls_version",
                "GET /zones/{zone_id}/settings/always_use_https",
            ],
        }
        if total == 0:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
                summary="No active zones were returned, so transport encryption could not be evidenced",
            )
        summary = (
            "All %d active zones require TLS 1.2 or higher over HTTPS" % total
            if status == "pass"
            else "%d of %d active zones allow weak transport settings" % (len(findings), total)
        )
        return CheckResult(CONTROL_ID, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return CheckResult(
            CONTROL_ID,
            CHECK_MODULE,
            "check_failed",
            checked_at,
            {"scope": "Edge TLS settings", "exception_type": type(exc).__name__},
            error=str(exc) or type(exc).__name__,
            summary="Edge TLS settings could not be checked",
        )
