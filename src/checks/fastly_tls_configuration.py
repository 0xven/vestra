"""PCI DSS 4.2.1 / SOC 2 CC6.7: Fastly edge TLS configurations enforce TLS 1.2 or higher.

Lists Fastly TLS configurations (`GET /tls/configurations`) and verifies that
every configuration permits only TLS 1.2 or TLS 1.3. Configurations allowing
TLS 1.0, TLS 1.1, SSLv3, or declaring no TLS protocols fail. An empty list
returns `check_failed` so an unscoped token never reads as a pass.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "4.2.1"
CHECK_MODULE = "fastly_tls_configuration"
MINIMUM_TLS = (1, 2)
SCOPE = (
    "TLS protocol policies across all Fastly TLS configurations; only TLS 1.2 "
    "and TLS 1.3 may be enabled"
)
ENDPOINTS = ["GET /tls/configurations"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Fastly TLS configurations enforce TLS 1.2 or higher",
    "description": (
        "Verifies that every Fastly TLS configuration permits only TLS 1.2 or higher "
        "and disables legacy TLS 1.0 and TLS 1.1 protocols at the edge."
    ),
    "category": "Network & Edge",
    "provider": "fastly",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Fastly web interface and navigate to Security > TLS Management > Configurations.",
        "Inspect each flagged TLS configuration and migrate domains off legacy TLS 1.0 or TLS 1.1 profiles.",
        "Assign a TLS 1.2+ or TLS 1.3-only configuration to every production domain in scope.",
        "Re-run the Fastly checks in Vestra to confirm all edge TLS configurations enforce TLS 1.2 or higher.",
    ],
}

_VERSION_RE = re.compile(r"(\d+)\.(\d+)")


def _parse_tls_version(raw: Any) -> Optional[Tuple[int, int]]:
    text = str(raw or "").strip().lower()
    if not text:
        return None
    if "ssl" in text:
        return (0, 3)
    match = _VERSION_RE.search(text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)))


def _extract_protocols(config: Dict[str, Any]) -> List[str]:
    attrs = config.get("attributes") if isinstance(config.get("attributes"), dict) else config
    raw_protocols = attrs.get("tls_protocols")
    if isinstance(raw_protocols, list):
        return [str(item).strip() for item in raw_protocols if str(item).strip()]
    min_tls = attrs.get("min_tls_version") or attrs.get("default_tls_version")
    if min_tls is not None and str(min_tls).strip():
        return [str(min_tls).strip()]
    return []


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        configs = client.list_tls_configurations()
        if not isinstance(configs, list) or not all(isinstance(c, dict) for c in configs):
            raise IntegrationError(
                "Fastly TLS configuration lookup did not return a valid list",
                kind="malformed_response",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for cfg in configs:
            attrs = cfg.get("attributes") if isinstance(cfg.get("attributes"), dict) else cfg
            cfg_id = str(cfg.get("id") or attrs.get("name") or "unknown")
            name = str(attrs.get("name") or cfg_id)
            protocols = _extract_protocols(cfg)

            weak_protocols: List[str] = []
            unknown_protocols: List[str] = []
            for proto in protocols:
                parsed = _parse_tls_version(proto)
                if parsed is None:
                    unknown_protocols.append(proto)
                elif parsed < MINIMUM_TLS:
                    weak_protocols.append(proto)

            reasons: List[str] = []
            if not protocols:
                reasons.append("no TLS protocols declared on configuration")
            if weak_protocols:
                reasons.append("permits weak protocol(s): %s" % ", ".join(weak_protocols))
            if unknown_protocols:
                reasons.append("unrecognized TLS protocol value(s): %s" % ", ".join(unknown_protocols))

            if reasons:
                failing_entities.append({
                    "id": cfg_id,
                    "name": name,
                    "resource_type": "fastly_tls_configuration",
                    "status": "failing",
                    "tls_protocols": protocols,
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    "id": cfg_id,
                    "name": name,
                    "resource_type": "fastly_tls_configuration",
                    "status": "passing",
                    "tls_protocols": protocols,
                    "reason": "",
                })

        total = len(configs)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "required_minimum_tls": "1.2",
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No Fastly TLS configurations were returned; verify token scope (global:read) and TLS configuration access",
                summary="Nothing to evaluate; no Fastly TLS configurations returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Fastly TLS configuration(s) allow protocols below TLS 1.2"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Fastly TLS configuration(s) enforce TLS 1.2 or higher" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Fastly TLS configurations could not be checked",
        )
