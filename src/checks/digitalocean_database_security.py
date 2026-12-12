"""PCI DSS 3.5.1 / SOC 2 CC6.1, A1.2: DigitalOcean Managed Databases enforce TLS, VPC networking, and trusted sources.

Lists every Managed Database cluster (`GET /v2/databases`) and its trusted-source
firewall rules (`GET /v2/databases/{id}/firewall`). A database cluster passes only
when:
  - TLS/SSL connection enforcement is enabled (`connection.ssl` is True)
  - A private VPC network (`private_network_uuid`) is attached
  - At least one trusted-source firewall rule is configured and no rule opens
    wildcard public access (`0.0.0.0/0`, `0.0.0.0`, `::/0`)

An empty database list returns `check_failed` so missing `database:read` scope
never reads as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.5.1"
CHECK_MODULE = "digitalocean_database_security"
SCOPE = (
    "DigitalOcean Managed Database clusters "
    "(TLS required, private VPC attached, and non-wildcard trusted-source firewall rules)"
)
ENDPOINTS = [
    "GET /v2/databases",
    "GET /v2/databases/{database_uuid}/firewall",
]
WILDCARD_IPS = frozenset({"0.0.0.0", "0.0.0.0/0", "::/0", "::"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "DigitalOcean Managed Databases enforce TLS and trusted-source firewalls",
    "description": (
        "Verifies that every DigitalOcean Managed Database cluster enforces TLS connections, "
        "attaches to a private VPC network, and restricts inbound access to explicit trusted sources."
    ),
    "category": "Cloud Infrastructure",
    "provider": "digitalocean",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the DigitalOcean Control Panel and navigate to Databases > Settings for each flagged cluster.",
        "Add explicit Trusted Sources (Droplets, tags, Kubernetes clusters, or static office IPs) and remove any 0.0.0.0/0 rules.",
        "Ensure TLS/SSL connections are required and place the cluster inside a private VPC network.",
        "Re-run the DigitalOcean checks in Vestra to confirm compliant database security.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        databases = client.list_databases()
        if not isinstance(databases, list) or not all(isinstance(d, dict) for d in databases):
            raise IntegrationError(
                "DigitalOcean Managed Database lookup did not return a valid list",
                kind="malformed_response",
            )

        if len(databases) == 0:
            evidence = {
                "scope": SCOPE,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "entities": [],
                "lists_truncated": False,
                "endpoints": ENDPOINTS,
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No DigitalOcean Managed Database clusters were returned; verify database:read token scope",
                summary="Nothing to evaluate; no DigitalOcean Managed Database clusters returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for db in databases:
            db_id = str(db.get("id") or db.get("name") or "unknown")
            db_name = str(db.get("name") or db_id)
            engine = str(db.get("engine") or "unknown")
            region = str(db.get("region") or "")
            conn = db.get("connection") if isinstance(db.get("connection"), dict) else {}
            ssl_enabled = conn.get("ssl") is True
            private_vpc = str(db.get("private_network_uuid") or "").strip()

            rules = client.list_database_firewall_rules(db_id)
            if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
                raise IntegrationError(
                    "DigitalOcean database firewall lookup was malformed for %s" % db_name,
                    kind="malformed_response",
                )

            wildcard_rules = [
                str(r.get("value") or "")
                for r in rules
                if str(r.get("type") or "").lower() == "ip_addr"
                and str(r.get("value") or "").strip() in WILDCARD_IPS
            ]

            reasons: List[str] = []
            if not ssl_enabled:
                reasons.append("TLS/SSL connection enforcement is not enabled")
            if not private_vpc:
                reasons.append("database cluster is not attached to a private VPC network")
            if len(rules) == 0:
                reasons.append("no trusted-source firewall rules are configured (open public access)")
            elif wildcard_rules:
                reasons.append("trusted-source firewall allows wildcard public IP: %s" % ", ".join(wildcard_rules))

            entity = {
                "id": db_id,
                "name": db_name,
                "resource_type": "digitalocean_database",
                "status": "failing" if reasons else "passing",
                "reason": "; ".join(reasons),
                "engine": engine,
                "region": region,
                "ssl_enabled": ssl_enabled,
                "private_network_attached": bool(private_vpc),
                "trusted_source_rule_count": len(rules),
            }
            if reasons:
                failing_entities.append(entity)
            else:
                passing_entities.append(entity)

        total = len(databases)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d DigitalOcean Managed Database clusters failed security posture checks"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d DigitalOcean Managed Database clusters enforce TLS, private VPC, and trusted sources" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "DigitalOcean Managed Database security posture could not be checked",
        )
