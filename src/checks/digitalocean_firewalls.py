"""PCI DSS 1.3.1 / SOC 2 CC6.6: DigitalOcean Droplets are protected by restrictive Cloud Firewalls.

Lists Droplets and Cloud Firewalls in the DigitalOcean account and verifies:
  1. Every active Droplet is covered by at least one Cloud Firewall (via
     droplet_ids or matching tags).
  2. No Cloud Firewall allows unrestricted public ingress (0.0.0.0/0 or ::/0)
     to administrative or database ports (22, 3389, 3306, 5432, 6379, 27017,
     or all ports).

When both droplets and firewalls are empty, returns `check_failed` so missing
read scopes never read as a pass.
"""

from typing import Any, Dict, List, Set

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "1.3.1"
CHECK_MODULE = "digitalocean_firewalls"
SCOPE = (
    "DigitalOcean Droplets and Cloud Firewalls "
    "(every Droplet covered by a firewall and no public ingress to admin or database ports)"
)
ENDPOINTS = [
    "GET /v2/droplets?per_page=200",
    "GET /v2/firewalls?per_page=200",
]
PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0", "0.0.0.0", "::"})
SENSITIVE_PORTS = (22, 3389, 3306, 5432, 6379, 27017)

CHECK_METADATA: Dict[str, Any] = {
    "title": "DigitalOcean Cloud Firewalls restrict public ingress and cover Droplets",
    "description": (
        "Verifies that every DigitalOcean Droplet is attached to at least one Cloud Firewall "
        "and that no firewall exposes SSH, RDP, database ports, or all ports to 0.0.0.0/0 or ::/0."
    ),
    "category": "Cloud Infrastructure",
    "provider": "digitalocean",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the DigitalOcean Control Panel and navigate to Networking > Firewalls.",
        "Attach every uncovered Droplet (directly or via tags) to an appropriate Cloud Firewall.",
        "Restrict inbound SSH, RDP, and database port rules to trusted VPN or VPC CIDR blocks instead of 0.0.0.0/0 or ::/0.",
        "Re-run the DigitalOcean checks in Vestra to confirm compliant firewall coverage.",
    ],
}


def _exposed_sensitive_ports(ports_value: Any) -> List[str]:
    text = str(ports_value if ports_value is not None else "").strip().lower()
    if text in ("", "0", "all", "1-65535", "0-65535"):
        return ["all"]
    if "-" in text:
        parts = text.split("-", 1)
        try:
            low = int(parts[0].strip())
            high = int(parts[1].strip())
        except ValueError:
            return []
        if low <= 1 and high >= 65535:
            return ["all"]
        return [str(port) for port in SENSITIVE_PORTS if low <= port <= high]
    try:
        port_num = int(text)
    except ValueError:
        return []
    return [str(port_num)] if port_num in SENSITIVE_PORTS else []


def _is_public_source(sources: Any) -> bool:
    if not isinstance(sources, dict):
        return False
    addresses = sources.get("addresses")
    if not isinstance(addresses, list):
        return False
    return any(str(addr).strip() in PUBLIC_CIDRS for addr in addresses)


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        droplets = client.list_droplets()
        if not isinstance(droplets, list) or not all(isinstance(d, dict) for d in droplets):
            raise IntegrationError(
                "DigitalOcean Droplet lookup did not return a valid list",
                kind="malformed_response",
            )
        firewalls = client.list_firewalls()
        if not isinstance(firewalls, list) or not all(isinstance(f, dict) for f in firewalls):
            raise IntegrationError(
                "DigitalOcean Cloud Firewall lookup did not return a valid list",
                kind="malformed_response",
            )

        if len(droplets) == 0 and len(firewalls) == 0:
            evidence = {
                "scope": SCOPE,
                "total": 0,
                "droplets_checked": 0,
                "firewalls_checked": 0,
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
                error="No DigitalOcean Droplets or Cloud Firewalls were returned; verify droplet:read and firewall:read token scopes",
                summary="Nothing to evaluate; no DigitalOcean Droplets or Cloud Firewalls returned",
            )

        covered_droplet_ids: Set[str] = set()
        covered_tags: Set[str] = set()
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for fw in firewalls:
            fw_id = str(fw.get("id") or fw.get("name") or "unknown")
            fw_name = str(fw.get("name") or fw_id)
            for did in fw.get("droplet_ids") or []:
                covered_droplet_ids.add(str(did))
            for tag in fw.get("tags") or []:
                if str(tag).strip():
                    covered_tags.add(str(tag).strip())

            exposed: List[str] = []
            inbound = fw.get("inbound_rules") or []
            if isinstance(inbound, list):
                for rule in inbound:
                    if not isinstance(rule, dict):
                        continue
                    protocol = str(rule.get("protocol") or "tcp").lower()
                    if protocol == "icmp":
                        continue
                    if not _is_public_source(rule.get("sources")):
                        continue
                    for hit in _exposed_sensitive_ports(rule.get("ports")):
                        label = "%s/%s" % (hit, protocol)
                        if label not in exposed:
                            exposed.append(label)

            entity = {
                "id": fw_id,
                "name": fw_name,
                "resource_type": "digitalocean_firewall",
                "status": "failing" if exposed else "passing",
                "reason": (
                    "Firewall allows unrestricted public ingress to sensitive ports: %s" % ", ".join(exposed)
                    if exposed
                    else ""
                ),
                "exposed_ports": exposed,
            }
            if exposed:
                failing_entities.append(entity)
            else:
                passing_entities.append(entity)

        for droplet in droplets:
            did = str(droplet.get("id") or droplet.get("name") or "unknown")
            dname = str(droplet.get("name") or did)
            dtags = {str(t).strip() for t in (droplet.get("tags") or []) if str(t).strip()}
            is_covered = (did in covered_droplet_ids) or bool(dtags & covered_tags)
            entity = {
                "id": did,
                "name": dname,
                "resource_type": "digitalocean_droplet",
                "status": "passing" if is_covered else "failing",
                "reason": "" if is_covered else "Droplet is not attached to any DigitalOcean Cloud Firewall",
                "firewall_covered": is_covered,
            }
            if is_covered:
                passing_entities.append(entity)
            else:
                failing_entities.append(entity)

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "droplets_checked": len(droplets),
            "firewalls_checked": len(firewalls),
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
                summary="%d of %d DigitalOcean firewall/droplet controls failed network ingress review"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d DigitalOcean Droplet and Cloud Firewall checks passed" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "DigitalOcean Cloud Firewall posture could not be checked",
        )
