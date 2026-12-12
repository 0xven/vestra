"""PCI DSS 1.3.1, 7.3.1 / SOC 2 CC6.6: MongoDB Atlas network access restrictions.

Reviews MongoDB Atlas project IP access list entries and flags any unrestricted
wildcard rule (`0.0.0.0/0`, `::/0`), overly broad public CIDR block, or
malformed access entry.
"""

import ipaddress
from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "1.3.1"
CHECK_MODULE = "mongodb_atlas_network_access"
MIN_PUBLIC_IPV4_PREFIX = 8
MIN_PUBLIC_IPV6_PREFIX = 16
SCOPE = (
    "MongoDB Atlas project IP access list entries must restrict network access and disallow "
    "0.0.0.0/0, ::/0, or overly broad public CIDR ranges"
)
ENDPOINTS = [
    "GET /api/atlas/v2/groups/{group_id}/accessList",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "MongoDB Atlas network access lists block unrestricted internet CIDRs",
    "description": (
        "Verifies that MongoDB Atlas project IP access list entries do not allow 0.0.0.0/0, "
        "::/0, or overly broad public CIDR ranges."
    ),
    "category": "Data Platforms",
    "provider": "mongodb_atlas",
    "sla_hours": 24,
    "remediation_steps": [
        "Open MongoDB Atlas and navigate to Security > Network Access > IP Access List for the target project.",
        "Remove any 0.0.0.0/0, ::/0, or overly broad public CIDR entries.",
        "Replace broad IP entries with private endpoints, VPC peering security groups, or scoped egress IP addresses.",
        "Re-run the MongoDB Atlas checks in Vestra to verify restricted network access.",
    ],
}


def _evaluate_access_entry(entry: Dict[str, Any]) -> Tuple[str, str, Optional[str]]:
    cidr = str(entry.get("cidrBlock") or "").strip()
    ip_addr = str(entry.get("ipAddress") or "").strip()
    aws_sg = str(entry.get("awsSecurityGroup") or "").strip()
    comment = str(entry.get("comment") or "").strip()

    if aws_sg and not cidr and not ip_addr:
        name = "%s (%s)" % (aws_sg, comment) if comment else aws_sg
        return aws_sg, name, None

    target = cidr or ip_addr
    if not target:
        return "unknown", "Unnamed Atlas access entry", "Access list entry has no CIDR block, IP address, or AWS security group"

    name = "%s (%s)" % (target, comment) if comment else target
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return target, name, "Access list entry '%s' is not a valid IP address or CIDR block" % target

    if network.prefixlen == 0:
        return target, name, "Access list allows unrestricted public internet access (%s)" % target
    if isinstance(network, ipaddress.IPv4Network) and network.prefixlen < MIN_PUBLIC_IPV4_PREFIX:
        return (
            target,
            name,
            "Access list IPv4 CIDR %s is overly broad (prefix /%d; minimum allowed is /%d)"
            % (target, network.prefixlen, MIN_PUBLIC_IPV4_PREFIX),
        )
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen < MIN_PUBLIC_IPV6_PREFIX:
        return (
            target,
            name,
            "Access list IPv6 CIDR %s is overly broad (prefix /%d; minimum allowed is /%d)"
            % (target, network.prefixlen, MIN_PUBLIC_IPV6_PREFIX),
        )
    return target, name, None


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        entries = client.list_access_list()
        if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
            raise IntegrationError(
                "MongoDB Atlas access list lookup did not return a valid list",
                kind="malformed_response",
            )

        group_id = str(getattr(client, "group_id", "") or "unknown")
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for entry in entries:
            entry_id, display_name, failure_reason = _evaluate_access_entry(entry)
            comment = str(entry.get("comment") or "").strip() or None
            if failure_reason:
                failing_entities.append({
                    "id": entry_id,
                    "name": display_name,
                    "resource_type": "atlas_access_list_entry",
                    "status": "failing",
                    "reason": failure_reason,
                    "comment": comment,
                })
            else:
                passing_entities.append({
                    "id": entry_id,
                    "name": display_name,
                    "resource_type": "atlas_access_list_entry",
                    "status": "passing",
                    "reason": "",
                    "comment": comment,
                })

        total = len(entries)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "group_id": group_id,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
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
                    "No MongoDB Atlas IP access list entries were returned for project %s; verify Service Account "
                    "Project Read Only permissions or configure explicit network rules" % group_id
                ),
                summary="Nothing to evaluate; no MongoDB Atlas IP access list entries returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d MongoDB Atlas IP access list entries allow unrestricted or overly broad access"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d MongoDB Atlas IP access list entries restrict network exposure appropriately" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "MongoDB Atlas network access posture could not be checked",
        )
