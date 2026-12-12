"""Cloudflare API connector.

Written against the Cloudflare API documentation for zone settings:
https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/

Endpoints used, all read-only:
  GET /client/v4/zones
  GET /client/v4/zones/{zone_id}/settings/{setting_id}
  GET /client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint

Auth is an API token sent as a bearer credential. Cloudflare wraps every
response in a {success, errors, messages, result} envelope, and a response with
success false is treated as a failure even when the HTTP status is 200.
"""

import urllib.parse
from typing import Any, Dict, List, Optional

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderSpec
from src.integrations.http import JsonHttpClient

SPEC = ProviderSpec(
    id="cloudflare",
    name="Cloudflare",
    vendor="Cloudflare, Inc.",
    docs_url="https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/",
    auth="bearer_token",
    api_root="https://api.cloudflare.com/client/v4",
    required_scopes=["Zone:Read", "Zone Settings:Read", "Zone WAF:Read"],
    capabilities=["zone inventory", "TLS and HTTPS settings", "WAF managed ruleset deployment"],
    required_env=["NULLEXPERT_CLOUDFLARE_API_TOKEN"],
    required_config=[],
)

#  The ruleset phase that holds a zone's managed WAF rulesets (execute rules).
WAF_MANAGED_PHASE = "http_request_firewall_managed"
#  Hard ceiling on zone pages. Hitting it is a failure, never a partial list.
MAX_PAGES = 50


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


class CloudflareClient:
    def __init__(
        self,
        token_env_var: str = "NULLEXPERT_CLOUDFLARE_API_TOKEN",
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        headers = {"Accept": "application/json", "User-Agent": "Vestra-Compliance/0.3"}
        headers.update(BearerTokenAuth(None if token_value else token_env_var, SPEC.name, direct_value=token_value).headers())
        self._http = http or JsonHttpClient(SPEC.api_root, headers)

    def _unwrap(self, payload: Any) -> Any:
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a Cloudflare response envelope", kind="malformed_response")
        if not payload.get("success", False):
            errors = payload.get("errors") or []
            first = errors[0] if errors else {}
            raise IntegrationError(
                "Cloudflare reported an error: %s" % str(first.get("message", "unspecified"))[:160],
                kind="provider_error",
            )
        return payload.get("result")

    def list_zones(self, per_page: int = 50) -> List[Dict[str, Any]]:
        """Every zone, following Cloudflare's result_info paging.

        The list must match the reported total_count; more than `MAX_PAGES` pages
        raises instead of returning a partial list.
        """
        zones: List[Dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            envelope = self._http.get("/zones", {"per_page": per_page, "page": page})
            result = self._unwrap(envelope)
            if not isinstance(result, list):
                raise IntegrationError("Expected a zone list from Cloudflare", kind="malformed_response")
            zones.extend(result)
            info = envelope.get("result_info") if isinstance(envelope, dict) else None
            if isinstance(info, dict) and isinstance(info.get("total_pages"), int):
                if page >= info["total_pages"]:
                    total = info.get("total_count")
                    if isinstance(total, int) and total != len(zones):
                        raise IntegrationError(
                            "Cloudflare reported %d zones but %d were read" % (total, len(zones)), kind="malformed_response"
                        )
                    return zones
            elif len(result) < per_page:
                return zones
        raise IntegrationError(
            "Cloudflare zone list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def get_zone_setting(self, zone_id: str, setting_id: str) -> Dict[str, Any]:
        result = self._unwrap(self._http.get("/zones/%s/settings/%s" % (_q(zone_id), _q(setting_id))))
        if not isinstance(result, dict):
            raise IntegrationError("Expected a setting object from Cloudflare", kind="malformed_response")
        return result

    def get_waf_managed_entrypoint(self, zone_id: str) -> Optional[Dict[str, Any]]:
        """The zone's entry point ruleset for the managed WAF phase, or None.

        Cloudflare answers 404 for a zone with no managed rules deployed. That is a
        meaningful compliance answer, not a transport failure. A token without the
        Zone WAF Read permission is answered 403, which the transport raises as a
        credential error, so it never reads as "nothing deployed".
        """
        try:
            payload = self._http.get("/zones/%s/rulesets/phases/%s/entrypoint" % (_q(zone_id), WAF_MANAGED_PHASE))
        except IntegrationError as exc:
            if exc.status == 404:
                return None
            raise
        result = self._unwrap(payload)
        if not isinstance(result, dict):
            raise IntegrationError("Expected a ruleset object from Cloudflare", kind="malformed_response")
        return result


class DemoCloudflareClient:
    """Deterministic fixtures. Only used behind an explicit demo trigger."""

    def list_zones(self, per_page: int = 50) -> List[Dict[str, Any]]:
        return [
            {"id": "zone-prod", "name": "example-prod.test", "status": "active"},
            {"id": "zone-api", "name": "api.example-prod.test", "status": "active"},
            {"id": "zone-legacy", "name": "legacy.example.test", "status": "active"},
        ]

    def get_zone_setting(self, zone_id: str, setting_id: str) -> Dict[str, Any]:
        values = {
            "zone-prod": {"min_tls_version": "1.2", "always_use_https": "on"},
            "zone-api": {"min_tls_version": "1.3", "always_use_https": "on"},
            "zone-legacy": {"min_tls_version": "1.0", "always_use_https": "off"},
        }
        zone = values.get(zone_id)
        if zone is None or setting_id not in zone:
            raise IntegrationError("No fixture for %s/%s" % (zone_id, setting_id), kind="malformed_response")
        return {"id": setting_id, "value": zone[setting_id], "editable": True}

    def get_waf_managed_entrypoint(self, zone_id: str) -> Optional[Dict[str, Any]]:
        # The legacy zone has no managed rules deployed, matching its weak TLS
        # and HTTPS settings above.
        if zone_id == "zone-prod":
            return {
                "id": "demo-entrypoint-prod", "phase": WAF_MANAGED_PHASE,
                "rules": [{
                    "id": "demo-rule-prod-1", "action": "execute", "enabled": True,
                    "description": "Execute the Cloudflare Managed Ruleset",
                    "action_parameters": {"id": "demo-managed-ruleset"},
                }],
            }
        if zone_id == "zone-api":
            return {
                "id": "demo-entrypoint-api", "phase": WAF_MANAGED_PHASE,
                "rules": [
                    {
                        "id": "demo-rule-api-1", "action": "execute", "enabled": True,
                        "description": "Execute the Cloudflare Managed Ruleset",
                        "action_parameters": {"id": "demo-managed-ruleset"},
                    },
                    {
                        "id": "demo-rule-api-2", "action": "execute", "enabled": True,
                        "description": "Execute the OWASP Core Ruleset",
                        "action_parameters": {"id": "demo-owasp-ruleset"},
                    },
                ],
            }
        if zone_id == "zone-legacy":
            return None
        raise IntegrationError("No fixture for %s" % zone_id, kind="malformed_response")
