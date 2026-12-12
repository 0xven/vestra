"""Regulator clocks, India pack first slice (CERT-In, DPDP, RBI, SEBI).

Handlers stay thin: they validate the shape of the request and delegate to
`src.appstore.regulatory_clocks`, which derives every clock on read from the
incident's facts, the org's profile, the rules, and the filings. The rules are
unverified data; the API says so on every clock (`rule_verified`).
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/regulatory-profile"): "regulatory:read",
    ("PUT", "/api/v1/regulatory-profile"): "regulatory:manage",
    ("GET", "/api/v1/regulatory-rules"): "regulatory:read",
    ("GET", "/api/v1/regulatory-clocks"): "regulatory:read",
    ("GET", "/api/v1/incidents/{incident_id}/clocks"): "regulatory:read",
    ("PUT", "/api/v1/incidents/{incident_id}/regulatory-facts"): "regulatory:manage",
    ("POST", "/api/v1/incidents/{incident_id}/clocks/{rule_code}/filings"): "regulatory:manage",
}

# Profile changes are audited under their own entity type; incident facts and
# filings are audited under the incident, whose history `incidents` already guards.
HISTORY_RESOURCE: Dict[str, str] = {"regulatory_profile": "regulatory"}

FILING_FIELDS = ("kind", "filed_at", "reference", "note", "extended_due_at")


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.routes import _by_numeric, _by_param
    from src.appstore import regulatory_clocks as clocks

    incident_id = _by_numeric("incident_id")
    rule_code = _by_param("rule_code")

    def pick(request: Any, names: Tuple[str, ...]) -> Dict[str, Any]:
        return {key: request.body[key] for key in names if key in request.body}

    def get_profile(request: Any) -> Tuple[int, Any]:
        return 200, clocks.get_profile(request.store, request.actor, request.actor.org_id)

    def put_profile(request: Any) -> Tuple[int, Any]:
        return 200, clocks.set_profile(
            request.store, request.actor, request.actor.org_id, pick(request, clocks.PROFILE_FIELDS)
        )

    def rules(request: Any) -> Tuple[int, Any]:
        return 200, clocks.list_rules(request.store, request.actor, request.actor.org_id)

    def board(request: Any) -> Tuple[int, Any]:
        states = (request.q("state") or "").split(",")
        return 200, clocks.board(request.store, request.actor, request.actor.org_id, states)

    def incident(request: Any) -> Tuple[int, Any]:
        return 200, clocks.incident_clocks(request.store, request.actor, request.actor.org_id, incident_id(request))

    def facts(request: Any) -> Tuple[int, Any]:
        return 200, clocks.set_facts(
            request.store, request.actor, request.actor.org_id, incident_id(request), pick(request, clocks.FACT_KEYS)
        )

    def filing(request: Any) -> Tuple[int, Any]:
        return 201, clocks.add_filing(
            request.store, request.actor, request.actor.org_id, incident_id(request), rule_code(request),
            pick(request, FILING_FIELDS),
        )

    router.add("GET", "/api/v1/regulatory-profile", get_profile)
    router.add("PUT", "/api/v1/regulatory-profile", put_profile)
    router.add("GET", "/api/v1/regulatory-rules", rules)
    router.add("GET", "/api/v1/regulatory-clocks", board)
    router.add("GET", "/api/v1/incidents/{incident_id}/clocks", incident)
    router.add("PUT", "/api/v1/incidents/{incident_id}/regulatory-facts", facts)
    router.add("POST", "/api/v1/incidents/{incident_id}/clocks/{rule_code}/filings", filing)
