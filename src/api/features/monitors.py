"""Control monitors: tests evaluated on read over the org's own records (G).

See docs/design/specs/2026-10-24-soc2-platform.md (D4). Both routes only read:
nothing is stored, so there is nothing to audit and no history to guard.
Failing items name people, which is why the register needs `monitors:read`
(employees do not hold it).
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/monitors"): "monitors:read",
    ("GET", "/api/v1/monitors/{monitor_id}"): "monitors:read",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {}


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.appstore import monitors as monitor_api

    def list_monitors(request: Any) -> Tuple[int, Any]:
        #  One evaluation of every monitor, in one read transaction.
        monitors = monitor_api.list_monitors(request.store, request.actor, request.actor.org_id)
        return 200, {"monitors": monitors, "evaluated_at": monitors[0]["evaluated_at"] if monitors else None}

    def get_monitor(request: Any) -> Tuple[int, Any]:
        return 200, {"monitor": monitor_api.get_monitor(
            request.store, request.actor, request.actor.org_id, request.param("monitor_id"),
        )}

    router.add("GET", "/api/v1/monitors", list_monitors)
    router.add("GET", "/api/v1/monitors/{monitor_id}", get_monitor)
