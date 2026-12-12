"""Workspace onboarding checklist routes.

Any signed-in user can read onboarding progress for their organization.
Dismissing or restoring the checklist requires `org_settings:manage`.
"""

from typing import Any, Dict, Tuple, Union

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = ()

AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = (
    ("GET", "/api/v1/onboarding"),
)

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("POST", "/api/v1/onboarding/dismiss"): "org_settings:manage",
    ("POST", "/api/v1/onboarding/restore"): "org_settings:manage",
}

HISTORY_RESOURCE: Dict[str, str] = {}


def register(router: Any) -> None:
    """Adds onboarding routes. Every route is in AUTHENTICATED_ROUTES or ROUTE_PERMISSIONS."""
    from src.appstore import onboarding as onboarding_api

    def get_onboarding(request: Any) -> Tuple[int, Any]:
        return 200, onboarding_api.get_onboarding_status(
            request.store,
            request.actor,
            request.actor.org_id,
            config=request.context.get("config"),
        )

    def dismiss_onboarding(request: Any) -> Tuple[int, Any]:
        return 200, onboarding_api.dismiss_onboarding(
            request.store,
            request.actor,
            request.actor.org_id,
        )

    def restore_onboarding(request: Any) -> Tuple[int, Any]:
        return 200, onboarding_api.restore_onboarding(
            request.store,
            request.actor,
            request.actor.org_id,
        )

    router.add("GET", "/api/v1/onboarding", get_onboarding, authenticated=True)
    router.add("POST", "/api/v1/onboarding/dismiss", dismiss_onboarding)
    router.add("POST", "/api/v1/onboarding/restore", restore_onboarding)
