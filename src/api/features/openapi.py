"""OpenAPI 3.1.0 specification feature routes.

Any signed-in user can fetch the live OpenAPI schema introspected from the
active Router.
"""

from typing import Any, Dict, Tuple, Union

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = ()

AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = (
    ("GET", "/api/v1/openapi.json"),
)

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {}

HISTORY_RESOURCE: Dict[str, str] = {}


def register(router: Any) -> None:
    """Adds the live OpenAPI 3.1.0 schema route."""
    from src.api.openapi import build_openapi_spec

    cache: Dict[Tuple[str, int], Dict[str, Any]] = {}

    def get_openapi_spec(request: Any) -> Tuple[int, Any]:
        config = request.context.get("config") or {}
        public_url = str((config.get("dashboard") or {}).get("public_url") or "")
        cache_key = (public_url, len(router.routes()))
        spec = cache.get(cache_key)
        if spec is None:
            spec = build_openapi_spec(router, config=config)
            cache[cache_key] = spec
        return 200, spec

    router.add("GET", "/api/v1/openapi.json", get_openapi_spec, authenticated=True)
