"""A small pattern router for the standard-library HTTP handler.

The existing handler resolved routes with an `if` chain. That does not carry a
REST surface, so paths are declared as patterns here instead:

    /api/v1/policies/{policy_id}/publish

`{name}` captures one path segment. Handlers receive a `Request` and return
`(status, payload)`; the payload is JSON, or a `FileResponse` for a download.
No dependencies.
"""

import json
import re
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple
from urllib.parse import quote, unquote

from src.appstore.uploads import MAX_FILE_BYTES
from src.appstore.permissions import PERMISSIONS
from src.appstore.errors import AppError, NotFoundError, ValidationError
from src.appstore.store import Actor, AppStore

# Every route's JSON body limit, unless the route declares `max_body`.
MAX_BODY_BYTES = 512 * 1024
# The largest file one upload accepts (10 MiB, owned by
# `src.appstore.uploads`). It travels base64-encoded inside JSON, 4
# bytes for every 3, so a route that takes a file allows that much plus room
# for its other fields.
MAX_UPLOAD_BYTES = MAX_FILE_BYTES
MAX_UPLOAD_BODY_BYTES = 4 * -(-MAX_UPLOAD_BYTES // 3) + 64 * 1024
_SEGMENT = re.compile(r"\{([a-z_]+)\}")
_ASCII_FILENAME = re.compile(r"[^A-Za-z0-9._ ()-]")


class FileResponse:
    """A handler result sent as raw bytes with download headers, not JSON."""

    def __init__(self, body: bytes, content_type: str, filename: str) -> None:
        self.body = body
        self.content_type = content_type
        self.filename = filename

    def content_disposition(self) -> str:
        """`attachment`, an ASCII-only `filename`, and the exact name as
        `filename*` (RFC 6266). The ASCII form keeps only letters, digits,
        and `._ ()-`, so no quote, backslash, or line break reaches the header."""
        fallback = _ASCII_FILENAME.sub("_", self.filename).strip() or "file"
        encoded = quote(self.filename, safe="")
        return 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (fallback, encoded)


class Request:
    def __init__(
        self,
        method: str,
        path: str,
        params: Dict[str, str],
        query: Dict[str, List[str]],
        body: Dict[str, Any],
        actor: Actor,
        store: AppStore,
        context: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.method = method
        self.path = path
        self.params = params
        self.query = query
        self.body = body
        self.actor = actor
        self.store = store
        # Read-only extras the handler may need, such as the evidence store.
        self.context = context or {}

    def param(self, name: str) -> str:
        value = self.params.get(name)
        if not value:
            raise NotFoundError("Missing path parameter '%s'" % name)
        return value

    def q(self, name: str, default: Optional[str] = None) -> Optional[str]:
        values = self.query.get(name)
        return values[0] if values else default

    def flag(self, name: str) -> bool:
        return str(self.q(name, "")).lower() in {"1", "true", "yes"}

    def require(self, name: str) -> Any:
        if name not in self.body:
            raise ValidationError("Field '%s' is required" % name, detail={"field": name})
        return self.body[name]


Handler = Callable[[Request], Tuple[int, Any]]


class ResolvedRoute(NamedTuple):
    handler: Handler
    params: Dict[str, str]
    max_body: int


def _enforced(permission: Any, handler: Handler) -> Handler:
    """`permission` is one key, or a tuple meaning any one of them suffices."""
    allowed = (permission,) if isinstance(permission, str) else tuple(permission)

    def guarded(request: Request) -> Tuple[int, Any]:
        request.actor.require_any(*allowed)
        return handler(request)

    return guarded


class Router:
    def __init__(
        self,
        strict: bool = False,
        permissions: Optional[Dict[Tuple[str, str], Any]] = None,
        public_routes: Iterable[Tuple[str, str]] = (),
        authenticated_routes: Iterable[Tuple[str, str]] = (),
    ) -> None:
        self.permissions = permissions or {}
        self.public_routes = frozenset(public_routes)
        self.authenticated_routes = frozenset(authenticated_routes)
        self._routes: List[Tuple[str, Any, List[str], Handler, int]] = []
        self._undeclared: List[Tuple[str, str]] = []
        self._meta: List[Tuple[str, str, Any, bool]] = []
        self._body_limits: Dict[Tuple[str, str], int] = {}
        # A strict router refuses a route that declares neither a permission
        # nor `public=True`, so a new route cannot ship without authorization.
        self.strict = strict

    def undeclared(self) -> List[Tuple[str, str]]:
        """(method, pattern) of every route with no permission and not public."""
        return list(self._undeclared)

    def routes(self) -> List[Tuple[str, str, Any, bool]]:
        """(method, pattern, permission, public) for every route, in order."""
        return list(self._meta)

    def body_limits(self) -> Dict[Tuple[str, str], int]:
        """(method, pattern) to body limit, for the routes that declared one."""
        return dict(self._body_limits)

    def add(
        self,
        method: str,
        pattern: str,
        handler: Handler,
        permission: Any = None,
        public: bool = False,
        authenticated: bool = False,
        max_body: Optional[int] = None,
    ) -> None:
        """`authenticated` means any signed-in user (session, user list); no
        permission applies. `public` means no session is needed at all.
        `max_body` raises this one route's body limit above `MAX_BODY_BYTES`
        (a file upload); every other route keeps the default."""
        route = (method.upper(), pattern)
        if max_body is not None:
            if max_body <= MAX_BODY_BYTES:
                raise ValueError("max_body only raises the limit: %s %s" % (method, pattern))
            self._body_limits[route] = max_body
        if permission is None:
            permission = self.permissions.get(route)
        public = public or route in self.public_routes
        authenticated = authenticated or route in self.authenticated_routes
        if authenticated:
            public_or_open = True
        else:
            public_or_open = public
        if permission is not None and (public or authenticated):
            raise ValueError("A route cannot be both public and permissioned: %s %s" % (method, pattern))
        if permission is not None:
            for key in ((permission,) if isinstance(permission, str) else permission):
                if key not in PERMISSIONS:
                    raise ValueError("Unknown permission '%s' on %s %s" % (key, method, pattern))
            handler = _enforced(permission, handler)
        elif not public_or_open:
            if self.strict:
                raise ValueError("Route %s %s declares no permission" % (method, pattern))
            self._undeclared.append((method.upper(), pattern))
        self._meta.append((method.upper(), pattern, permission, public or authenticated))
        names = _SEGMENT.findall(pattern)
        regex = re.compile("^" + _SEGMENT.sub(r"(?P<\1>[^/]+)", pattern.rstrip("/")) + "/?$")
        self._routes.append((method.upper(), regex, names, handler, max_body or MAX_BODY_BYTES))

    def resolve_route(self, method: str, path: str) -> Optional[ResolvedRoute]:
        """The handler, decoded path parameters, and this route's body limit."""
        method = method.upper()
        path = path.rstrip("/") or path
        matched_path = False
        for route_method, regex, _names, handler, max_body in self._routes:
            match = regex.match(path)
            if not match:
                continue
            matched_path = True
            if route_method == method:
                # Segments are matched while still percent-encoded, so an encoded
                # '/' can never split one. Decode afterwards: control ids carry
                # '::', which the client sends as %3A%3A.
                params = {name: unquote(value) for name, value in match.groupdict().items()}
                return ResolvedRoute(handler, params, max_body)
        if matched_path:
            raise AppErrorMethodNotAllowed(path, method)
        return None

    def resolve(self, method: str, path: str) -> Optional[Tuple[Handler, Dict[str, str]]]:
        resolved = self.resolve_route(method, path)
        return None if resolved is None else (resolved.handler, resolved.params)


class AppErrorMethodNotAllowed(AppError):
    status = 405
    code = "method_not_allowed"

    def __init__(self, path: str, method: str) -> None:
        super().__init__("%s is not allowed on %s" % (method, path), detail={"path": path, "method": method})


class PayloadTooLargeError(AppError):
    status = 413
    code = "payload_too_large"


def body_too_large(limit: int) -> PayloadTooLargeError:
    return PayloadTooLargeError("Request body is too large", detail={"max_bytes": limit})


def parse_body(raw: bytes, limit: int = MAX_BODY_BYTES) -> Dict[str, Any]:
    if not raw:
        return {}
    if len(raw) > limit:
        raise body_too_large(limit)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError("Request body must be valid JSON")
    if not isinstance(parsed, dict):
        raise ValidationError("Request body must be a JSON object")
    return parsed
