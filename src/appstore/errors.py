"""Domain errors that map cleanly onto HTTP responses."""

from typing import Any, Dict, Optional


class AppError(Exception):
    """Base class. `status` is the HTTP status the API layer should return."""

    status = 400
    code = "bad_request"

    def __init__(self, message: str, *, detail: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}

    def as_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"error": self.code, "message": self.message}
        if self.detail:
            payload["detail"] = self.detail
        return payload


class ValidationError(AppError):
    status = 422
    code = "validation_failed"


class NotFoundError(AppError):
    status = 404
    code = "not_found"


class ConflictError(AppError):
    """The request is understood but the current state forbids it."""

    status = 409
    code = "conflict"


class PermissionError_(AppError):
    """The acting user may not perform this transition."""

    status = 403
    code = "forbidden"


class AuthenticationError(AppError):
    """No valid session. Distinct from PermissionError_: this actor is not
    signed in at all, rather than signed in with the wrong role."""

    status = 401
    code = "unauthenticated"
