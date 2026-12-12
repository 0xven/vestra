"""Helpers shared by the vendor checks added for SOC 2 (spec D2).

Each check keeps its own evaluation logic. Only the two things every one of
them needs identically live here: building the visible `check_failed` result,
and bounding a list that goes into evidence.
"""

from typing import Any, Dict, List, Tuple

from src.checks.base import CheckResult
from src.integrations.base import IntegrationError

#  A list in evidence is capped so one large tenant cannot make a snapshot
#  unbounded. The count of everything found is always recorded beside it.
LIST_LIMIT = 100


def capped(items: List[Any], limit: int = LIST_LIMIT) -> Tuple[List[Any], bool]:
    """Returns the first `limit` items and whether any were left out."""
    return items[:limit], len(items) > limit


def check_failed(
    control_id: str,
    check_module: str,
    checked_at: str,
    scope: str,
    exc: Exception,
    summary: str,
) -> CheckResult:
    """The visible result for an API, authentication, permission, or parse failure.

    A connector failure carries its bounded `error_kind` (and HTTP status when it
    has one) so an auditor can tell a rejected credential from an outage. Nothing
    beyond the exception's own bounded message and class name is recorded.
    """
    evidence: Dict[str, Any] = {"scope": scope, "exception_type": type(exc).__name__}
    if isinstance(exc, IntegrationError):
        evidence.update(exc.as_evidence())
    return CheckResult(
        control_id,
        check_module,
        "check_failed",
        checked_at,
        evidence,
        error=str(exc) or type(exc).__name__,
        summary=summary,
    )
