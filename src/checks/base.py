"""Shared result model for every automated control check."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Protocol


VALID_STATUSES = {"pass", "fail", "check_failed"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class CheckResult:
    control_id: str
    check_module: str
    status: str
    checked_at: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    summary: str = ""

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError("Unsupported check status: %s" % self.status)
        if self.status == "check_failed" and not self.error:
            raise ValueError("check_failed results must include an error")

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


class Check(Protocol):
    """The contract every check module satisfies: `run(client) -> CheckResult`.

    Deliberately not a class hierarchy. Every provider client (`GraphClient`,
    `GitHubClient`, `CloudflareClient`, ...) exposes its own typed, API-shaped
    methods rather than one forced generic interface, because the vendor APIs
    genuinely differ; forcing them onto one shape would hide that. What is
    actually uniform across all six registered checks is this one call
    signature, so this Protocol documents and type-checks *that*, structurally
    (no subclassing required), rather than adding a second competing
    abstraction beside `ProviderSpec` and `CheckResult`. See KLR-047.
    """

    def __call__(self, client: Any) -> "CheckResult": ...

