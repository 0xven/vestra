"""Contracts every provider integration implements.

The design goal is honesty under failure. A connector that cannot authenticate,
cannot reach its API, or gets an unexpected payload must surface a bounded error
that the runner converts into visible `check_failed` evidence. It must never
return an empty result that reads like a pass.
"""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


class IntegrationError(RuntimeError):
    """Any bounded, reportable connector failure."""

    def __init__(self, message: str, *, kind: str = "integration_error", status: Optional[int] = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.status = status

    def as_evidence(self) -> Dict[str, Any]:
        detail: Dict[str, Any] = {"error_kind": self.kind}
        if self.status is not None:
            detail["http_status"] = self.status
        return detail


class CredentialError(IntegrationError):
    """The credential is absent, malformed, or rejected."""

    def __init__(self, message: str) -> None:
        super().__init__(message, kind="credential_error")


class ProviderNotConfiguredError(CredentialError):
    """The provider has no usable configuration in this environment."""


@dataclass(frozen=True)
class ProviderSpec:
    """What a provider is, how it authenticates, and what it is allowed to read.

    `docs_url` is recorded so the next engineer can verify an endpoint against
    the vendor documentation the connector was written from.
    """

    id: str
    name: str
    vendor: str
    docs_url: str
    auth: str
    api_root: str
    #  Read-only scopes or token permissions the connector needs. Nothing more.
    required_scopes: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    #  Environment variables that must be present for the live client to build.
    required_env: List[str] = field(default_factory=list)
    #  Config keys read from config.yaml under the provider id.
    required_config: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        """Everything except `required_env`, which names this deployment's secrets."""
        fields = asdict(self)
        fields.pop("required_env", None)
        return fields
