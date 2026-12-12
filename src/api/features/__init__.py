"""SOC 2 program surfaces, one module per feature.

Each module declares its own `/api/v1` routes (`register(router)`), their
permissions (`ROUTE_PERMISSIONS`, merged into the one table in
`src/api/route_permissions.py`), and the audit entity types whose history its
register guards (`HISTORY_RESOURCE`). Keeping them apart lets the features be
built in parallel without editing the same lines.

A feature module imports nothing from `src.api.routes` at module level:
`route_permissions` imports these modules, and `routes` imports
`route_permissions`. Import helpers inside `register()` instead.
"""

from src.api.features import (
    access_reviews,
    audit_package,
    common_controls,
    connectors_v2,
    continuity,
    dpdp,
    incidents,
    integration_ops,
    mcp_server,
    monitors,
    onboarding,
    openapi,
    regulatory_clocks,
    soc2_program,
    system_description,
    tests_engine,
    trust_access,
)

FEATURES = (
    soc2_program,
    system_description,
    monitors,
    incidents,
    continuity,
    access_reviews,
    dpdp,
    regulatory_clocks,
    audit_package,
    connectors_v2,
    onboarding,
    tests_engine,
    trust_access,
    common_controls,
    integration_ops,
    mcp_server,
    openapi,
)
