"""Permission catalog and the system roles built from it (KLR-080).

A permission is a `resource:action` string. Keys are a stable contract once
roles are stored per org, so add freely but never rename.

Every check reads permissions, never a role name. The legacy rule they
replaced (author = admin/owner/approver, approve = admin/approver, admin-only
administration) is pinned in `tests/test_permissions.py`.
"""

from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

READ, WRITE, APPROVE = "read", "write", "approve"

# Registers every role can already read. Each also has write and approve.
_REGISTERS: Tuple[str, ...] = (
    "policies", "controls", "frameworks", "documents", "audits", "requests",
    "people", "tasks", "access", "vulnerabilities", "vendors", "risks",
    "answers", "questionnaires", "trust_center", "ai_systems", "roadmap",
    "assets", "privacy", "custom_tests", "reports", "integrations", "evidence",
    # SOC 2 program surfaces (docs/design/specs/2026-10-24-soc2-platform.md).
    "soc2", "incidents", "continuity", "access_reviews",
)

# Self-service actions any signed-in person may take on their own work today.
_SELF_SERVICE: Dict[str, Tuple[str, ...]] = {
    "policies": ("acknowledge",),
    "tasks": ("complete",),
    "access": ("request",),
    "requests": ("submit",),
    "integrations": ("bookmark",),
    # Anyone who notices a security event must be able to raise it (CC2.2, CC7.3).
    "incidents": ("report",),
}

# Actions that today need the admin role.
_ADMIN_ONLY: Dict[str, Tuple[str, ...]] = {
    "users": ("manage",),
    "org_settings": ("manage",),
    "connectors": ("manage",),
    "reports": ("read_admin",),
    "audit_log": ("read",),
    "roles": ("manage",),
}

RESOURCES: Dict[str, Tuple[str, ...]] = {name: (READ, WRITE, APPROVE) for name in _REGISTERS}
RESOURCES["history"] = (READ,)  # a record's own change history, shown on every record page
RESOURCES["monitors"] = (READ,)  # derived on read from the registers; nothing to write
# DPDP operations (India pack): notices, the consent ledger, and the rights-request inbox.
# One `manage` action covers every write; the consent ledger and notice versions
# are append-only whatever the role.
RESOURCES["privacy_rights"] = (READ, "manage")
# Regulator clocks (India pack): the clocks are derived on read; `manage` records
# an org's regulatory profile, an incident's regulatory facts, and filings.
RESOURCES["regulatory"] = (READ, "manage")
# Narrower reads (phase 3): only the signed-in user's own records, or only what
# the Trust Center publishes. A role holding the full `:read` never needs these.
for _resource, _action in (("people", "read_own"), ("tasks", "read_own"), ("trust_center", "read_published")):
    RESOURCES[_resource] = tuple(RESOURCES[_resource]) + (_action,)
for _resource, _actions in _SELF_SERVICE.items():
    RESOURCES[_resource] = tuple(RESOURCES[_resource]) + _actions
for _resource, _actions in _ADMIN_ONLY.items():
    RESOURCES[_resource] = tuple(RESOURCES.get(_resource, ())) + _actions

RESOURCES["audits"] = RESOURCES["audits"] + ("review_assigned",)

PERMISSIONS: FrozenSet[str] = frozenset(
    "%s:%s" % (resource, action) for resource, actions in RESOURCES.items() for action in actions
)


def _all(action: str) -> FrozenSet[str]:
    return frozenset(key for key in PERMISSIONS if key.endswith(":" + action))


_ADMIN_KEYS = frozenset("%s:%s" % (r, a) for r, actions in _ADMIN_ONLY.items() for a in actions)

_SELF_KEYS = frozenset("%s:%s" % (r, a) for r, actions in _SELF_SERVICE.items() for a in actions)

# The narrow reads are implied by the full ones. Holding both keeps "may this
# actor grant that role" a plain subset test (see `roles.require_assignable`).
_NARROW_READ = frozenset({"people:read_own", "tasks:read_own", "trust_center:read_published"})
_FULL_READ = (_all(READ) - _ADMIN_KEYS) | _NARROW_READ
_AUTHOR = _FULL_READ | _SELF_KEYS | _all(WRITE) | frozenset({"privacy_rights:manage", "regulatory:manage"})
_APPROVER = _AUTHOR | _all(APPROVE)

# Employees read policies they attest to and the posture summary, plus their own
# personnel record and tasks, and only what the Trust Center publishes.
_EMPLOYEE = frozenset({
    "policies:read", "evidence:read", "integrations:read", "reports:read", "history:read",
    "people:read_own", "tasks:read_own", "trust_center:read_published",
}) | _SELF_KEYS

# Auditors read assessment evidence and nothing else; they can write nothing.
_AUDITOR = frozenset({
    "policies:read", "controls:read", "frameworks:read", "documents:read", "audits:read",
    "requests:read", "evidence:read", "vulnerabilities:read", "risks:read", "assets:read",
    "privacy:read", "history:read", "audit_log:read", "trust_center:read_published",
    "soc2:read", "monitors:read", "incidents:read", "continuity:read", "access_reviews:read",
    "privacy_rights:read",
    "regulatory:read",
})

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "employee": _EMPLOYEE,
    "auditor": _AUDITOR,
    "owner": _AUTHOR,
    "approver": _APPROVER,
    "admin": PERMISSIONS,
}


SYSTEM_ROLES: Tuple[str, ...] = ("admin", "approver", "owner", "employee", "auditor")

SYSTEM_ROLE_INFO: Dict[str, Tuple[str, str]] = {
    "admin": ("Admin", "Everything, including people, settings, connectors, and roles."),
    "approver": ("Approver", "Edits every register and approves, accepts, and publishes."),
    "owner": ("Owner", "Edits every register. Cannot approve, accept, or publish."),
    "employee": ("Employee", "Reads policies and posture, and works their own tasks and attestations."),
    "auditor": ("Auditor", "Reads assessment evidence and the audit log. Cannot change anything."),
}

# Labels for the role editor, grouped the way the sidebar groups its pages.
RESOURCE_LABELS: Dict[str, Tuple[str, str]] = {
    "policies": ("Compliance", "Policies"), "controls": ("Compliance", "Controls"),
    "frameworks": ("Compliance", "Frameworks"), "documents": ("Compliance", "Documents and evidence"),
    "audits": ("Compliance", "Audits"), "requests": ("Compliance", "Audit information requests"),
    "evidence": ("Compliance", "Monitoring and checks"), "custom_tests": ("Compliance", "Custom tests"),
    "soc2": ("Compliance", "SOC 2 program"), "monitors": ("Compliance", "Control monitors"),
    "history": ("Compliance", "Record history"),
    "trust_center": ("Customer trust", "Trust Center"), "questionnaires": ("Customer trust", "Questionnaires"),
    "answers": ("Customer trust", "Answer library"),
    "risks": ("Risk & vendors", "Risk register"), "vulnerabilities": ("Risk & vendors", "Vulnerabilities"),
    "vendors": ("Risk & vendors", "Vendors"), "ai_systems": ("Risk & vendors", "AI inventory"),
    "incidents": ("Risk & vendors", "Incidents"), "regulatory": ("Risk & vendors", "Regulator clocks"), "continuity": ("Risk & vendors", "Business continuity"),
    "privacy": ("Workspace", "Privacy"), "privacy_rights": ("Workspace", "Privacy notices, consent, and rights requests"), "assets": ("Workspace", "Assets"), "people": ("Workspace", "Personnel"),
    "tasks": ("Workspace", "Security tasks"), "access": ("Workspace", "Access requests"),
    "access_reviews": ("Workspace", "Access reviews"),
    "integrations": ("Workspace", "Integrations"), "roadmap": ("Workspace", "Roadmap"),
    "reports": ("Workspace", "Reports"),
    "users": ("Administration", "Users"), "org_settings": ("Administration", "Organization and single sign-on"),
    "connectors": ("Administration", "Connector credentials"), "audit_log": ("Administration", "Audit log"),
    "roles": ("Administration", "Roles"),
}

ACTION_LABELS: Dict[str, str] = {
    "read": "View", "write": "Create and edit", "approve": "Approve and accept",
    "read_own": "View their own", "read_published": "View what is published",
    "acknowledge": "Acknowledge", "complete": "Complete their own", "request": "Raise",
    "submit": "Submit", "bookmark": "Save", "manage": "Manage", "read_admin": "Run admin-only reports",
    "report": "Report", "review_assigned": "Review submitted evidence for assigned audits",
}


def permissions_for_role(role: str) -> FrozenSet[str]:
    """A system role's set. An unknown or custom role gets nothing here; a
    custom role's set comes from storage through `resolve`."""
    return ROLE_PERMISSIONS.get(role, frozenset())


def is_system_role(role: str) -> bool:
    return role in ROLE_PERMISSIONS


def resolve(role: str, stored: Optional[Iterable[str]] = None) -> FrozenSet[str]:
    """What a user holding `role` may do. System roles come from code and ignore
    `stored`. A custom role gets its stored keys, minus any key the catalog no
    longer has, so an old row can never raise or grant something undefined."""
    if is_system_role(role):
        return ROLE_PERMISSIONS[role]
    if stored is None:
        return frozenset()
    return frozenset(stored) & PERMISSIONS


def catalog() -> List[Dict[str, Any]]:
    """The catalog as the role editor shows it: one entry per resource."""
    return [
        {
            "resource": resource,
            "group": RESOURCE_LABELS[resource][0],
            "label": RESOURCE_LABELS[resource][1],
            "actions": [
                {"key": "%s:%s" % (resource, action), "action": action, "label": ACTION_LABELS[action]}
                for action in actions
            ],
        }
        for resource, actions in RESOURCES.items()
    ]
