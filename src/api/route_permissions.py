"""Route to permission table (KLR-080, phase 2). One place to audit who may call what.

A route absent from this table and from PUBLIC/AUTHENTICATED fails router construction
(the router is strict), so a new route cannot ship without an authorization decision.
"""

from typing import Dict, FrozenSet, Tuple, Union

Route = Tuple[str, str]

# Needs no session at all: pre-login SSO discovery, and the public Trust Center,
# the only unauthenticated data read (published content only, one 404 for
# every miss; see trust_center.public_page). src/dashboard/app.py must also
# recognize each path here as pre-login, or it answers 401 before the router.
PUBLIC: FrozenSet[Route] = frozenset({
    ('GET', '/api/v1/auth/sso/providers'),
    ('GET', '/api/v1/auth/sso/{provider_id}/start'),
    ('GET', '/api/v1/public/trust'),
    ('GET', '/api/v1/public/trust/{slug}'),
})

# Any signed-in user; no specific permission.
AUTHENTICATED: FrozenSet[Route] = frozenset({
    ('GET', '/api/v1/session'),
    ('GET', '/api/v1/users'),
    # Each source inside checks the caller's own read permission (notifications.py).
    ('GET', '/api/v1/notifications'),
    # The same: each register's dates appear only for a caller who may read that
    # register, and `tasks:read_own` sees only its own tasks (calendar.py).
    ('GET', '/api/v1/calendar'),
    ('GET', '/api/v1/calendar.ics'),
})

ROUTE_PERMISSIONS: Dict[Route, Union[str, Tuple[str, ...]]] = {
    ('GET', '/api/v1/access-requests'): 'access:read',
    ('POST', '/api/v1/access-requests'): 'access:request',
    ('POST', '/api/v1/access-requests/{request_id}/approve'): 'access:approve',
    ('POST', '/api/v1/access-requests/{request_id}/deny'): 'access:approve',
    ('POST', '/api/v1/access-requests/{request_id}/revoke'): 'access:approve',
    ('GET', '/api/v1/admin/connectors'): 'connectors:manage',
    ('DELETE', '/api/v1/admin/connectors/{provider_id}'): 'connectors:manage',
    ('PUT', '/api/v1/admin/connectors/{provider_id}'): 'connectors:manage',
    ('GET', '/api/v1/admin/org-settings'): 'org_settings:manage',
    ('PATCH', '/api/v1/admin/org-settings'): 'org_settings:manage',
    ('GET', '/api/v1/admin/sso-providers'): 'org_settings:manage',
    ('POST', '/api/v1/admin/users'): 'users:manage',
    ('PATCH', '/api/v1/admin/users/{user_id}'): 'users:manage',
    ('POST', '/api/v1/admin/users/{user_id}/password'): 'users:manage',
    ('GET', '/api/v1/ai-systems'): 'ai_systems:read',
    ('POST', '/api/v1/ai-systems'): 'ai_systems:write',
    ('DELETE', '/api/v1/ai-systems/{system_id}'): 'ai_systems:write',
    ('GET', '/api/v1/ai-systems/{system_id}'): 'ai_systems:read',
    ('PATCH', '/api/v1/ai-systems/{system_id}'): 'ai_systems:write',
    ('POST', '/api/v1/ai-systems/{system_id}/approve'): 'ai_systems:approve',
    ('POST', '/api/v1/ai-systems/{system_id}/controls'): 'ai_systems:write',
    ('DELETE', '/api/v1/ai-systems/{system_id}/controls/{control_id}'): 'ai_systems:write',
    ('POST', '/api/v1/ai-systems/{system_id}/restrict'): 'ai_systems:approve',
    ('POST', '/api/v1/ai-systems/{system_id}/start-review'): 'ai_systems:write',
    ('GET', '/api/v1/answer-matches'): 'answers:read',
    ('GET', '/api/v1/answers'): 'answers:read',
    ('POST', '/api/v1/answers'): 'answers:write',
    ('DELETE', '/api/v1/answers/{answer_id}'): 'answers:write',
    ('GET', '/api/v1/answers/{answer_id}'): 'answers:read',
    ('PATCH', '/api/v1/answers/{answer_id}'): 'answers:write',
    ('POST', '/api/v1/answers/{answer_id}/approve'): 'answers:approve',
    ('POST', '/api/v1/answers/{answer_id}/archive'): 'answers:write',
    ('POST', '/api/v1/answers/{answer_id}/restore'): 'answers:write',
    ('POST', '/api/v1/answers/{answer_id}/sources'): 'answers:write',
    ('POST', '/api/v1/answers/{answer_id}/sources/remove'): 'answers:write',
    ('GET', '/api/v1/assets'): 'assets:read',
    ('POST', '/api/v1/assets'): 'assets:write',
    ('DELETE', '/api/v1/assets/{asset_id}'): 'assets:write',
    ('GET', '/api/v1/assets/{asset_id}'): 'assets:read',
    ('PATCH', '/api/v1/assets/{asset_id}'): 'assets:write',
    ('POST', '/api/v1/assets/{asset_id}/controls'): 'assets:write',
    ('DELETE', '/api/v1/assets/{asset_id}/controls/{control_id}'): 'assets:write',
    ('POST', '/api/v1/assets/{asset_id}/review'): 'assets:write',
    ('POST', '/api/v1/assets/{asset_id}/scope'): 'assets:approve',
    ('GET', '/api/v1/audit-events'): 'history:read',
    ('GET', '/api/v1/observations/{snapshot_id}/notes'): 'evidence:read',
    ('POST', '/api/v1/observations/{snapshot_id}/notes'): 'evidence:write',
    ('GET', '/api/v1/audits'): ('audits:read', 'audits:review_assigned'),
    ('POST', '/api/v1/audits'): 'audits:write',
    ('GET', '/api/v1/audits/{audit_id}'): ('audits:read', 'audits:review_assigned'),
    ('PATCH', '/api/v1/audits/{audit_id}'): 'audits:write',
    ('POST', '/api/v1/audits/{audit_id}/advance'): 'audits:write',
    ('POST', '/api/v1/audits/{audit_id}/requests'): 'audits:write',
    ('GET', '/api/v1/controls'): 'controls:read',
    ('GET', '/api/v1/controls/{control_id}'): 'controls:read',
    ('PATCH', '/api/v1/controls/{control_id}'): 'controls:write',
    ('POST', '/api/v1/controls/{control_id}/documents'): 'controls:write',
    ('DELETE', '/api/v1/controls/{control_id}/documents/{document_id}'): 'controls:write',
    ('POST', '/api/v1/controls/{control_id}/policies'): 'controls:write',
    ('DELETE', '/api/v1/controls/{control_id}/policies/{policy_id}'): 'controls:write',
    ('GET', '/api/v1/custom-tests'): 'custom_tests:read',
    ('POST', '/api/v1/custom-tests'): 'custom_tests:write',
    ('DELETE', '/api/v1/custom-tests/{test_id}'): 'custom_tests:write',
    ('GET', '/api/v1/custom-tests/{test_id}'): 'custom_tests:read',
    ('PATCH', '/api/v1/custom-tests/{test_id}'): 'custom_tests:write',
    ('GET', '/api/v1/documents'): 'documents:read',
    ('POST', '/api/v1/documents'): 'documents:write',
    ('DELETE', '/api/v1/documents/{document_id}'): 'documents:write',
    ('GET', '/api/v1/documents/{document_id}'): 'documents:read',
    ('PATCH', '/api/v1/documents/{document_id}'): 'documents:write',
    ('POST', '/api/v1/documents/{document_id}/activate'): 'documents:write',
    ('POST', '/api/v1/documents/{document_id}/archive'): 'documents:write',
    ('POST', '/api/v1/documents/{document_id}/files'): 'documents:write',
    ('DELETE', '/api/v1/documents/{document_id}/files/{file_id}'): 'documents:write',
    ('GET', '/api/v1/documents/{document_id}/files/{file_id}'): 'documents:read',
    ('POST', '/api/v1/documents/{document_id}/renew'): 'documents:write',
    ('POST', '/api/v1/documents/{document_id}/restore'): 'documents:write',
    ('GET', '/api/v1/frameworks'): 'frameworks:read',
    ('PATCH', '/api/v1/frameworks/{framework_id}'): 'frameworks:write',
    ('POST', '/api/v1/information-requests/{request_id}/attach'): 'requests:write',
    ('POST', '/api/v1/information-requests/{request_id}/decide'): ('requests:approve', 'audits:review_assigned'),
    ('POST', '/api/v1/information-requests/{request_id}/submit'): 'requests:submit',
    ('GET', '/api/v1/integration-bookmarks'): 'integrations:read',
    ('DELETE', '/api/v1/integration-bookmarks/{integration_id}'): 'integrations:bookmark',
    ('PUT', '/api/v1/integration-bookmarks/{integration_id}'): 'integrations:bookmark',
    ('GET', '/api/v1/people'): ('people:read', 'people:read_own'),
    ('POST', '/api/v1/people'): 'people:write',
    ('POST', '/api/v1/people/import'): 'people:write',
    ('GET', '/api/v1/people/{user_id}'): ('people:read', 'people:read_own'),
    ('PATCH', '/api/v1/people/{user_id}'): 'people:write',
    ('POST', '/api/v1/people/{user_id}/activate'): 'people:write',
    ('POST', '/api/v1/people/{user_id}/offboard'): 'people:write',
    ('POST', '/api/v1/people/{user_id}/offboard-cancel'): 'people:write',
    ('POST', '/api/v1/people/{user_id}/offboard-complete'): 'people:write',
    ('POST', '/api/v1/people/{user_id}/onboard'): 'people:write',
    ('GET', '/api/v1/people/{user_id}/workload'): ('people:read', 'people:read_own'),
    ('GET', '/api/v1/permissions'): ('roles:manage', 'users:manage'),
    ('GET', '/api/v1/policies'): 'policies:read',
    ('POST', '/api/v1/policies'): 'policies:write',
    ('DELETE', '/api/v1/policies/{policy_id}'): 'policies:write',
    ('GET', '/api/v1/policies/{policy_id}'): 'policies:read',
    ('PATCH', '/api/v1/policies/{policy_id}'): 'policies:write',
    ('POST', '/api/v1/policies/{policy_id}/approve'): 'policies:approve',
    ('POST', '/api/v1/policies/{policy_id}/archive'): 'policies:write',
    ('GET', '/api/v1/policies/{policy_id}/assignments'): 'policies:read',
    ('POST', '/api/v1/policies/{policy_id}/assignments'): 'policies:write',
    ('GET', '/api/v1/policies/{policy_id}/audit'): 'policies:read',
    ('POST', '/api/v1/policies/{policy_id}/publish'): 'policies:write',
    ('POST', '/api/v1/policies/{policy_id}/restore'): 'policies:write',
    ('POST', '/api/v1/policies/{policy_id}/submit'): 'policies:write',
    ('GET', '/api/v1/policies/{policy_id}/versions'): 'policies:read',
    ('POST', '/api/v1/policies/{policy_id}/versions'): 'policies:write',
    ('POST', '/api/v1/policy-assignments/{assignment_id}/acknowledge'): 'policies:acknowledge',
    ('GET', '/api/v1/processing-activities'): 'privacy:read',
    ('POST', '/api/v1/processing-activities'): 'privacy:write',
    ('GET', '/api/v1/processing-activities/{activity_id}'): 'privacy:read',
    ('PATCH', '/api/v1/processing-activities/{activity_id}'): 'privacy:write',
    ('POST', '/api/v1/processing-activities/{activity_id}/activate'): 'privacy:approve',
    ('POST', '/api/v1/processing-activities/{activity_id}/archive'): 'privacy:approve',
    ('POST', '/api/v1/processing-activities/{activity_id}/assets'): 'privacy:write',
    ('DELETE', '/api/v1/processing-activities/{activity_id}/assets/{asset_id}'): 'privacy:write',
    ('POST', '/api/v1/processing-activities/{activity_id}/restore'): 'privacy:write',
    ('POST', '/api/v1/processing-activities/{activity_id}/review'): 'privacy:write',
    ('POST', '/api/v1/processing-activities/{activity_id}/vendors'): 'privacy:write',
    ('DELETE', '/api/v1/processing-activities/{activity_id}/vendors/{vendor_id}'): 'privacy:write',
    ('POST', '/api/v1/questionnaire-items/{item_id}/answer'): 'questionnaires:write',
    ('POST', '/api/v1/questionnaire-items/{item_id}/approve'): 'questionnaires:approve',
    ('POST', '/api/v1/questionnaire-items/{item_id}/promote'): 'questionnaires:write',
    ('GET', '/api/v1/questionnaire-items/{item_id}/suggestions'): 'questionnaires:read',
    ('GET', '/api/v1/questionnaires'): 'questionnaires:read',
    ('POST', '/api/v1/questionnaires'): 'questionnaires:write',
    ('DELETE', '/api/v1/questionnaires/{questionnaire_id}'): 'questionnaires:write',
    ('GET', '/api/v1/questionnaires/{questionnaire_id}'): 'questionnaires:read',
    ('PATCH', '/api/v1/questionnaires/{questionnaire_id}'): 'questionnaires:write',
    ('GET', '/api/v1/questionnaires/{questionnaire_id}/export'): 'questionnaires:read',
    ('POST', '/api/v1/questionnaires/{questionnaire_id}/import'): 'questionnaires:write',
    ('POST', '/api/v1/questionnaires/{questionnaire_id}/items'): 'questionnaires:write',
    ('POST', '/api/v1/questionnaires/{questionnaire_id}/reopen'): 'questionnaires:write',
    ('POST', '/api/v1/questionnaires/{questionnaire_id}/submit'): 'questionnaires:approve',
    # Running and downloading a report both need write, as they always did in the module.
    ('GET', '/api/v1/readiness-history'): 'frameworks:read',
    ('GET', '/api/v1/report-runs/{run_id}'): 'reports:write',
    ('GET', '/api/v1/reports'): 'reports:read',
    ('POST', '/api/v1/reports/{report_key}/generate'): 'reports:write',
    ('GET', '/api/v1/risks'): 'risks:read',
    ('POST', '/api/v1/risks'): 'risks:write',
    ('GET', '/api/v1/risks/{risk_id}'): 'risks:read',
    ('PATCH', '/api/v1/risks/{risk_id}'): 'risks:write',
    ('POST', '/api/v1/risks/{risk_id}/approve'): 'risks:approve',
    ('POST', '/api/v1/risks/{risk_id}/close'): 'risks:write',
    ('POST', '/api/v1/risks/{risk_id}/controls'): 'risks:write',
    ('POST', '/api/v1/risks/{risk_id}/reopen'): 'risks:write',
    ('POST', '/api/v1/risks/{risk_id}/submit'): 'risks:write',
    ('POST', '/api/v1/risks/{risk_id}/vendors'): 'risks:write',
    # Role pickers on Users and Personnel need the list; managing needs roles:manage.
    ('GET', '/api/v1/roles'): ('roles:manage', 'users:manage', 'people:write'),
    ('POST', '/api/v1/roles'): 'roles:manage',
    ('DELETE', '/api/v1/roles/{role_key}'): 'roles:manage',
    ('PATCH', '/api/v1/roles/{role_key}'): 'roles:manage',
    ('POST', '/api/v1/roles/{role_key}/duplicate'): 'roles:manage',
    ('GET', '/api/v1/roadmap'): 'roadmap:read',
    ('POST', '/api/v1/roadmap'): 'roadmap:write',
    ('DELETE', '/api/v1/roadmap/{milestone_id}'): 'roadmap:write',
    ('GET', '/api/v1/roadmap/{milestone_id}'): 'roadmap:read',
    ('PATCH', '/api/v1/roadmap/{milestone_id}'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/block'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/complete'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/controls'): 'roadmap:write',
    ('DELETE', '/api/v1/roadmap/{milestone_id}/controls/{control_id}'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/dependencies'): 'roadmap:write',
    ('DELETE', '/api/v1/roadmap/{milestone_id}/dependencies/{depends_on_id}'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/reopen'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/start'): 'roadmap:write',
    ('POST', '/api/v1/roadmap/{milestone_id}/unblock'): 'roadmap:write',
    ('POST', '/api/v1/sample-data/purge'): 'org_settings:manage',
    ('GET', '/api/v1/tasks'): ('tasks:read', 'tasks:read_own'),
    ('POST', '/api/v1/tasks'): 'tasks:write',
    ('POST', '/api/v1/tasks/{task_id}/attach'): 'tasks:complete',
    ('POST', '/api/v1/tasks/{task_id}/complete'): 'tasks:complete',
    ('POST', '/api/v1/tasks/{task_id}/waive'): 'tasks:approve',
    ('GET', '/api/v1/trust-center'): 'trust_center:read',
    ('PATCH', '/api/v1/trust-center'): 'trust_center:write',
    ('GET', '/api/v1/trust-center/candidates'): 'trust_center:read',
    ('POST', '/api/v1/trust-center/items'): 'trust_center:write',
    ('DELETE', '/api/v1/trust-center/items/{item_id}'): 'trust_center:write',
    ('GET', '/api/v1/trust-center/public'): ('trust_center:read', 'trust_center:read_published'),
    ('POST', '/api/v1/trust-center/publish'): 'trust_center:approve',
    ('POST', '/api/v1/trust-center/unpublish'): 'trust_center:approve',
    ('POST', '/api/v1/vendor-findings/{finding_id}/decide'): 'vendors:approve',
    ('GET', '/api/v1/vendors'): 'vendors:read',
    ('POST', '/api/v1/vendors'): 'vendors:write',
    ('GET', '/api/v1/vendors/{vendor_id}'): 'vendors:read',
    ('PATCH', '/api/v1/vendors/{vendor_id}'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/activate'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/assessment/complete'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/assessment/start'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/documents'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/files'): 'vendors:write',
    ('DELETE', '/api/v1/vendors/{vendor_id}/files/{file_id}'): 'vendors:write',
    ('GET', '/api/v1/vendors/{vendor_id}/files/{file_id}'): 'vendors:read',
    ('PATCH', '/api/v1/vendors/{vendor_id}/files/{file_id}'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/findings'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/offboard'): 'vendors:write',
    ('POST', '/api/v1/vendors/{vendor_id}/terminate'): 'vendors:write',
    ('GET', '/api/v1/vulnerabilities'): 'vulnerabilities:read',
    ('POST', '/api/v1/vulnerabilities'): 'vulnerabilities:write',
    ('GET', '/api/v1/vulnerabilities/{finding_id}'): 'vulnerabilities:read',
    ('PATCH', '/api/v1/vulnerabilities/{finding_id}'): 'vulnerabilities:write',
    ('POST', '/api/v1/vulnerabilities/{finding_id}/defer'): 'vulnerabilities:approve',
    ('POST', '/api/v1/vulnerabilities/{finding_id}/dismiss'): 'vulnerabilities:approve',
    ('POST', '/api/v1/vulnerabilities/{finding_id}/reopen'): 'vulnerabilities:write',
    ('POST', '/api/v1/vulnerabilities/{finding_id}/resolve'): 'vulnerabilities:write',
    ('POST', '/api/v1/vulnerabilities/{finding_id}/start'): 'vulnerabilities:write',
    ('POST', '/api/v1/vulnerabilities/{finding_id}/verify'): 'vulnerabilities:write',
}


def _merge_feature_tables() -> None:
    """Feature surfaces keep their rows in `src/api/features/*` (see that
    package's docstring). They join this one table here, and a route declared
    twice or across conflicting access tiers is a startup error rather than a
    silent override."""
    global PUBLIC, AUTHENTICATED
    from src.api.features import FEATURES

    public_set = set(PUBLIC)
    authenticated_set = set(AUTHENTICATED)
    for feature in FEATURES:
        feature_perms = dict(getattr(feature, "ROUTE_PERMISSIONS", {}) or {})
        feature_public = set(getattr(feature, "PUBLIC_ROUTES", ()) or ())
        feature_auth = set(getattr(feature, "AUTHENTICATED_ROUTES", ()) or ())

        intra_overlap = (
            (set(feature_perms) & feature_public)
            | (set(feature_perms) & feature_auth)
            | (feature_public & feature_auth)
        )
        if intra_overlap:
            raise RuntimeError("Routes declared in multiple access tiers: %s" % sorted(intra_overlap))

        existing_all = set(ROUTE_PERMISSIONS) | public_set | authenticated_set
        incoming_all = set(feature_perms) | feature_public | feature_auth
        overlap = incoming_all & existing_all
        if overlap:
            raise RuntimeError("Routes declared twice: %s" % sorted(overlap))

        ROUTE_PERMISSIONS.update(feature_perms)
        public_set.update(feature_public)
        authenticated_set.update(feature_auth)

    PUBLIC = frozenset(public_set)
    AUTHENTICATED = frozenset(authenticated_set)


_merge_feature_tables()
