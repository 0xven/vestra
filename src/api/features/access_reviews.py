"""User access review campaigns (F).

See docs/design/specs/2026-10-24-soc2-platform.md. Reads need
`access_reviews:read` and every write needs `access_reviews:write`. A decision,
the completion, and the cancellation of a review in progress check a second
rule inside `src.appstore.access_reviews`: the actor is the review's reviewer or
holds `access_reviews:approve`, and nobody acts on an item about their own
account. Those checks refuse with a message that says who can.
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/access-reviews"): "access_reviews:read",
    ("POST", "/api/v1/access-reviews"): "access_reviews:write",
    ("GET", "/api/v1/access-reviews/{review_id}"): "access_reviews:read",
    ("PATCH", "/api/v1/access-reviews/{review_id}"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/populate"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/import/preview"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/import"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/start"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/items/{item_id}/decide"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/items/{item_id}/remediation"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/complete"): "access_reviews:write",
    ("POST", "/api/v1/access-reviews/{review_id}/cancel"): "access_reviews:write",
    ("GET", "/api/v1/access-reviews/{review_id}/export"): "access_reviews:read",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {"access_review": "access_reviews"}


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.routes import _by_numeric, _numeric
    from src.appstore import access_reviews as api

    review_id = _by_numeric("review_id")

    def list_reviews(request):
        actor, org = request.actor, request.actor.org_id
        return 200, {
            "reviews": api.list_reviews(request.store, actor, org),
            "reviewers": api.list_reviewers(request.store, actor, org),
            "grant_systems": api.grant_systems(request.store, actor, org),
        }

    def create_review(request):
        # `origin` is never read from the body: only the seed writes a sample.
        payload = {
            key: request.body.get(key)
            for key in ("title", "system_name", "source", "reviewer_user_id", "due_on", "notes")
        }
        return 201, {"review": api.create_review(request.store, request.actor, request.actor.org_id, payload)}

    def get_review(request):
        return 200, {"review": api.get_review(request.store, request.actor, request.actor.org_id, review_id(request))}

    def patch_review(request):
        patch = {key: request.body[key] for key in api.EDITABLE_FIELDS if key in request.body}
        return 200, {"review": api.update_review(
            request.store, request.actor, request.actor.org_id, review_id(request), patch
        )}

    def populate(request):
        return 200, {"review": api.populate(request.store, request.actor, request.actor.org_id, review_id(request))}

    def preview_import(request):
        """The file's text arrives as `csv`, since the API takes JSON only. Reads only."""
        return 200, api.import_items(
            request.store, request.actor, request.actor.org_id, review_id(request), request.require("csv"), dry_run=True,
        )

    def commit_import(request):
        result = api.import_items(
            request.store, request.actor, request.actor.org_id, review_id(request), request.require("csv"), dry_run=False,
        )
        summary = api.get_summary(request.store, request.actor, request.actor.org_id, review_id(request))
        return 200, {"import": result, "review": summary}

    def start(request):
        return 200, {"review": api.start_review(request.store, request.actor, request.actor.org_id, review_id(request))}

    def decide(request):
        return 200, api.decide(
            request.store, request.actor, request.actor.org_id, review_id(request), _numeric(request, "item_id"),
            request.require("decision"), request.body.get("reason", ""),
        )

    def remediation(request):
        return 200, api.confirm_remediation(
            request.store, request.actor, request.actor.org_id, review_id(request), _numeric(request, "item_id"),
            request.require("note"),
        )

    def complete(request):
        return 200, {"review": api.complete_review(
            request.store, request.actor, request.actor.org_id, review_id(request)
        )}

    def cancel(request):
        return 200, {"review": api.cancel_review(
            request.store, request.actor, request.actor.org_id, review_id(request), request.require("reason"),
        )}

    def export(request):
        return 200, api.export_review(
            request.store, request.actor, request.actor.org_id, review_id(request),
            str(request.q("format", "csv") or "csv").lower(),
        )

    router.add("GET", "/api/v1/access-reviews", list_reviews)
    router.add("POST", "/api/v1/access-reviews", create_review)
    router.add("GET", "/api/v1/access-reviews/{review_id}", get_review)
    router.add("PATCH", "/api/v1/access-reviews/{review_id}", patch_review)
    router.add("POST", "/api/v1/access-reviews/{review_id}/populate", populate)
    router.add("POST", "/api/v1/access-reviews/{review_id}/import/preview", preview_import, max_body=api.MAX_REQUEST_BYTES)
    router.add("POST", "/api/v1/access-reviews/{review_id}/import", commit_import, max_body=api.MAX_REQUEST_BYTES)
    router.add("POST", "/api/v1/access-reviews/{review_id}/start", start)
    router.add("POST", "/api/v1/access-reviews/{review_id}/items/{item_id}/decide", decide)
    router.add("POST", "/api/v1/access-reviews/{review_id}/items/{item_id}/remediation", remediation)
    router.add("POST", "/api/v1/access-reviews/{review_id}/complete", complete)
    router.add("POST", "/api/v1/access-reviews/{review_id}/cancel", cancel)
    router.add("GET", "/api/v1/access-reviews/{review_id}/export", export)
