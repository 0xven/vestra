"""Sweeps every registered route as every role and records who is denied.

The sweep calls each handler directly with dummy path parameters and an empty
body. A `PermissionError_` means "deny"; anything else (validation error, not
found, success) means the role got past authorization, which is all this
records. It exists to prove the KLR-080 permission migration does not change
what any role may do.
"""

from typing import Dict

from src.api.router import Request
from src.api.routes import build_router
from src.appstore.errors import PermissionError_

ROLES = ("employee", "auditor", "owner", "approver", "admin")
# Destructive against shared test state; classified by hand in the golden test.
SKIP = {("POST", "/api/v1/sample-data/purge")}


def sweep(store, org_id: str, actors: Dict[str, object]) -> Dict[str, Dict[str, str]]:
    router = build_router()
    result: Dict[str, Dict[str, str]] = {}
    for method, pattern, _permission, public in router.routes():
        if public or (method, pattern) in SKIP:
            continue
        path = pattern
        while "{" in path:
            start = path.index("{")
            path = path[:start] + "x" + path[path.index("}") + 1:]
        outcome: Dict[str, str] = {}
        for role in ROLES:
            handler, params = router.resolve(method, path)
            request = Request(method, path, params, {}, {}, actors[role], store,
                              {"registered": [], "config": {}})
            try:
                handler(request)
                outcome[role] = "allow"
            except PermissionError_:
                outcome[role] = "deny"
            except Exception:
                outcome[role] = "allow"
        result["%s %s" % (method, pattern)] = outcome
    from src.jobs.worker import wait_for_active_jobs
    wait_for_active_jobs()
    return result
