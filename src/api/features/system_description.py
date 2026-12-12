"""System description (DC 200 DC1 to DC9), complementary user entity controls, subservice organizations, significant changes (C2).

See docs/design/specs/2026-10-24-soc2-platform.md. Every rule lives in
`src.appstore.system_description`; the handlers here validate shape, delegate,
and return a status with a payload.

Reading needs `soc2:read`, every write needs `soc2:write`, and approving a
section needs `soc2:approve` (the approver also may not be the section's last
editor, which the domain module enforces).
"""

from datetime import date
from typing import Any, Dict, Tuple, Union

_BASE = "/api/v1/soc2"
_SECTION = _BASE + "/system-description/sections/{section_id}"
_CUECS = _BASE + "/cuecs"
_CUEC = _CUECS + "/{cuec_id}"
_SUBSERVICES = _BASE + "/subservice-orgs"
_SUBSERVICE = _SUBSERVICES + "/{subservice_id}"
_CSOC = _SUBSERVICE + "/csocs/{csoc_id}"
_CHANGES = _BASE + "/system-changes"
_CHANGE = _CHANGES + "/{change_id}"

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", _BASE + "/system-description"): "soc2:read",
    ("GET", _BASE + "/system-description/export"): "soc2:read",
    ("PUT", _SECTION): "soc2:write",
    ("POST", _SECTION + "/submit"): "soc2:write",
    ("POST", _SECTION + "/approve"): "soc2:approve",
    ("GET", _CUECS): "soc2:read",
    ("POST", _CUECS): "soc2:write",
    ("PATCH", _CUEC): "soc2:write",
    ("POST", _CUEC + "/archive"): "soc2:write",
    ("POST", _CUEC + "/restore"): "soc2:write",
    ("GET", _SUBSERVICES): "soc2:read",
    ("POST", _SUBSERVICES): "soc2:write",
    ("PATCH", _SUBSERVICE): "soc2:write",
    ("POST", _SUBSERVICE + "/archive"): "soc2:write",
    ("POST", _SUBSERVICE + "/restore"): "soc2:write",
    ("POST", _SUBSERVICE + "/csocs"): "soc2:write",
    ("PATCH", _CSOC): "soc2:write",
    ("DELETE", _CSOC): "soc2:write",
    ("GET", _CHANGES): "soc2:read",
    ("POST", _CHANGES): "soc2:write",
    ("PATCH", _CHANGE): "soc2:write",
    ("DELETE", _CHANGE): "soc2:write",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {
    "soc2_description_section": "soc2",
    "soc2_cuec": "soc2",
    "soc2_subservice_org": "soc2",
    "soc2_system_change": "soc2",
}

CUEC_FIELDS = ("code", "description", "criteria")
SUBSERVICE_FIELDS = ("vendor_id", "services_provided", "method", "criteria", "monitoring_approach")
CSOC_FIELDS = ("description", "criteria")
CHANGE_FIELDS = ("changed_on", "title", "description", "criteria")


def _window(program: Dict[str, Any]) -> Tuple[Any, Any]:
    """(first day, last day) as ISO dates for the incidents DC4 may list. A Type 2 report
    covers its period. A Type 1 report is as of one date, so it covers the 12 months up to
    and including that date, and nothing after it."""
    if program.get("report_type") == "type_1" and program.get("as_of_date"):
        end = str(program["as_of_date"])[:10]
        try:
            as_of = date.fromisoformat(end)
            try:
                first = as_of.replace(year=as_of.year - 1)
            except ValueError:  # 29 February
                first = as_of.replace(year=as_of.year - 1, day=28)
            return first.isoformat(), end
        except ValueError:
            return None, end
    start, end = program.get("period_start"), program.get("period_end")
    return (str(start)[:10] if start else None), (str(end)[:10] if end else None)


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.router import FileResponse
    from src.api.routes import _action, _by_param
    from src.appstore import system_description as api

    def register_inputs(request: Any) -> Dict[str, Any]:
        """DC4 and DC8 inputs from the registers. Without a SOC 2 program nothing is supplied
        ("none supplied"), so no incident list or scope is claimed that nobody set up."""
        from src.appstore import incidents, soc2_program

        program = soc2_program.get_program(request.store, request.actor, request.actor.org_id)["program"]
        if program is None:
            return {}
        start, end = _window(program)
        found = []
        may_read_incidents = request.actor.can("incidents:read")
        in_period = 0
        for item in incidents.significant_incidents(request.store, request.actor.org_id):
            occurred = str(item["detected_at"])[:10]
            if (start and occurred < start) or (end and occurred > end):
                continue
            in_period += 1
            if not may_read_incidents:
                continue
            parts = [item["customer_impact"].strip(), ("Affected systems: %s" % item["affected_systems"].strip())
                     if item["affected_systems"].strip() else ""]
            summary = " ".join(part for part in parts if part) or "%s incident, %s" % (
                item["category"].replace("_", " "), item["status"])
            found.append({"title": "%s: %s" % (item["reference"], item["title"]), "occurred_on": occurred, "summary": summary})
        if not may_read_incidents and in_period:
            #  Incident titles and impact are the incident register's to disclose. A viewer
            #  without incidents:read sees that incidents exist, and how many, and no more.
            found = [{
                "title": "%d significant incident%s in the period" % (in_period, "" if in_period == 1 else "s"),
                "occurred_on": str(start or ""),
                "summary": "Details are visible to roles that can read incidents.",
            }]
        return {
            "significant_incidents": found,
            "out_of_scope_categories": [c for c in soc2_program.CATEGORY_IDS if c not in program["categories"]],
        }

    def picked(request: Any, fields: Tuple[str, ...]) -> Dict[str, Any]:
        return {key: request.body[key] for key in fields if key in request.body}

    # ----------------------------------------------------- the nine sections

    router.add("GET", _BASE + "/system-description", lambda request: (
        200, api.get_description(request.store, request.actor, request.actor.org_id, **register_inputs(request))
    ))

    def export(request: Any) -> Tuple[int, Any]:
        filename, data = api.export_markdown(
            request.store, request.actor, request.actor.org_id, **register_inputs(request),
        )
        return 200, FileResponse(data, "text/markdown; charset=utf-8", filename)

    router.add("GET", _BASE + "/system-description/export", export)
    router.add("PUT", _SECTION, lambda request: (
        200, {"section": api.save_section(
            request.store, request.actor, request.actor.org_id, request.param("section_id"), request.require("content"),
        )}
    ))
    router.add("POST", _SECTION + "/submit", _action("section", api.submit_section, _by_param("section_id")))
    router.add("POST", _SECTION + "/approve", _action("section", api.approve_section, _by_param("section_id")))

    # ------------------------------------ complementary user entity controls

    router.add("GET", _CUECS, lambda request: (
        200, {"cuecs": api.list_cuecs(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", _CUECS, lambda request: (
        201, {"cuec": api.create_cuec(request.store, request.actor, request.actor.org_id, picked(request, CUEC_FIELDS))}
    ))
    router.add("PATCH", _CUEC, lambda request: (
        200, {"cuec": api.update_cuec(
            request.store, request.actor, request.actor.org_id, request.param("cuec_id"), picked(request, CUEC_FIELDS),
        )}
    ))
    router.add("POST", _CUEC + "/archive", _action("cuec", api.archive_cuec, _by_param("cuec_id")))
    router.add("POST", _CUEC + "/restore", _action("cuec", api.restore_cuec, _by_param("cuec_id")))

    # ------------------------------------------- subservice organizations

    router.add("GET", _SUBSERVICES, lambda request: (
        200, {"subservice_orgs": api.list_subservice_orgs(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", _SUBSERVICES, lambda request: (
        201, {"subservice_org": api.create_subservice_org(
            request.store, request.actor, request.actor.org_id, picked(request, SUBSERVICE_FIELDS),
        )}
    ))
    router.add("PATCH", _SUBSERVICE, lambda request: (
        200, {"subservice_org": api.update_subservice_org(
            request.store, request.actor, request.actor.org_id, request.param("subservice_id"),
            picked(request, SUBSERVICE_FIELDS),
        )}
    ))
    router.add("POST", _SUBSERVICE + "/archive", _action("subservice_org", api.archive_subservice_org, _by_param("subservice_id")))
    router.add("POST", _SUBSERVICE + "/restore", _action("subservice_org", api.restore_subservice_org, _by_param("subservice_id")))
    router.add("POST", _SUBSERVICE + "/csocs", lambda request: (
        201, {"subservice_org": api.add_csoc(
            request.store, request.actor, request.actor.org_id, request.param("subservice_id"), picked(request, CSOC_FIELDS),
        )}
    ))
    router.add("PATCH", _CSOC, lambda request: (
        200, {"subservice_org": api.update_csoc(
            request.store, request.actor, request.actor.org_id, request.param("subservice_id"),
            request.param("csoc_id"), picked(request, CSOC_FIELDS),
        )}
    ))
    router.add("DELETE", _CSOC, lambda request: (
        200, {"subservice_org": api.remove_csoc(
            request.store, request.actor, request.actor.org_id, request.param("subservice_id"), request.param("csoc_id"),
        )}
    ))

    # ------------------------------------------------ significant changes

    router.add("GET", _CHANGES, lambda request: (
        200, {"changes": api.list_changes(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", _CHANGES, lambda request: (
        201, {"change": api.create_change(request.store, request.actor, request.actor.org_id, picked(request, CHANGE_FIELDS))}
    ))
    router.add("PATCH", _CHANGE, lambda request: (
        200, {"change": api.update_change(
            request.store, request.actor, request.actor.org_id, request.param("change_id"), picked(request, CHANGE_FIELDS),
        )}
    ))
    router.add("DELETE", _CHANGE, lambda request: (
        200, api.delete_change(request.store, request.actor, request.actor.org_id, request.param("change_id"))
    ))
