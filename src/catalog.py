"""Control catalog loading and honest dashboard aggregation."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

# The five Trust Services Categories (SOC 2). A catalog may tag a family or a
# control with one; a catalog that does not (PCI DSS) simply carries none.
CATEGORIES = ("security", "availability", "processing_integrity", "confidentiality", "privacy")

# What a control's modules say about it on the dashboard, worst first. A control
# is "pass" only when every registered module mapped to it passes (spec D3).
_DASHBOARD_RANK = {"fail": 0, "check_failed": 1, "stale": 2, "not_monitored": 3, "pass": 4}


def control_modules(control: Dict[str, Any]) -> List[str]:
    """The check modules a catalog control declares, in declared order.

    Reads `check_modules` and falls back to the legacy single `check_module`,
    so a control dict that never went through `load_catalog` (a test fixture, a
    caller building a catalog by hand) resolves the same way.
    """
    modules = control.get("check_modules")
    if modules is not None:
        return [str(item) for item in modules]
    legacy = control.get("check_module")
    return [str(legacy)] if legacy else []


def _normalize_check_modules(control: Dict[str, Any], control_id: str) -> None:
    """Gives `control` a unique `check_modules` list and a compatible `check_module`.

    `check_modules` is the shape of record (spec D1). The legacy `check_module`
    (a string, or null for none) is still accepted so old fixtures load, and a
    control that carries both is refused rather than guessed at.
    """
    if "check_modules" in control and "check_module" in control:
        raise ValueError(
            "Control %s declares both check_module and check_modules; use check_modules only" % control_id
        )
    if "check_modules" in control:
        raw = control["check_modules"]
        if not isinstance(raw, list):
            raise ValueError("Control %s: check_modules must be a list of module names" % control_id)
        modules: List[str] = []
        for entry in raw:
            if not isinstance(entry, str) or not entry.strip():
                raise ValueError("Control %s: check_modules entries must be non-empty strings" % control_id)
            if entry in modules:
                raise ValueError("Control %s: check_modules lists '%s' more than once" % (control_id, entry))
            modules.append(entry)
    else:
        legacy = control.get("check_module")
        if legacy is not None and not isinstance(legacy, str):
            raise ValueError("Control %s: check_module must be a string or null" % control_id)
        # An empty legacy string always meant "no module" to every reader.
        modules = [legacy] if isinstance(legacy, str) and legacy.strip() else []
    control["check_modules"] = modules
    control["check_module"] = modules[0] if modules else None


def _validate_category(value: Any, where: str) -> None:
    if value not in CATEGORIES:
        raise ValueError("%s: category must be one of %s" % (where, ", ".join(CATEGORIES)))


def _validate_control(control: Dict[str, Any], control_id: str) -> None:
    _normalize_check_modules(control, control_id)
    if "points_of_focus" in control:
        points = control["points_of_focus"]
        if not isinstance(points, list) or not all(isinstance(item, str) and item.strip() for item in points):
            raise ValueError("Control %s: points_of_focus must be a list of non-empty strings" % control_id)
    if "coso_principle" in control:
        principle = control["coso_principle"]
        if isinstance(principle, bool) or not isinstance(principle, int) or not 1 <= principle <= 17:
            raise ValueError("Control %s: coso_principle must be an integer from 1 to 17" % control_id)
    if "category" in control:
        _validate_category(control["category"], "Control %s" % control_id)


def load_catalog(path: str = "catalogs/pci_dss.json") -> Dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    families = payload.get("requirement_families")
    if not isinstance(families, list) or not families:
        raise ValueError("Control catalog must contain requirement_families")
    seen: Set[str] = set()
    for family in families:
        if "category" in family:
            _validate_category(family["category"], "Family %s" % family.get("id", ""))
        for control in family.get("controls", []):
            control_id = str(control.get("control_id", ""))
            if not control_id or control_id in seen:
                raise ValueError("Control IDs must be present and unique: %s" % control_id)
            seen.add(control_id)
            _validate_control(control, control_id)
    return payload


def load_catalogs(index_path: str = "catalogs/index.json") -> Dict[str, Dict[str, Any]]:
    index = json.loads(Path(index_path).read_text(encoding="utf-8"))
    return {entry["id"]: load_catalog(entry["path"]) for entry in index["frameworks"]}


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _module_check(
    module: str,
    registered: Set[str],
    snapshot: Optional[Dict[str, Any]],
    now: datetime,
) -> Dict[str, Any]:
    """One module's standing for one control, in the dashboard's state words.

    Returns the public `checks[]` entry plus `_latest`, the same record shaped
    the way `control["latest"]` has always been (None when there is nothing to
    show). `_latest` is stripped before the control is returned.
    """
    check: Dict[str, Any] = {
        "module": module,
        "registered": module in registered,
        "state": "not_monitored",
        "checked_at": None,
        "summary": None,
        "demo": False,
        "_latest": None,
    }
    if module not in registered or snapshot is None:
        # A declared-only module never speaks for a control, and a registered
        # one with no result yet has nothing to say: both read as unmonitored.
        return check
    # A record keyed under this module that says it was written by another one
    # is not this module's evidence.
    if snapshot.get("check_module") not in (None, module):
        return check
    # A result from a demo run is shown, labeled `demo`, but the control stays
    # "not_monitored": demo evidence is deterministic fiction and never counts
    # as passing, failing, or alerting.
    is_demo = bool(snapshot.get("is_demo"))
    state = str(snapshot["status"])
    checked_at = _parse_timestamp(str(snapshot["checked_at"]))
    stale_after = timedelta(hours=int(snapshot["stale_after_hours"]))
    if now - checked_at > stale_after:
        state = "stale"
    check["_latest"] = {
        "state": state,
        "status": snapshot["status"],
        "checked_at": snapshot["checked_at"],
        "summary": snapshot["summary"],
        "error": snapshot["error"],
        "evidence_sha256": snapshot["evidence_sha256"],
        "demo": is_demo,
    }
    check["state"] = "not_monitored" if is_demo else state
    check["checked_at"] = snapshot["checked_at"]
    check["summary"] = snapshot["summary"]
    check["demo"] = is_demo
    return check


def aggregate_dashboard(
    catalog: Dict[str, Any],
    latest: Dict[str, Dict[str, Dict[str, Any]]],
    registered_modules: Iterable[str],
    framework_id: Optional[str] = None,
) -> Dict[str, Any]:
    """`latest` is keyed `control_id -> check module -> record`.

    That is the shape of `evidence.latest_by_control_module`. A control reads
    only the records of the modules it is currently mapped to, so a snapshot
    left behind by a module that has since been remapped to a different
    requirement cannot make a control with no check look monitored (evidence is
    append-only, so old rows survive every remapping).

    A control's state is the worst state among its registered modules:
    fail, then check_failed, then stale, then not_monitored, and pass only when
    every registered module passes. Declared-only modules are listed in
    `checks` and never change the state.
    """
    registered = set(registered_modules)
    now = datetime.now(timezone.utc)
    families: List[Dict[str, Any]] = []
    flat_controls: List[Dict[str, Any]] = []
    state_counts = {"pass": 0, "fail": 0, "check_failed": 0, "stale": 0, "not_monitored": 0, "manual": 0}
    automated_capable = 0
    monitored = 0

    for family in catalog["requirement_families"]:
        family_controls: List[Dict[str, Any]] = []
        for raw_control in family.get("controls", []):
            control = dict(raw_control)
            control["demo"] = False
            modules = control_modules(raw_control)
            control["check_modules"] = list(modules)
            control["check_module"] = modules[0] if modules else None
            by_module = latest.get(str(control["control_id"])) or {}
            checks = [_module_check(module, registered, by_module.get(module), now) for module in modules]
            live = [check for check in checks if check["registered"]]
            if control.get("status") == "automatable":
                automated_capable += 1
            if live:
                monitored += 1

            latest_record: Optional[Dict[str, Any]] = None
            if live:
                state = min((check["state"] for check in live), key=_DASHBOARD_RANK.__getitem__)
                # `latest` and `demo` describe the module that decides the
                # state, which for a one-module control is that module.
                deciding = next(check for check in live if check["state"] == state)
                latest_record = deciding["_latest"]
            elif modules:
                state = "not_monitored"
            else:
                state = "manual"
            control["latest"] = latest_record
            control["demo"] = bool(latest_record and latest_record["demo"])
            control["state"] = state
            control["checks"] = [{key: value for key, value in check.items() if key != "_latest"} for check in checks]
            state_counts[state] += 1
            family_controls.append(control)
            flat_controls.append(control)

        family_states = [control["state"] for control in family_controls]
        families.append(
            {
                "id": family["id"],
                "number": family["id"].replace("req_", ""),
                "title": family["title"],
                "phase": family["phase"],
                "controls": family_controls,
                "attention": sum(state in {"fail", "check_failed", "stale", "not_monitored"} for state in family_states),
            }
        )

    total = len(flat_controls)
    automated_coverage = round(monitored / total * 100) if total else 0
    passing = state_counts["pass"]
    monitor_health = round(passing / monitored * 100) if monitored else 0
    meta = dict(catalog.get("_meta", {}))
    if framework_id is not None:
        meta["framework_id"] = framework_id
    return {
        "meta": meta,
        "generated_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "metrics": {
            "total_controls": total,
            "automated_capable": automated_capable,
            "monitored_controls": monitored,
            "automated_coverage_percent": automated_coverage,
            "monitor_health_percent": monitor_health,
            "manual_controls": state_counts["manual"],
            "attention_controls": sum(
                state_counts[key] for key in ("fail", "check_failed", "stale", "not_monitored")
            ),
        },
        "state_counts": state_counts,
        "families": families,
        "controls": flat_controls,
        "alerts": [
            control for control in flat_controls
            if control["state"] in {"fail", "check_failed", "stale"}
        ],
    }
