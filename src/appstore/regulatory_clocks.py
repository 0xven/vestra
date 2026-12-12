"""Regulator clocks (India pack, first slice).

One incident can create several filing duties: CERT-In within 6 hours of
noticing a listed incident, the Data Protection Board and affected data
principals under the DPDP Rules, and the sector regulators (RBI, SEBI). Each
duty is a rule in `regulatory_clock_rules` (a global table, read-only to the
runtime role) with its source and the date counsel last checked it.

Truth boundary. Every seeded rule has `verified_on` NULL, so every clock reports
`rule_verified: false`; the RBI and SEBI rules are placeholders. These are
operating records of dates and filings, not a statement that an organization
complies with anything.

Nothing derived is stored. A clock's start, due date, state, and elapsed
fraction are computed on read from four things: the incident's facts (when it
was noticed, when the org became aware of a personal data breach, the CERT-In
category, whether personal data was involved), the org's regulatory profile, the
rule, and the filings. Filings are append-only; the latest extension moves a
due date, and the latest filed or not-required entry settles the clock.

Every public function takes an optional `now` so tests can fix the clock.
Every write goes through `AppStore.write()` and leaves an audit event.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.incidents import _fmt, _moment, _now, _reference_of, _row, parse_stamp, reference
from src.appstore.store import Actor, AppStore

# The CERT-In Directions of 28 April 2022, Annexure I, as short codes.
CERT_IN_CATEGORIES: Tuple[str, ...] = (
    "targeted_scanning", "critical_system_compromise", "unauthorised_access", "website_defacement",
    "malicious_code", "server_attack", "phishing_spoofing", "dos_ddos", "critical_infrastructure_attack",
    "application_attack", "data_breach", "data_leak", "iot_attack", "payment_system_attack",
    "malicious_mobile_app", "fake_mobile_app", "social_media_account_access", "cloud_attack",
    "emerging_tech_attack", "other_listed",
)
RBI_ENTITY_TYPES = ("bank", "nbfc", "pso_large", "pso_medium", "pso_small", "other_re")
SEBI_ENTITY_TYPES = ("mii", "qualified_re", "mid_size_re", "small_size_re", "self_certification_re")
FILING_KINDS = ("filed", "extension", "not_required")
STATES = (
    "running", "file_now", "overdue", "filed_on_time", "filed_late", "not_required",
    "without_delay", "waiting_for_trigger", "not_in_force",
)
# A clock turns from running to file_now once this fraction of its window has gone.
FILE_NOW_FRACTION = 0.8

PROFILE_BOOLEANS = ("cert_in_applicable", "is_data_fiduciary", "is_significant_fiduciary")
PROFILE_FIELDS = PROFILE_BOOLEANS + ("rbi_entity_type", "sebi_entity_type", "primary_data_region")
DEFAULT_PROFILE: Dict[str, Any] = {
    "cert_in_applicable": True, "is_data_fiduciary": True, "is_significant_fiduciary": False,
    "rbi_entity_type": None, "sebi_entity_type": None, "primary_data_region": "ap-south-1", "updated_at": None,
}
FACT_KEYS = ("noticed_at", "aware_at", "cert_in_category", "personal_data_involved")


def _require(actor: Actor, permission: str, what: str) -> None:
    if not actor.can(permission):
        raise PermissionError_("Role '%s' cannot %s" % (actor.role, what), detail={"permission": permission})


def _number(value: Any) -> Optional[float]:
    if value is None:
        return None
    number = float(value)
    return int(number) if number == int(number) else number


# ---------------------------------------------------------------------- profile


def _profile_shape(row: Any) -> Dict[str, Any]:
    if row is None:
        return dict(DEFAULT_PROFILE)
    return {
        "cert_in_applicable": bool(row["cert_in_applicable"]),
        "is_data_fiduciary": bool(row["is_data_fiduciary"]),
        "is_significant_fiduciary": bool(row["is_significant_fiduciary"]),
        "rbi_entity_type": row["rbi_entity_type"],
        "sebi_entity_type": row["sebi_entity_type"],
        "primary_data_region": row["primary_data_region"],
        "updated_at": row["updated_at"],
    }


def _load_profile(connection, org_id: str) -> Dict[str, Any]:
    return _profile_shape(connection.execute(
        "SELECT * FROM org_regulatory_profiles WHERE org_id = %s", (org_id,)
    ).fetchone())


def _profile_payload(store: AppStore, org_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return {"profile": _load_profile(connection, org_id)}


def get_profile(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    _require(actor, "regulatory:read", "read the regulatory profile")
    return _profile_payload(store, org_id)


def set_profile(
    store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any], now: Optional[datetime] = None
) -> Dict[str, Any]:
    """Saves the org's profile. Fields left out keep their current value."""
    _require(actor, "regulatory:manage", "change the regulatory profile")
    stamp = _fmt(now or _now())
    changes: Dict[str, Any] = {}
    for key in PROFILE_BOOLEANS:
        if key in payload:
            if not isinstance(payload[key], bool):
                raise ValidationError("'%s' must be true or false" % key, detail={"field": key})
            changes[key] = payload[key]
    for key, options in (("rbi_entity_type", RBI_ENTITY_TYPES), ("sebi_entity_type", SEBI_ENTITY_TYPES)):
        if key in payload:
            value = payload[key]
            if value in (None, ""):
                changes[key] = None
            elif value not in options:
                raise ValidationError("'%s' must be one of %s" % (key, ", ".join(options)), detail={"field": key})
            else:
                changes[key] = value
    if "primary_data_region" in payload:
        region = payload["primary_data_region"]
        if not isinstance(region, str) or not 1 <= len(region.strip()) <= 64:
            raise ValidationError("The data region must be 1 to 64 characters", detail={"field": "primary_data_region"})
        changes["primary_data_region"] = region.strip()
    detail: Dict[str, Any] = {}
    with store.write(
        actor, "regulatory.profile", "regulatory_profile", "profile", org_id=org_id,
        summary="Updated the regulatory profile", detail=detail,
    ) as connection:
        current = _load_profile(connection, org_id)
        merged = {**current, **changes}
        detail["changed"] = {
            key: {"from": current[key], "to": value} for key, value in changes.items() if current[key] != value
        }
        connection.execute(
            "INSERT INTO org_regulatory_profiles (org_id, cert_in_applicable, is_data_fiduciary, "
            "is_significant_fiduciary, rbi_entity_type, sebi_entity_type, primary_data_region, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (org_id) DO UPDATE SET cert_in_applicable = EXCLUDED.cert_in_applicable, "
            "is_data_fiduciary = EXCLUDED.is_data_fiduciary, "
            "is_significant_fiduciary = EXCLUDED.is_significant_fiduciary, "
            "rbi_entity_type = EXCLUDED.rbi_entity_type, sebi_entity_type = EXCLUDED.sebi_entity_type, "
            "primary_data_region = EXCLUDED.primary_data_region, updated_at = EXCLUDED.updated_at",
            (
                org_id, int(merged["cert_in_applicable"]), int(merged["is_data_fiduciary"]),
                int(merged["is_significant_fiduciary"]), merged["rbi_entity_type"], merged["sebi_entity_type"],
                merged["primary_data_region"], stamp,
            ),
        )
    return _profile_payload(store, org_id)


# ------------------------------------------------------------------------ rules


def _rule_shape(row: Any) -> Dict[str, Any]:
    return {
        "code": row["code"], "framework_code": row["framework_code"], "regulator": row["regulator"],
        "audience": row["audience"], "trigger_basis": row["trigger_basis"],
        "deadline_hours": _number(row["deadline_hours"]), "applies_when": row["applies_when"],
        "effective_from": row["effective_from"], "source_ref": row["source_ref"],
        "verified_on": row["verified_on"], "rule_verified": row["verified_on"] is not None,
        "placeholder": bool(row["placeholder"]), "notes": row["notes"],
    }


def _load_rules(connection) -> List[Dict[str, Any]]:
    return [
        _rule_shape(row)
        for row in connection.execute("SELECT * FROM regulatory_clock_rules ORDER BY id").fetchall()
    ]


def list_rules(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    _require(actor, "regulatory:read", "read the regulatory rules")
    with store.read(org_id=org_id) as connection:
        return {"rules": _load_rules(connection)}


# ------------------------------------------------------------------- derivation


def _facts(row: Any) -> Dict[str, Any]:
    return {
        "noticed_at": row["noticed_at"], "aware_at": row["aware_at"], "detected_at": row["detected_at"],
        "cert_in_category": row["cert_in_category"], "personal_data_involved": bool(row["personal_data_involved"]),
    }


def _filing_shape(row: Any) -> Dict[str, Any]:
    return {
        "id": row["id"], "kind": row["kind"], "filed_at": row["filed_at"], "reference": row["reference"],
        "note": row["note"], "extended_due_at": row["extended_due_at"], "recorded_by": row["recorded_by"],
        "created_at": row["created_at"],
    }


def _applies(rule: Dict[str, Any], facts: Dict[str, Any], profile: Dict[str, Any]) -> bool:
    return {
        "cert_in_reportable": facts["cert_in_category"] is not None and profile["cert_in_applicable"],
        "personal_data_breach": facts["personal_data_involved"],
        "rbi_regulated": profile["rbi_entity_type"] is not None,
        "sebi_regulated": profile["sebi_entity_type"] is not None,
    }.get(rule["applies_when"], False)


def derive_clock(
    rule: Dict[str, Any], facts: Dict[str, Any], filings: List[Dict[str, Any]], now: datetime
) -> Dict[str, Any]:
    """One rule's clock for one incident, as of `now`. Pure: no database.

    Order of decisions: a recorded filing or not-required decision settles the
    clock first (a fact beats a forecast); then a rule not yet in force; then a
    trigger that has not happened; then a rule with no fixed hours; then the
    time-based states.
    """
    starts = parse_stamp(facts.get(rule["trigger_basis"]))
    extensions = [item for item in filings if item["kind"] == "extension"]
    settled = [item for item in filings if item["kind"] in ("filed", "not_required")]
    extended = parse_stamp(extensions[-1]["extended_due_at"]) if extensions else None
    hours = rule["deadline_hours"]
    due: Optional[datetime] = extended
    if due is None and starts is not None and hours is not None:
        due = starts + timedelta(hours=hours)

    state: str
    fraction: Optional[float] = None
    if settled:
        last = settled[-1]
        if last["kind"] == "not_required":
            state = "not_required"
        else:
            filed = parse_stamp(last["filed_at"])
            late = due is not None and filed is not None and filed > due
            state = "filed_late" if late else "filed_on_time"
    elif rule["effective_from"] and (starts or now).strftime("%Y-%m-%d") < rule["effective_from"]:
        state = "not_in_force"
    elif starts is None:
        state = "waiting_for_trigger"
    elif due is None:
        state = "without_delay"
    else:
        span = (due - starts).total_seconds()
        raw = 1.0 if span <= 0 else max(0.0, (now - starts).total_seconds() / span)
        if now > due:
            state = "overdue"
        elif raw >= FILE_NOW_FRACTION:
            state = "file_now"
        else:
            state = "running"
        fraction = round(raw, 3)
    return {
        "rule_code": rule["code"], "regulator": rule["regulator"], "audience": rule["audience"],
        "trigger_basis": rule["trigger_basis"],
        "starts_at": _fmt(starts) if starts else None, "due_at": _fmt(due) if due else None,
        "deadline_hours": hours, "state": state, "elapsed_fraction": fraction,
        "rule_verified": rule["rule_verified"], "placeholder": rule["placeholder"],
        "filings": filings,
    }


def derive_clocks(
    rules: Iterable[Dict[str, Any]], facts: Dict[str, Any], profile: Dict[str, Any],
    filings_by_rule: Dict[str, List[Dict[str, Any]]], now: datetime,
) -> List[Dict[str, Any]]:
    """The clocks of every rule that applies to the incident. A rule that does
    not apply is left out, not shown as satisfied."""
    return [
        derive_clock(rule, facts, filings_by_rule.get(rule["code"], []), now)
        for rule in rules if _applies(rule, facts, profile)
    ]


def _filings_for(
    connection, org_id: str, incident_id: Optional[int] = None
) -> Dict[Tuple[int, str], List[Dict[str, Any]]]:
    query = "SELECT * FROM regulatory_filings WHERE org_id = %s"
    params: List[Any] = [org_id]
    if incident_id is not None:
        query += " AND incident_id = %s"
        params.append(incident_id)
    grouped: Dict[Tuple[int, str], List[Dict[str, Any]]] = {}
    for row in connection.execute(query + " ORDER BY id", params).fetchall():
        grouped.setdefault((row["incident_id"], row["rule_code"]), []).append(_filing_shape(row))
    return grouped


def _incident_clocks(connection, org_id: str, row: Any, now: datetime) -> Dict[str, Any]:
    facts = _facts(row)
    grouped = _filings_for(connection, org_id, row["id"])
    by_rule = {code: items for (_incident, code), items in grouped.items()}
    clocks = derive_clocks(_load_rules(connection), facts, _load_profile(connection, org_id), by_rule, now)
    return {"incident_id": row["id"], "facts": facts, "clocks": clocks}


def _clocks_payload(store: AppStore, org_id: str, incident_id: int, now: Optional[datetime]) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        row = _row(connection, org_id, incident_id)
        return _incident_clocks(connection, org_id, row, now or _now())


def incident_clocks(
    store: AppStore, actor: Actor, org_id: str, incident_id: int, now: Optional[datetime] = None
) -> Dict[str, Any]:
    _require(actor, "regulatory:read", "read regulator clocks")
    return _clocks_payload(store, org_id, incident_id, now)


def board(
    store: AppStore, actor: Actor, org_id: str, states: Optional[Iterable[str]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Every clock in the org across incidents, most urgent first: the earliest
    due date leads and clocks with no due date follow."""
    _require(actor, "regulatory:read", "read regulator clocks")
    wanted = [state.strip() for state in (states or ()) if state and state.strip()]
    for state in wanted:
        if state not in STATES:
            raise ValidationError("Unknown clock state '%s'" % state, detail={"field": "state"})
    moment = now or _now()
    with store.read(org_id=org_id) as connection:
        rules = _load_rules(connection)
        profile = _load_profile(connection, org_id)
        filings = _filings_for(connection, org_id)
        clocks: List[Dict[str, Any]] = []
        for row in connection.execute("SELECT * FROM incidents WHERE org_id = %s ORDER BY id", (org_id,)).fetchall():
            by_rule = {code: items for (incident, code), items in filings.items() if incident == row["id"]}
            for clock in derive_clocks(rules, _facts(row), profile, by_rule, moment):
                if wanted and clock["state"] not in wanted:
                    continue
                clocks.append({
                    "incident_id": row["id"], "incident_ref": reference(row["seq"]),
                    "incident_title": row["title"], **clock,
                })
    clocks.sort(key=lambda item: (item["due_at"] is None, item["due_at"] or "", item["incident_id"]))
    return {"clocks": clocks}


# ------------------------------------------------------------------------ facts


def set_facts(
    store: AppStore, actor: Actor, org_id: str, incident_id: int, payload: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Records what the clocks start from. Fields left out keep their value; null
    clears a time or the category. `noticed_at` cannot be before the incident was
    detected, and a personal data breach needs the time the org became aware."""
    _require(actor, "regulatory:manage", "change regulatory facts")
    moment = now or _now()
    entity = _reference_of(store, org_id, incident_id)
    detail: Dict[str, Any] = {}
    with store.write(
        actor, "regulatory.facts", "incident", entity, org_id=org_id,
        summary="Updated regulatory facts on %s" % entity, detail=detail,
    ) as connection:
        row = _row(connection, org_id, incident_id, lock=True)
        detected = parse_stamp(row["detected_at"])
        clean: Dict[str, Any] = {}
        if "noticed_at" in payload:
            clean["noticed_at"] = None if payload["noticed_at"] in (None, "") else _fmt(_moment(
                payload["noticed_at"], "noticed_at", "The time it was noticed", moment,
                detected, "the incident was detected",
            ))
        if "aware_at" in payload:
            clean["aware_at"] = None if payload["aware_at"] in (None, "") else _fmt(_moment(
                payload["aware_at"], "aware_at", "The time the organization became aware", moment
            ))
        if "cert_in_category" in payload:
            category = payload["cert_in_category"]
            if category in (None, ""):
                clean["cert_in_category"] = None
            elif category not in CERT_IN_CATEGORIES:
                raise ValidationError(
                    "The CERT-In category must be one of %s" % ", ".join(CERT_IN_CATEGORIES),
                    detail={"field": "cert_in_category"},
                )
            else:
                clean["cert_in_category"] = category
        if "personal_data_involved" in payload:
            if not isinstance(payload["personal_data_involved"], bool):
                raise ValidationError(
                    "'personal_data_involved' must be true or false", detail={"field": "personal_data_involved"}
                )
            clean["personal_data_involved"] = 1 if payload["personal_data_involved"] else 0
        if not clean:
            raise ValidationError("Send at least one of: %s" % ", ".join(FACT_KEYS))
        merged = {**dict(row), **clean}
        if merged["personal_data_involved"] and not merged["aware_at"]:
            raise ValidationError(
                "Record when the organization became aware before marking personal data as involved",
                detail={"field": "aware_at"},
            )
        detail["changed"] = {
            key: {"from": row[key], "to": value} for key, value in clean.items() if row[key] != value
        }
        columns = {**clean, "updated_at": _fmt(moment)}
        connection.execute(
            "UPDATE incidents SET %s WHERE id = %%s AND org_id = %%s" % ", ".join("%s = %%s" % key for key in columns),
            list(columns.values()) + [incident_id, org_id],
        )
    return _clocks_payload(store, org_id, incident_id, moment)


# ---------------------------------------------------------------------- filings


def add_filing(
    store: AppStore, actor: Actor, org_id: str, incident_id: int, rule_code: str, payload: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Appends a filing to a clock that applies to the incident. A filing is never
    edited or removed; a mistake is answered by a later entry."""
    _require(actor, "regulatory:manage", "record filings")
    moment = now or _now()
    kind = payload.get("kind")
    if kind not in FILING_KINDS:
        raise ValidationError("The kind must be one of %s" % ", ".join(FILING_KINDS), detail={"field": "kind"})
    texts: Dict[str, str] = {}
    for key, limit in (("reference", 200), ("note", 2000)):
        value = payload.get(key)
        if value is not None and not isinstance(value, str):
            raise ValidationError("'%s' must be text" % key, detail={"field": key})
        texts[key] = (value or "").strip()
        if len(texts[key]) > limit:
            raise ValidationError("'%s' must be %d characters or fewer" % (key, limit), detail={"field": key})
    if kind == "not_required" and not texts["note"]:
        raise ValidationError("Say why this filing is not required", detail={"field": "note"})
    entity = _reference_of(store, org_id, incident_id)
    detail: Dict[str, Any] = {"rule_code": rule_code, "kind": kind}
    with store.write(
        actor, "regulatory.filing", "incident", entity, org_id=org_id,
        summary="Recorded a %s entry for %s on %s" % (kind.replace("_", " "), rule_code, entity), detail=detail,
    ) as connection:
        row = _row(connection, org_id, incident_id, lock=True)
        current = _incident_clocks(connection, org_id, row, moment)
        clock = next((item for item in current["clocks"] if item["rule_code"] == rule_code), None)
        if clock is None:
            if connection.execute(
                "SELECT 1 FROM regulatory_clock_rules WHERE code = %s", (rule_code,)
            ).fetchone() is None:
                raise NotFoundError("No regulatory rule '%s'" % rule_code)
            raise ConflictError(
                "%s does not apply to %s. Record its facts or the organization's profile first." % (rule_code, entity),
                detail={"rule_code": rule_code},
            )
        filed_at: Optional[str] = None
        extended_due_at: Optional[str] = None
        if kind == "filed":
            raw = payload.get("filed_at")
            filed_at = _fmt(moment) if raw in (None, "") else _fmt(_moment(
                raw, "filed_at", "The filing time", moment, parse_stamp(row["detected_at"]),
                "the incident was detected",
            ))
        elif kind == "extension":
            if clock["state"] in ("filed_on_time", "filed_late", "not_required"):
                raise ConflictError("%s is already settled and cannot be extended" % rule_code)
            starts = parse_stamp(clock["starts_at"])
            if starts is None:
                raise ConflictError("%s has not started, so it cannot be extended yet" % rule_code)
            raw = payload.get("extended_due_at")
            given = parse_stamp(raw) if isinstance(raw, str) else None
            if given is None:
                raise ValidationError(
                    "The extended due time must be a date and time", detail={"field": "extended_due_at"}
                )
            if given <= starts:
                raise ValidationError(
                    "The extended due time must be after the clock started", detail={"field": "extended_due_at"}
                )
            extended_due_at = _fmt(given)
        connection.execute(
            "INSERT INTO regulatory_filings (org_id, incident_id, rule_code, kind, filed_at, reference, note, "
            "extended_due_at, recorded_by, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (org_id, incident_id, rule_code, kind, filed_at, texts["reference"], texts["note"], extended_due_at,
             actor.user_id, _fmt(moment)),
        )
        detail.update({"filed_at": filed_at, "extended_due_at": extended_due_at, "reference": texts["reference"][:200]})
    return _clocks_payload(store, org_id, incident_id, moment)
