"""Sample SOC 2 program records, tagged origin='sample' (see seed_soc2.py)."""

from datetime import datetime, timedelta, timezone
from typing import Dict, Tuple

from src.appstore import soc2_program
from src.appstore.store import Actor, AppStore
from src.brand import PRODUCT_NAME

# Tables holding this feature's sample rows, in delete order.
PURGE_TABLES: Tuple[str, ...] = ("soc2_programs",)


def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    """A Type 2 program already in observation: security, availability, and confidentiality in
    scope, a six month period that began about three months ago and ends in the future.
    Idempotent: an org that already has a program (sample or its own) is left alone."""
    with store.read(org_id=org_id) as connection:
        if connection.execute("SELECT 1 FROM soc2_programs WHERE org_id = %s", (org_id,)).fetchone():
            return {"soc2_programs": 0}
    try:
        actor = store.actor_from_user_id(org_id, "venkatesh")
    except ValueError:
        actor = Actor.system()
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=91)
    soc2_program.upsert_program(store, actor, org_id, {
        "origin": "sample",
        "report_type": "type_2",
        "period_start": start.isoformat(),
        "period_end": (start + timedelta(days=183)).isoformat(),
        "categories": ["security", "availability", "confidentiality"],
        "system_name": "%s platform" % PRODUCT_NAME,
        "auditor_firm": "Ridgeline Audit",
        "status": "observation",
        "notes": "Sample program for demonstration. Replace it with your own report scope.",
    }, today=today)
    return {"soc2_programs": 1}
