"""Samples for the SOC 2 program surfaces, one module per feature.

Each feature module exposes `seed(store, org_id) -> Dict[str, int]` and
`PURGE_TABLES`, the tables holding its `origin = 'sample'` rows in the order
they must be deleted (children first unless a foreign key cascades). The
features seed after every other register, because they point at seeded
people, vendors, controls, and documents, and they purge before them.
"""

from typing import Dict, Tuple

from src.appstore import (
    seed_access_reviews,
    seed_continuity,
    seed_incidents,
    seed_soc2_program,
    seed_system_description,
)
from src.appstore.store import AppStore

FEATURES = (seed_soc2_program, seed_system_description, seed_incidents, seed_continuity, seed_access_reviews)

PURGE_TABLES: Tuple[str, ...] = tuple(table for feature in reversed(FEATURES) for table in feature.PURGE_TABLES)


def seed_soc2(store: AppStore, org_id: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for feature in FEATURES:
        counts.update(feature.seed(store, org_id))
    return counts
