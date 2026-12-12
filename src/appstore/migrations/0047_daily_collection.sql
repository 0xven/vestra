ALTER TABLE org_settings ADD COLUMN collection_cadence TEXT NOT NULL DEFAULT 'manual'
    CHECK (collection_cadence IN ('manual', 'daily'));
