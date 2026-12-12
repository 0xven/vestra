ALTER TABLE org_settings ADD COLUMN observation_review_window TEXT NOT NULL DEFAULT 'none'
    CHECK (observation_review_window IN ('none', '24h', '72h'));
