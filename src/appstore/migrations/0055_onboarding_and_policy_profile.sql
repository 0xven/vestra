-- Organization policy profile metadata and onboarding checklist dismissal state.
-- Both columns live on org_settings, which already enforces tenant RLS and
-- explicit privileges for nullexpert_app.

ALTER TABLE org_settings ADD COLUMN IF NOT EXISTS policy_profile JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE org_settings ADD COLUMN IF NOT EXISTS onboarding_dismissed_at TEXT;
