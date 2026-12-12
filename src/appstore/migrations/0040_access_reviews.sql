-- User access reviews (SOC 2 CC6.1, CC6.2, CC6.3; docs/design/specs/2026-10-24-soc2-platform.md D7).
--
-- A campaign reviews who holds access to one system. A reviewer decides keep,
-- revoke, or modify for every account in the population, gives a reason for
-- every revoke or modify, and someone confirms each of those changes was made
-- before the campaign is completed. A completed campaign is read-only: it is
-- the evidence an auditor samples.
--
--   draft -> in_progress -> completed
--   draft | in_progress -> cancelled (with a reason)
--
-- `access_review_items` is the population, frozen when the campaign starts.
-- Progress, overdue state, and the "left the company but marked keep" finding
-- are derived on every read and never stored. `subject_status_hint` is only
-- what Personnel said when the item was captured; the finding also reads the
-- person's current state.
--
-- Rules the schema holds on its own, beside the application checks: a revoke
-- or modify always carries a reason, remediation exists only on a revoke or
-- modify, and a decided item always names who decided and when.

CREATE TABLE access_reviews (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    system_name TEXT NOT NULL CHECK (length(system_name) BETWEEN 1 AND 160),
    source TEXT NOT NULL CHECK (source IN ('nullexpert_users', 'access_grants', 'csv_import')),
    reviewer_user_id TEXT NOT NULL REFERENCES users(id),
    due_on DATE NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'in_progress', 'completed', 'cancelled')),
    started_at TEXT,
    started_by_user_id TEXT REFERENCES users(id),
    completed_at TEXT,
    completed_by_user_id TEXT REFERENCES users(id),
    cancelled_at TEXT,
    cancelled_by_user_id TEXT REFERENCES users(id),
    cancelled_reason TEXT NOT NULL DEFAULT '' CHECK (length(cancelled_reason) <= 1000),
    notes TEXT NOT NULL DEFAULT '' CHECK (length(notes) <= 4000),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_by_user_id TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (status NOT IN ('in_progress', 'completed') OR started_at IS NOT NULL),
    CHECK (status <> 'completed' OR (completed_at IS NOT NULL AND completed_by_user_id IS NOT NULL)),
    CHECK (status <> 'cancelled' OR (cancelled_at IS NOT NULL AND length(btrim(cancelled_reason)) > 0))
);

CREATE INDEX idx_access_reviews_org ON access_reviews(org_id, status, due_on);

CREATE TABLE access_review_items (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    review_id BIGINT NOT NULL REFERENCES access_reviews(id) ON DELETE CASCADE,
    subject_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    subject_name TEXT NOT NULL CHECK (length(subject_name) BETWEEN 1 AND 200),
    subject_email TEXT NOT NULL DEFAULT '' CHECK (length(subject_email) <= 200),
    account_identifier TEXT NOT NULL CHECK (length(account_identifier) BETWEEN 1 AND 200),
    access_level TEXT NOT NULL DEFAULT '' CHECK (length(access_level) <= 300),
    subject_status_hint TEXT NOT NULL DEFAULT 'unknown'
        CHECK (subject_status_hint IN ('active', 'offboarding', 'terminated', 'unknown')),
    decision TEXT NOT NULL DEFAULT 'pending' CHECK (decision IN ('pending', 'keep', 'revoke', 'modify')),
    decision_reason TEXT NOT NULL DEFAULT '' CHECK (length(decision_reason) <= 1000),
    decided_by_user_id TEXT REFERENCES users(id),
    decided_at TEXT,
    remediation_confirmed_at TEXT,
    remediation_confirmed_by_user_id TEXT REFERENCES users(id),
    remediation_note TEXT NOT NULL DEFAULT '' CHECK (length(remediation_note) <= 1000),
    created_at TEXT NOT NULL,
    CHECK (decision = 'pending' OR (decided_at IS NOT NULL AND decided_by_user_id IS NOT NULL)),
    CHECK (decision NOT IN ('revoke', 'modify') OR length(btrim(decision_reason)) > 0),
    CHECK (remediation_confirmed_at IS NULL OR decision IN ('revoke', 'modify'))
);

CREATE INDEX idx_access_review_items_review ON access_review_items(org_id, review_id, id);
-- One row per account within a campaign, whatever the case it was written in.
CREATE UNIQUE INDEX ux_access_review_items_account ON access_review_items(review_id, lower(account_identifier));

ALTER TABLE access_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_reviews FORCE ROW LEVEL SECURITY;
CREATE POLICY access_reviews_tenant_isolation ON access_reviews
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE access_review_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_review_items FORCE ROW LEVEL SECURITY;
CREATE POLICY access_review_items_tenant_isolation ON access_review_items
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

-- Explicit privileges, never ALL (0032): the runtime role never truncates,
-- triggers, or references. DELETE is for the draft population being replaced
-- and for purging sample campaigns.
GRANT SELECT, INSERT, UPDATE, DELETE ON access_reviews TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON access_review_items TO nullexpert_app;
