-- Phase 5: customer trust.
--
-- Three surfaces that all answer the same outside question: what should we tell
-- a customer, and what proves it. The answer library holds the vetted wording,
-- questionnaires consume that library, and the Trust Center publishes a subset
-- of it to the public.
--
-- Nothing derived is stored. Questionnaire progress comes from item state,
-- framework readiness comes from controls, and staleness comes from dates. The
-- public projection is recomputed on every read, so a record that stops being
-- true stops being published.

CREATE TABLE IF NOT EXISTS answers (
    id TEXT PRIMARY KEY,
    question TEXT NOT NULL,
    answer TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'General',
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'approved', 'archived')),
    owner_user_id TEXT REFERENCES users(id),
    -- Approval carries the same segregation of duties as a policy: the person
    -- who owns the wording is not the one who signs off on it.
    approved_by_user_id TEXT REFERENCES users(id),
    approved_at TEXT,
    review_cadence_months INTEGER NOT NULL DEFAULT 12,
    next_review_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_answers_status ON answers(status, category);

--  What backs the wording. An answer cannot be approved pointing at nothing,
--  for the same reason a control cannot be implemented pointing at nothing.
CREATE TABLE IF NOT EXISTS answer_sources (
    answer_id TEXT NOT NULL REFERENCES answers(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('policy', 'document', 'control')),
    ref_id TEXT NOT NULL,
    linked_at TEXT NOT NULL,
    PRIMARY KEY (answer_id, kind, ref_id)
);

CREATE TABLE IF NOT EXISTS questionnaires (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    requester TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'document'
        CHECK (kind IN ('spreadsheet', 'document', 'portal')),
    owner_user_id TEXT REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'in_progress', 'submitted')),
    note TEXT NOT NULL DEFAULT '',
    due_at TEXT,
    submitted_at TEXT,
    submitted_by_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_questionnaires_status ON questionnaires(status, due_at);

CREATE TABLE IF NOT EXISTS questionnaire_items (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    questionnaire_id TEXT NOT NULL REFERENCES questionnaires(id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 0,
    prompt TEXT NOT NULL,
    response TEXT NOT NULL DEFAULT '',
    --  Set when the response came from the library, so a reader can tell a
    --  reused vetted answer from freehand text.
    answer_id TEXT REFERENCES answers(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'unanswered'
        CHECK (status IN ('unanswered', 'drafted', 'approved')),
    drafted_by_user_id TEXT REFERENCES users(id),
    approved_by_user_id TEXT REFERENCES users(id),
    approved_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_items_questionnaire ON questionnaire_items(questionnaire_id, position);

--  One row. The Trust Center is a single public page per install.
CREATE TABLE IF NOT EXISTS trust_center (
    id TEXT PRIMARY KEY,
    headline TEXT NOT NULL DEFAULT '',
    intro TEXT NOT NULL DEFAULT '',
    contact_email TEXT NOT NULL DEFAULT '',
    accent TEXT NOT NULL DEFAULT '#1d4ed8',
    request_access_note TEXT NOT NULL DEFAULT '',
    --  Publishing is an act, not a flag. Revision increments each time.
    revision INTEGER NOT NULL DEFAULT 0,
    published_at TEXT,
    published_by_user_id TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

--  What is selected for the page. `ref_id` points at a record in another table
--  rather than copying its content, so the public view cannot drift from it.
CREATE TABLE IF NOT EXISTS trust_center_items (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('framework', 'document', 'answer', 'subprocessor')),
    ref_id TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    added_at TEXT NOT NULL,
    added_by_user_id TEXT REFERENCES users(id),
    UNIQUE (kind, ref_id)
);
