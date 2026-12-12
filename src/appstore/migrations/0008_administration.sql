-- Administration: organization profile.
--
-- A single row (id fixed to 1 by the CHECK) rather than a table, since there
-- is exactly one organization per deployment. User management and SSO
-- visibility (Administration's other two surfaces) need no new schema: roles
-- and auth columns already exist on `users` (0007_authentication.sql), and
-- SSO provider display reads directly from config.yaml.

CREATE TABLE IF NOT EXISTS org_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    company_name TEXT NOT NULL DEFAULT '',
    legal_entity TEXT NOT NULL DEFAULT '',
    primary_domain TEXT NOT NULL DEFAULT '',
    support_email TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT '',
    updated_at TEXT,
    updated_by_user_id TEXT REFERENCES users(id)
);
