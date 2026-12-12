CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS org (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    plan_tier TEXT NOT NULL DEFAULT 'standard',
    created_at TEXT NOT NULL DEFAULT (to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

-- One row per (org, provider). client_secret_ref points at a server-side
-- secret store; the raw secret is never written to this table.
CREATE TABLE IF NOT EXISTS sso_config (
    org_id UUID NOT NULL REFERENCES org(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    authorize_endpoint TEXT NOT NULL,
    token_endpoint TEXT NOT NULL,
    userinfo_endpoint TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_ref TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    allow_signup INTEGER NOT NULL DEFAULT 0 CHECK (allow_signup IN (0, 1)),
    PRIMARY KEY (org_id, provider)
);
