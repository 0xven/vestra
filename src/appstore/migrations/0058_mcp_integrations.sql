-- Vestra Model Context Protocol (MCP) scoped per-org Bearer tokens.
--
-- Raw tokens (prefix `vst_mcp_`) are minted once and never stored; only their
-- short display prefix and lowercase hex SHA-256 digest are persisted.

CREATE TABLE mcp_tokens (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 120),
    token_prefix TEXT NOT NULL CHECK (length(token_prefix) BETWEEN 8 AND 24),
    token_sha256 TEXT NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    scope TEXT NOT NULL DEFAULT 'read_only' CHECK (scope IN ('read_only', 'compliance_ops')),
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT,
    created_by_user_id TEXT,
    created_by_name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_mcp_tokens_org_created
    ON mcp_tokens(org_id, created_at DESC);

ALTER TABLE mcp_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_tokens FORCE ROW LEVEL SECURITY;

CREATE POLICY mcp_tokens_tenant_isolation ON mcp_tokens
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

-- Additive PERMISSIVE policies for pre-auth Bearer token resolution and
-- last_used_at updates when app.current_org is unset.
CREATE POLICY mcp_tokens_public_lookup ON mcp_tokens
    AS PERMISSIVE
    FOR SELECT
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

CREATE POLICY mcp_tokens_public_update ON mcp_tokens
    AS PERMISSIVE
    FOR UPDATE
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL)
    WITH CHECK (NULLIF(current_setting('app.current_org', true), '') IS NULL);

-- Explicit privileges only (no DELETE, TRUNCATE, TRIGGER, or REFERENCES).
GRANT SELECT, INSERT, UPDATE ON mcp_tokens TO nullexpert_app;
