-- Pool-safe Row-Level Security policies, session sliding-expiry UPDATE policy,
-- and tenant-leading indexes for hot compliance queries.
--
-- Why NULLIF(..., ''): once a Postgres backend has ever called
-- set_config('app.current_org', <uuid>, true), rolling back or running
-- DISCARD ALL resets the custom GUC to '' (empty string), not NULL. Under
-- connection pooling, a connection reused for a pre-auth lookup (org_id=None)
-- sees '' instead of NULL, which would make ''::uuid fail with
-- InvalidTextRepresentation and make `IS NULL` evaluate to false. Wrapping
-- current_setting('app.current_org', true) in NULLIF(..., '') treats '' and
-- NULL identically across every policy.

DO $$
DECLARE
    pol RECORD;
BEGIN
    FOR pol IN
        SELECT tablename, policyname
        FROM pg_policies
        WHERE schemaname = 'public'
          AND qual = '(org_id = (current_setting(''app.current_org''::text, true))::uuid)'
          AND with_check = '(org_id = (current_setting(''app.current_org''::text, true))::uuid)'
    LOOP
        EXECUTE format(
            'ALTER POLICY %I ON %I '
            'USING (org_id = NULLIF(current_setting(''app.current_org'', true), '''')::uuid) '
            'WITH CHECK (org_id = NULLIF(current_setting(''app.current_org'', true), '''')::uuid)',
            pol.policyname,
            pol.tablename
        );
    END LOOP;
END
$$;

ALTER POLICY org_self_only ON org
    USING (id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER POLICY users_login_lookup ON users
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER POLICY sessions_login_lookup ON sessions
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER POLICY sessions_revoke_lookup ON sessions
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER POLICY password_reset_tokens_login_lookup ON password_reset_tokens
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER POLICY sso_login_states_pending_insert ON sso_login_states
    WITH CHECK (NULLIF(current_setting('app.current_org', true), '') IS NULL AND org_id IS NULL);

ALTER POLICY sso_login_states_login_lookup ON sso_login_states
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER POLICY sso_login_states_consume_lookup ON sso_login_states
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER POLICY trust_center_public_lookup ON trust_center
    USING (
        NULLIF(current_setting('app.current_org', true), '') IS NULL
        AND published_at IS NOT NULL
        AND slug IS NOT NULL
    );

-- Fix silent sliding-expiry no-op under nullexpert_app: resolve_session() runs
-- UPDATE sessions SET last_seen_at = ..., expires_at = ... WHERE id = ... with
-- app.current_org unset. Without a FOR UPDATE policy matching sessions_login_lookup,
-- Postgres RLS silently filtered out all rows and never extended active sessions.
CREATE POLICY sessions_login_touch ON sessions
    FOR UPDATE
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL)
    WITH CHECK (NULLIF(current_setting('app.current_org', true), '') IS NULL);

-- Tenant-leading indexes for high-frequency scoped lookups.
CREATE INDEX IF NOT EXISTS idx_controls_org_framework
    ON controls(org_id, framework_id);

CREATE INDEX IF NOT EXISTS idx_control_documents_org_control
    ON control_documents(org_id, control_id);

CREATE INDEX IF NOT EXISTS idx_control_policies_org_control
    ON control_policies(org_id, control_id);

CREATE INDEX IF NOT EXISTS idx_evidence_snapshots_org_module_id
    ON evidence_snapshots(org_id, check_module, id DESC);

CREATE INDEX IF NOT EXISTS idx_documents_org_status
    ON documents(org_id, status);

CREATE INDEX IF NOT EXISTS idx_policies_org_status
    ON policies(org_id, status);

CREATE INDEX IF NOT EXISTS idx_information_requests_org_audit
    ON information_requests(org_id, audit_id);
