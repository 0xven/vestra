-- Extends 0012_login_lookup_policy.sql's pattern to the two other tables
-- that must be looked up before the org is known: a password reset token
-- (redeem_password_reset) and an SSO login state (complete_sso_login).
-- Neither the token nor the state carry the org in the URL/callback, so the
-- initial lookup has to run with app.current_org unset, same as
-- login_with_password/resolve_session. Once the row is found, the joined
-- user's org_id is used for every subsequent scoped operation - see
-- src/appstore/auth.py.
--
-- Postgres ORs multiple PERMISSIVE policies together, so this only adds the
-- narrow pre-auth path those two functions use; it does not weaken
-- password_reset_tokens_tenant_isolation or sso_login_states_tenant_isolation.

CREATE POLICY password_reset_tokens_login_lookup ON password_reset_tokens
    FOR SELECT
    USING (current_setting('app.current_org', true) IS NULL);

-- sso_login_states holds PKCE/state for an in-flight sign-in that has not
-- resolved to a user yet, so - unlike every other tenant table - it
-- genuinely has no org at the moment it is created. 0011 gave it a NOT NULL
-- org_id by the same blanket rule applied to every other tenant table;
-- relaxed here since that is not correct for a pre-auth row. The row is
-- read once and deleted by complete_sso_login, so it never needs org-scoped
-- read access after creation.
ALTER TABLE sso_login_states ALTER COLUMN org_id DROP NOT NULL;

CREATE POLICY sso_login_states_pending_insert ON sso_login_states
    FOR INSERT
    WITH CHECK (current_setting('app.current_org', true) IS NULL AND org_id IS NULL);

CREATE POLICY sso_login_states_login_lookup ON sso_login_states
    FOR SELECT
    USING (current_setting('app.current_org', true) IS NULL);

CREATE POLICY sso_login_states_consume_lookup ON sso_login_states
    FOR DELETE
    USING (current_setting('app.current_org', true) IS NULL);
