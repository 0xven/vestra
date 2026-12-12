-- Login and session-resolution must look up a user/session before the org
-- is known (org_id=None in AppStore.read()/write() calls made only from
-- src/appstore/auth.py's login_with_password, resolve_session, and
-- revoke_session — never from client-supplied input). Postgres OR's
-- multiple PERMISSIVE policies together, so this does not weaken the
-- existing per-org tenant_isolation policy; it only opens exactly the path
-- those three functions already use exclusively when app.current_org is
-- deliberately left unset.
--
-- Verified against AppStore._connect() (src/appstore/store.py): every call
-- opens a brand-new psycopg connection, so there is never a prior
-- transaction in the same connection that could leave app.current_org set
-- to '' (empty string) rather than truly unset. current_setting(..., true)
-- on a fresh connection with no set_config call is NULL, not ''. The
-- IS NULL check alone is therefore sufficient; no dead '' branch is added.

CREATE POLICY users_login_lookup ON users
    FOR SELECT
    USING (current_setting('app.current_org', true) IS NULL);

CREATE POLICY sessions_login_lookup ON sessions
    FOR SELECT
    USING (current_setting('app.current_org', true) IS NULL);

CREATE POLICY sessions_revoke_lookup ON sessions
    FOR DELETE
    USING (current_setting('app.current_org', true) IS NULL);
