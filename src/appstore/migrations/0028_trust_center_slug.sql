-- A public address for each org's Trust Center, served unauthenticated at
-- /api/v1/public/trust/{slug} (the page lives at /trust/{slug}). Nullable, so
-- no org is reachable by address until an admin chooses one. Unique across
-- every org, because the address alone decides whose page is served. The
-- format rule mirrors trust_center.validate_slug(), which explains a refusal
-- before this constraint would.
ALTER TABLE trust_center ADD COLUMN slug TEXT;
ALTER TABLE trust_center ADD CONSTRAINT trust_center_slug_unique UNIQUE (slug);
ALTER TABLE trust_center ADD CONSTRAINT trust_center_slug_format CHECK (
    slug IS NULL
    OR (length(slug) BETWEEN 3 AND 60 AND slug ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$')
);

-- Resolving an address to an org happens before any org is known, the same
-- tension 0012_login_lookup_policy.sql resolved for login. This follows that
-- pattern exactly: a second, additive PERMISSIVE SELECT policy, open only
-- while app.current_org is unset (NULL on a fresh AppStore connection, see
-- 0012), and further narrowed to rows that are published and have an
-- address. An unpublished page is therefore invisible to the lookup, so an
-- unknown address and an unpublished page take the same path and cannot be
-- told apart from outside. Postgres ORs PERMISSIVE policies, so
-- trust_center_tenant_isolation is unchanged once org context is set, and
-- FORCE ROW LEVEL SECURITY from 0011 stays in effect. The only caller is
-- trust_center.resolve_public_slug(), which selects org_id and nothing else;
-- the page itself is then read org-scoped through public_view().
CREATE POLICY trust_center_public_lookup ON trust_center
    FOR SELECT
    USING (
        current_setting('app.current_org', true) IS NULL
        AND published_at IS NOT NULL
        AND slug IS NOT NULL
    );
