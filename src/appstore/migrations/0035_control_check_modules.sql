-- A control can be evidenced by several check modules.
--
-- `controls.check_module` named at most one module, so a control such as SOC 2
-- CC6.1 (MFA coverage and the organization two-factor setting) could not say
-- both. `check_modules` is the ordered list the catalog declares
-- (`catalogs/*.json`, `check_modules`); `check_module` stays as the first entry
-- (or NULL) so a reader that has not moved yet keeps working.
--
-- Both columns are copied from the catalog by `seed_compliance.sync_catalogs`.
-- Neither is evidence. Whether a module is registered and has a fresh passing
-- result is derived on read from `evidence_snapshots` (KLR-046), never stored here.
--
-- No GRANT is needed or made. The runtime role's existing table-level
-- privileges on `controls` cover a new column, and `tests/test_db_privileges.py`
-- still fails if anything grants ALL or TRUNCATE.

ALTER TABLE controls ADD COLUMN check_modules TEXT[] NOT NULL DEFAULT '{}';

-- The evidence lookups group by (control, module) within an org (the latest
-- snapshot per pair), which the older single-column indexes do not serve.
CREATE INDEX idx_evidence_org_control_module
    ON evidence_snapshots (org_id, control_id, check_module, id DESC);

-- Backfill from the single column. `controls` is FORCE ROW LEVEL SECURITY, so
-- the update runs once per org with that org as the tenant (the same GUC every
-- request sets) instead of relying on the migrating role bypassing the policy:
-- a table owner that is not a superuser would otherwise update zero rows and
-- say nothing. The setting is transaction-local and lapses with this migration.
DO $$
DECLARE
    tenant record;
BEGIN
    FOR tenant IN SELECT id FROM org LOOP
        PERFORM set_config('app.current_org', tenant.id::text, true);
        UPDATE controls
           SET check_modules = ARRAY[check_module]
         WHERE org_id = tenant.id AND check_module IS NOT NULL AND check_module <> '';
    END LOOP;
END
$$;
