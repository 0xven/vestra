-- The runtime role loses TRUNCATE, TRIGGER, and REFERENCES on every table.
--
-- 0011 and most later migrations run `GRANT ALL ... TO fides_app`, and ALL
-- includes TRUNCATE. TRUNCATE is not subject to row-level security and is not
-- covered by `REVOKE UPDATE, DELETE`, so the role that serves requests could
-- empty audit_events, check_runs, or evidence_snapshots for every org at once.
-- The application never truncates, creates triggers, or adds foreign keys at
-- runtime, so none of the three is needed. tests/test_db_privileges.py fails
-- if a later migration grants any of them again; grant
-- `SELECT, INSERT, UPDATE, DELETE` (minus what the table forbids) instead of ALL.

DO $$
DECLARE
    item record;
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        FOR item IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
            EXECUTE format('REVOKE TRUNCATE, TRIGGER, REFERENCES ON TABLE public.%I FROM fides_app', item.tablename);
        END LOOP;
    END IF;
END
$$;
