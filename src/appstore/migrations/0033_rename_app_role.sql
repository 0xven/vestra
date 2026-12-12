-- The request-serving role is renamed fides_app -> nullexpert_app (KLR-093).
--
-- Roles are cluster-wide but privileges are per database, so this TRANSFERS
-- the role's privileges instead of renaming it. ALTER ROLE ... RENAME would
-- break every other database in the cluster that still connects as fides_app,
-- and a fresh database in a cluster where an earlier database already ran this
-- migration recreates fides_app through 0011 (0011-0032 name it in their
-- GRANT and REVOKE statements and are never edited; schema_migrations records
-- them by filename).
--
-- The transfer reads what fides_app holds in THIS database from the catalogs
-- (aclexplode over the ACL columns), grants exactly that to nullexpert_app,
-- then revokes it all from fides_app. Nothing is assumed about which grants
-- 0011-0032 made, so the append-only audit_events/evidence_snapshots, the
-- check_runs lifecycle UPDATE (0017), the document_files/vendor_files UPDATE
-- revokes (0030/0031) with the column-level vendor_files(valid_until) grant,
-- and the TRUNCATE/TRIGGER/REFERENCES revoke (0032) all carry over unchanged.
-- Row-level security policies name no role, so they need no change.
--
-- fides_app is dropped when no other database or object still depends on it;
-- otherwise it stays, holding no privilege here, until the last database that
-- uses it has run this migration. Safe to run twice and when fides_app does
-- not exist.

DO $$
DECLARE
    old_role oid;
    item record;
    grant_option text;
BEGIN
    -- 1. The new role. Dev-only password; production provisions
    -- nullexpert_app's credential out of band (ALTER ROLE ... PASSWORD) and
    -- never relies on this one.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nullexpert_app') THEN
        CREATE ROLE nullexpert_app LOGIN PASSWORD 'nullexpert_app_dev_password';
    END IF;

    SELECT oid INTO old_role FROM pg_roles WHERE rolname = 'fides_app';
    IF old_role IS NULL THEN
        RETURN;
    END IF;

    -- 2a. Grant nullexpert_app everything fides_app holds in this database.

    -- The database itself (CONNECT is normally inherited from PUBLIC).
    FOR item IN
        SELECT a.privilege_type, a.is_grantable
        FROM pg_database d, aclexplode(d.datacl) a
        WHERE d.datname = current_database() AND a.grantee = old_role
    LOOP
        grant_option := CASE WHEN item.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
        EXECUTE format('GRANT %s ON DATABASE %I TO nullexpert_app%s',
                       item.privilege_type, current_database(), grant_option);
    END LOOP;

    -- The public schema.
    FOR item IN
        SELECT a.privilege_type, a.is_grantable
        FROM pg_namespace n, aclexplode(n.nspacl) a
        WHERE n.nspname = 'public' AND a.grantee = old_role
    LOOP
        grant_option := CASE WHEN item.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
        EXECUTE format('GRANT %s ON SCHEMA public TO nullexpert_app%s', item.privilege_type, grant_option);
    END LOOP;

    -- Tables, views, materialized views, partitioned and foreign tables, and
    -- sequences in public.
    FOR item IN
        SELECT c.relname, c.relkind, a.privilege_type, a.is_grantable
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public',
        aclexplode(c.relacl) a
        WHERE a.grantee = old_role AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    LOOP
        grant_option := CASE WHEN item.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
        EXECUTE format('GRANT %s ON %s public.%I TO nullexpert_app%s',
                       item.privilege_type,
                       CASE WHEN item.relkind = 'S' THEN 'SEQUENCE' ELSE 'TABLE' END,
                       item.relname, grant_option);
    END LOOP;

    -- Column-level privileges, e.g. UPDATE (valid_until) on vendor_files (0031).
    FOR item IN
        SELECT c.relname, t.attname, a.privilege_type, a.is_grantable
        FROM pg_attribute t
        JOIN pg_class c ON c.oid = t.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public',
        aclexplode(t.attacl) a
        WHERE a.grantee = old_role AND t.attnum > 0 AND NOT t.attisdropped
    LOOP
        grant_option := CASE WHEN item.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
        EXECUTE format('GRANT %s (%I) ON TABLE public.%I TO nullexpert_app%s',
                       item.privilege_type, item.attname, item.relname, grant_option);
    END LOOP;

    -- Functions, procedures, and aggregates in public (none today).
    FOR item IN
        SELECT p.oid::regprocedure AS routine, a.privilege_type, a.is_grantable
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace AND n.nspname = 'public',
        aclexplode(p.proacl) a
        WHERE a.grantee = old_role
    LOOP
        grant_option := CASE WHEN item.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END;
        EXECUTE format('GRANT %s ON ROUTINE %s TO nullexpert_app%s',
                       item.privilege_type, item.routine, grant_option);
    END LOOP;

    -- 2b. Take it all away from fides_app in this database. The table-level
    -- REVOKE also clears the matching column grants; the explicit column loop
    -- covers column grants that have no table-level counterpart.
    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM fides_app;
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM fides_app;
    REVOKE ALL ON ALL ROUTINES IN SCHEMA public FROM fides_app;

    FOR item IN
        SELECT c.relname, t.attname, a.privilege_type
        FROM pg_attribute t
        JOIN pg_class c ON c.oid = t.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public',
        aclexplode(t.attacl) a
        WHERE a.grantee = old_role AND t.attnum > 0 AND NOT t.attisdropped
    LOOP
        EXECUTE format('REVOKE %s (%I) ON TABLE public.%I FROM fides_app',
                       item.privilege_type, item.attname, item.relname);
    END LOOP;

    REVOKE ALL ON SCHEMA public FROM fides_app;
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM fides_app', current_database());

    -- 3. Drop the old role once nothing references it. Other databases in the
    -- cluster may still hold privileges for it (pg_shdepend is cluster-wide);
    -- the last one to run this migration drops it. A migrating user without
    -- CREATEROLE cannot drop it either, which is harmless.
    BEGIN
        DROP ROLE fides_app;
    EXCEPTION
        WHEN dependent_objects_still_exist OR insufficient_privilege THEN
            NULL;
    END;
END
$$;
