-- Per-org custom roles (KLR-080 phase 4). The five system roles stay defined
-- in code (src/appstore/permissions.py) and are never stored, so no org needs
-- seeding and a code change to a system role cannot drift from a stored copy.
-- Only custom roles live here, each with its permission keys.

CREATE TABLE roles (
    org_id UUID NOT NULL REFERENCES org(id),
    key TEXT NOT NULL CHECK (
        key ~ '^[a-z][a-z0-9_]{1,39}$'
        AND key NOT IN ('admin', 'approver', 'owner', 'employee', 'auditor')
    ),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT[] NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, key),
    UNIQUE (org_id, name)
);

ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;
CREATE POLICY roles_tenant_isolation ON roles
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON roles TO fides_app;

-- users.role used to be a CHECK over the system keys. It now accepts a system
-- key, or a custom key that exists for the same org. The application checks
-- first and explains; these triggers are the backstop.
ALTER TABLE users DROP CONSTRAINT users_role_check;

CREATE FUNCTION users_role_valid() RETURNS trigger AS $$
BEGIN
    IF NEW.role IN ('admin', 'approver', 'owner', 'employee', 'auditor') THEN
        RETURN NEW;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM roles WHERE org_id = NEW.org_id AND key = NEW.role) THEN
        RAISE EXCEPTION 'Unknown role %', NEW.role USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER users_role_valid
    BEFORE INSERT OR UPDATE OF role, org_id ON users
    FOR EACH ROW EXECUTE FUNCTION users_role_valid();

-- A role still held by anyone, active or not, cannot be deleted or re-keyed.
CREATE FUNCTION roles_in_use_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.key = OLD.key AND NEW.org_id = OLD.org_id THEN
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT 1 FROM users WHERE org_id = OLD.org_id AND role = OLD.key) THEN
        RAISE EXCEPTION 'Role % is still assigned', OLD.key USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER roles_in_use_guard
    BEFORE DELETE OR UPDATE OF key, org_id ON roles
    FOR EACH ROW EXECUTE FUNCTION roles_in_use_guard();
