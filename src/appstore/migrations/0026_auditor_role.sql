-- Phase 3 of the authorization work (KLR-080): a read-only auditor role.
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check
    CHECK (role IN ('admin', 'owner', 'approver', 'employee', 'auditor'));
