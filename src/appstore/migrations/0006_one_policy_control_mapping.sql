-- Phase 6: one table for the policy to control relationship.
--
-- Two tables held the same relationship. `policy_control_mappings` was written by
-- the policy lifecycle, keyed by control code, with no foreign key and nothing
-- reading it except the policy detail panel. `control_policies` was written by the
-- control register, keyed by the internal control id, and it is the only one that
-- control readiness, the implemented gate, and framework readiness ever read. A
-- policy mapped from the policy page therefore never counted as proof for the
-- control it named, and there was no way to unmap one. See KLR-045.
--
-- This migration carries every legacy row that names a control in this workspace
-- into `control_policies`, records in the append-only audit trail every row it
-- could not carry and why, and then drops the legacy table so the divergence
-- cannot come back.

CREATE INDEX IF NOT EXISTS idx_control_policies_policy ON control_policies(policy_id);

--  A legacy row resolves when its text is a control id, or when exactly one
--  control uses it as a code. Codes are unique inside a framework and not across
--  them, so an ambiguous code is not guessed at.
INSERT INTO control_policies (control_id, policy_id, linked_at)
SELECT c.id, m.policy_id, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
FROM policy_control_mappings m
JOIN policies p ON p.id = m.policy_id
JOIN controls c
  ON c.id = m.control_id
  OR (c.code = m.control_id
      AND (SELECT COUNT(*) FROM controls x WHERE x.code = m.control_id) = 1)
ON CONFLICT (control_id, policy_id) DO NOTHING;

--  Anything still unmapped after that is a reference this workspace cannot
--  resolve. Dropping it silently would lose the fact that someone once claimed
--  the mapping, so each one is written to the audit trail with its reason.
INSERT INTO audit_events (at, actor_user_id, actor_name, action, entity_type, entity_id, summary, detail)
SELECT
    to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    NULL,
    'System',
    'policy.mapping.not_migrated',
    'policy',
    substr(m.policy_id, 1, 120),
    'Mapping to control ''' || substr(m.control_id, 1, 60) || ''' was not carried into the unified table: ' ||
    CASE
        WHEN NOT EXISTS (SELECT 1 FROM policies p WHERE p.id = m.policy_id)
            THEN 'the policy no longer exists'
        WHEN (SELECT COUNT(*) FROM controls x WHERE x.code = m.control_id) > 1
            THEN 'more than one framework uses that control code, so the intended control is ambiguous'
        ELSE 'no control in this workspace matches it'
    END,
    '{"control_ref": "' || replace(replace(substr(m.control_id, 1, 60), '\', ''), '"', '') ||
    '", "migration": "0006_one_policy_control_mapping.sql"}'
FROM policy_control_mappings m
WHERE NOT EXISTS (
    SELECT 1 FROM control_policies cp
    WHERE cp.policy_id = m.policy_id
      AND cp.control_id IN (
          SELECT c.id FROM controls c WHERE c.id = m.control_id OR c.code = m.control_id
      )
);

DROP TABLE policy_control_mappings;
