-- System description review hardening (C2).
--
-- editors_since_approval: every user who edited a section (directly, or by
-- changing the register behind it) since its last approval. Approval is refused
-- to any of them, so segregation of duties cannot be laundered by a second
-- person making a trivial edit after the first wrote the text. The application
-- clears it when a section is approved.
--
-- archived_at on significant changes: removing a change archives it, so the
-- record survives for the audit trail instead of being deleted.
--
-- Existing privileges on both tables already cover these columns (0037); no
-- new grant is needed.

ALTER TABLE system_description_sections
    ADD COLUMN IF NOT EXISTS editors_since_approval TEXT[] NOT NULL DEFAULT '{}';

UPDATE system_description_sections
    SET editors_since_approval = ARRAY[last_edited_by]
    WHERE status <> 'approved' AND last_edited_by IS NOT NULL AND cardinality(editors_since_approval) = 0;

ALTER TABLE soc2_system_changes ADD COLUMN IF NOT EXISTS archived_at TEXT;
