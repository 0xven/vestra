-- src/appstore/migrations/0017_check_runs_lifecycle_update.sql
-- check_runs is a run's own lifecycle record (running -> completed /
-- completed_with_errors), not append-only evidence. Migration 0011 revoked
-- UPDATE on it along with evidence_snapshots (which genuinely must never
-- change once recorded); this restores the ability for a run to transition
-- its own status, while evidence_snapshots stays fully locked down.
GRANT UPDATE ON check_runs TO fides_app;
