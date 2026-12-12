-- Security hardening: drop overly broad unauthenticated public UPDATE RLS policies.
--
-- All three updates already run (or now run, for `mcp_tokens`) under the
-- resolved tenant's RLS context (`org_id = <tenant>`), where the strict
-- tenant-isolation policy authorizes the write:
--   - `integration_webhooks`: updated in `integration_ops.ingest_webhook` with `org_id=target_org_id`
--   - `trust_share_tokens`: updated in `trust_access.download_shared_file` with `org_id=org_id`
--   - `mcp_tokens`: updated in `mcp_tokens.authenticate_token` with `org_id=org_id`
--
-- Public lookup SELECT policies remain in place so unauthenticated ingestion,
-- download, and Bearer auth can resolve the owning tenant before opening an
-- org-scoped transaction.

DROP POLICY IF EXISTS integration_webhooks_public_update ON integration_webhooks;
DROP POLICY IF EXISTS trust_share_tokens_public_update ON trust_share_tokens;
DROP POLICY IF EXISTS mcp_tokens_public_update ON mcp_tokens;
