## What changed

<!-- A short summary of the change and why. -->

## Checklist

- [ ] `./vestra verify` (or `scripts/nullexpert.sh verify`) passes locally, or relevant targeted tests pass
- [ ] New `/api/v1` routes are declared in `src/api/route_permissions.py`, and `tests/golden/route_access.json` is regenerated if access changed
- [ ] New migrations grant explicit privileges to `nullexpert_app`, never `ALL`, and enable `FORCE ROW LEVEL SECURITY` where org-scoped
- [ ] No credentials, tokens, or customer evidence in code, logs, fixtures, or docs
- [ ] No demo content presented as real audit evidence
- [ ] Product copy contains no em dashes
- [ ] If connectors, checks, or catalogs changed, `site/` truth tests (`npm --prefix site test`) pass
- [ ] *(Maintainers only)* `docs/ai/` updated and `scripts/check_ai_context.sh` passes
