# India pack: handoff for the next agent

Status as of 2026-11-24, branch `feat/india-pack`. Decision record: KLR-133 in
`docs/ai/DECISIONS.md`.

This file is self-contained. Read `AGENTS.md` and
the `docs/ai/` startup files first; this file only covers the India pack.

## Truth boundary (do not weaken)

- Every legal deadline is data in `regulatory_clock_rules`, with `source_ref`
  and `verified_on`. All seeded rules ship with `verified_on` NULL, so the API
  returns `rule_verified: false` and the UI must show an "Unverified rule"
  badge. SEBI rows are `placeholder = 1` and the UI shows "Placeholder".
- Nothing in the product may say an org "is compliant" with DPDP, CERT-In, RBI
  or SEBI. These are operating records (clocks, filings, consent events,
  rights requests), not evidence of compliance.
- The rights request window is organization policy (default 30 days), not the
  legal maximum. The API labels it with `due_basis`; the UI must keep that
  wording visible.
- No em dashes in product copy. Product name Vestra.
- Raw data principal identifiers never leave the server or get stored. The
  frontend sends `subject_id` once on create; everything after uses the
  64-hex `principal_ref` (HMAC-SHA256 with a per-org key).

## What is done

| Part | Backend | Frontend | Tests |
|---|---|---|---|
| Regulator clocks (migration 0045) | `src/appstore/regulatory_clocks.py`, `src/api/features/regulatory_clocks.py`, 7 routes | Incident panel `components/RegulatorClocks.tsx`, page `pages/RegulatoryClocksPage.tsx` at `/regulatory-clocks`, `lib/regulatoryApi.ts`, fake `test/fakeRegulatory.ts` | `tests/test_regulatory_clocks.py` (45), `frontend/src/test/RegulatoryClocks.test.tsx` |
| DPDP operations (migration 0050) | `src/appstore/dpdp.py`, `src/api/features/dpdp.py`, 12 routes | `/privacy/rights`, `/privacy/notices`, `lib/privacyApi.ts` and preview handlers | `tests/test_dpdp.py` (31), `frontend/src/PrivacyOperations.test.tsx` |

Permissions: `regulatory:read|manage` and `privacy_rights:read|manage` in
`src/appstore/permissions.py`. Authors (admin and the roles that hold
incident write) get manage; the auditor gets read only. The frontend mirrors
are `frontend/src/test/rolePermissions.json` and `permissionCatalog.json`
(written with `json.dumps(obj, indent=1, ensure_ascii=False) + "\n"`).
Route goldens: `tests/golden/route_access.json` (regenerate with
`REGEN_ROUTE_ACCESS=1`).

## Console workflows and follow-up

- At `/privacy/rights`, filter by kind, status or overdue state, open a request, or update the organizational response window. Managers can create requests and apply server-provided transitions. Fulfillment needs a proof note and rejection needs a reason.
- At `/privacy/notices`, managers can publish immutable notice versions and record a grant or withdrawal against a version. Readers can inspect version text, hashes and authors, and look up consent history by principal reference. Raw identifiers are cleared from the form on submission. Append `?preview=1` for a session-local preview.
- The regulatory profile editor already exists on `/regulatory-clocks`. The significant fiduciary field records government notification. Its read-only and manage flows are covered in `frontend/src/RegulatoryClocks.test.tsx`.
- Owner and counsel follow-ups remain: verify source rules, review SEBI applicability and amendments, review RBI PSO size phase-in and the proposed retention rule. Record verification dates only after review.
- Review the sync and India pack PRs and choose the merge sequence.

### Source notes for counsel

The August 2024 original distinguishes CERT-In-listed incidents from other incidents. Annexure O, section B.1 also names additional recipients for brokers and depository participants. Review the classification, trigger and recipient for each seeded SEBI clock against the applicable amendments before marking a rule verified. [SEBI CSCRF, printed pp. 123 and 200](https://www.sebi.gov.in/sebi_data/attachdocs/aug-2024/1724326790365.pdf), [April 2025 clarification](https://www.sebi.gov.in/legal/circulars/apr-2025/clarifications-to-cybersecurity-and-cyber-resilience-framework-cscrf-for-sebi-regulated-entities-res-_93734.html), [August 2025 technical clarification](https://www.sebi.gov.in/legal/circulars/aug-2025/technical-clarifications-to-cybersecurity-and-cyber-resilience-framework-cscrf-for-sebi-regulated-entities-res-_96329.html).


## Regulator clocks API (implemented)

All JSON, timestamps ISO-8601 UTC strings.

- `GET /api/v1/regulatory-profile` (read) returns `{profile: {cert_in_applicable,
  is_data_fiduciary, is_significant_fiduciary, rbi_entity_type, sebi_entity_type,
  primary_data_region, updated_at}}`. No row gives defaults (CERT-In true,
  fiduciary true, significant false, RBI and SEBI null, region `ap-south-1`).
  `rbi_entity_type`: bank, nbfc, pso_large, pso_medium, pso_small, other_re.
  `sebi_entity_type`: mii, qualified_re, mid_size_re, small_size_re,
  self_certification_re.
- `PUT /api/v1/regulatory-profile` (manage), same shape.
- `GET /api/v1/regulatory-rules` (read) returns `{rules: [{code, framework_code,
  regulator, audience, trigger_basis, deadline_hours, applies_when,
  effective_from, source_ref, verified_on, rule_verified, placeholder, notes}]}`.
- `GET /api/v1/regulatory-clocks?state=running,file_now,overdue` (read) returns
  `{clocks: [{incident_id, incident_ref, incident_title, ...clock}]}`.
- `GET /api/v1/incidents/{id}/clocks` (read) returns `{incident_id, facts:
  {noticed_at, aware_at, detected_at, cert_in_category, personal_data_involved},
  clocks: [{rule_code, regulator, audience, trigger_basis, starts_at, due_at,
  deadline_hours, state, elapsed_fraction, rule_verified, placeholder,
  filings: [{id, kind, filed_at, reference, note, extended_due_at, recorded_by,
  created_at}]}]}`.
  `state` is one of running, file_now (80% elapsed), overdue, filed_on_time,
  filed_late, not_required, without_delay, waiting_for_trigger, not_in_force.
- `PUT /api/v1/incidents/{id}/regulatory-facts` (manage) body
  `{noticed_at?, aware_at?, cert_in_category?, personal_data_involved?}`.
  `noticed_at` cannot be before `detected_at`; `personal_data_involved`
  needs `aware_at`.
- `POST /api/v1/incidents/{id}/clocks/{rule_code}/filings` (manage) body
  `{kind: filed|extension|not_required, filed_at?, reference?, note?,
  extended_due_at?}`. Append-only; the latest extension moves `due_at`.

CERT-In category codes (Annexure I): targeted_scanning,
critical_system_compromise, unauthorised_access, website_defacement,
malicious_code, server_attack, phishing_spoofing, dos_ddos,
critical_infrastructure_attack, application_attack, data_breach, data_leak,
iot_attack, payment_system_attack, malicious_mobile_app, fake_mobile_app,
social_media_account_access, cloud_attack, emerging_tech_attack, other_listed.

Seeded rules (research grade, all unverified):

| Code | Regulator | Starts at | Deadline | In force | Placeholder |
|---|---|---|---|---|---|
| cert_in_6h | CERT-In | noticed_at | 6h | 2022-06-27 | no |
| dpdp_notify_dp | Data Principal | aware_at | without delay | 2027-05-13 | no |
| dpdp_notify_board | DPB | aware_at | without delay | 2027-05-13 | no |
| dpdp_report_72h | DPB | aware_at | 72h | 2027-05-13 | no |
| rbi_incident | RBI (DAKSH) | detected_at | 6h | 2026-07-31 | no |
| sebi_incident | SEBI (email) | noticed_at | 6h | 2025-01-01 | yes |
| sebi_portal_24h | SEBI (portal) | noticed_at | 24h | 2025-01-01 | yes |

Sources are in each row's `source_ref`.

## DPDP operations API

Errors use the standard error envelope (validation errors carry
`detail.field`; illegal status moves return 409 with `detail.allowed_next`).

- `GET /api/v1/privacy/notices` (read) returns `{notices: [notice]}`.
  `notice` = `{id, title, description, created_by, created_by_name, created_at,
  version_count, latest_version: version|null}`.
- `POST /api/v1/privacy/notices` (manage) body `{title, description?}` returns
  201 `{notice}`.
- `GET /api/v1/privacy/notices/{id}` (read) returns `{notice}` with
  `notice.versions: [version]` including the frozen body.
  `version` = `{id, notice_id, version, language_code, body_sha256, created_by,
  created_by_name, created_at, body?}`.
- `POST /api/v1/privacy/notices/{id}/versions` (manage) body
  `{language_code, body}` (language like `en`, `hi`, `en-IN`; body up to
  100000 chars) returns 201 `{version}`. Frozen once written.
- `POST /api/v1/privacy/consent-events` (manage) body `{notice_id,
  notice_version, subject_id, kind: granted|withdrawn, purpose,
  consent_manager_id?}` returns 201 `{event, consent}`.
  `event` = `{id, notice_id, notice_version, principal_ref, kind, purpose,
  consent_manager_id, recorded_at}`.
- `GET /api/v1/privacy/consent/{principal_ref}` (read) returns `{consent:
  {principal_ref, notices: [{notice_id, notice_title, state, since,
  notice_version, purpose, consent_manager_id}], history: [event]}}`.
- `GET /api/v1/privacy/settings` (read) returns `{settings:
  {rights_response_days, basis, updated_at}}`; `PUT` (manage) body
  `{rights_response_days: 1..365}`.
- `GET /api/v1/privacy/rights-requests?status=a,b&kind=&overdue=true|false`
  (read) returns `{requests: [request], summary: {open, overdue}}`.
- `POST /api/v1/privacy/rights-requests` (manage) body `{kind, subject_id,
  summary?, received_at?}` returns 201 `{request}`. Kinds: access,
  correction, erasure, grievance, nomination.
- `GET /api/v1/privacy/rights-requests/{id}` (read) returns `{request}`.
- `PATCH /api/v1/privacy/rights-requests/{id}` (manage) body any of
  `{status, proof_note, rejection_reason, owner_user_id, summary}`.
  Flow: received to verifying or rejected; verifying to in_progress or
  rejected; in_progress to fulfilled or rejected. Fulfilled needs
  `proof_note`, rejected needs `rejection_reason`. Closed requests return 409.
  `owner_user_id` must be an active user in the org, or null to clear.

`request` = `{id, reference, kind, status, principal_ref, summary,
received_at, due_at, due_basis, is_overdue, days_until_due, closed_late,
owner_user_id, owner_name, verifying_at, in_progress_at, closed_at,
proof_note, rejection_reason, allowed_next, created_by, created_at,
updated_at}`.

## Running it locally

- Backend tests need Postgres; see `RUNBOOK.md`. Targeted:
  `.venv/bin/python -m unittest tests.test_regulatory_clocks tests.test_dpdp`.
- Frontend: `cd frontend && npm run typecheck && npm test`.
- UI without a backend: run the dev server and open any page with
  `?preview=1` to use the fakes.
- For full verification use a dedicated test database. The CLI tests expect a password-bearing DSN for the test owner named `nullexpert`, and password authentication for their probe role.
