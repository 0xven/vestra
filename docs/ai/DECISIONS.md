# NullExpert durable decisions

New decisions append to this file. If a decision changes, add a superseding
record instead of silently rewriting history.

## KLR-001: Product name

- Date: 2026-08-20
- Status: Superseded by KLR-061 on 2026-08-29
- Decision: The product name is Kelra. Do not use Northstar.
- Reason: The user requested a short original name and explicitly rejected the
  earlier name.

## KLR-002: Original implementation boundary

- Date: 2026-08-20
- Status: Accepted
- Decision: Reference products and videos inform UX research only. Fides must
  use original code and licensed assets.
- Reason: Avoid proprietary source, asset, trademark, and font copying while
  preserving the requested product quality.

## KLR-003: Typography

- Date: 2026-08-20
- Status: Accepted
- Decision: Use self-hosted Inter Variable for UI and Bricolage Grotesque
  Variable for display text.
- Reason: This matches the preferred reference pairing with open-source font
  licenses. Full OFL texts ship in `frontend/public/licenses`.

## KLR-004: Operational visual language

- Date: 2026-08-20
- Status: Accepted
- Decision: Use a near-white dense console, purple product actions, restrained
  semantic colors, and Evidence Pulse as the primary recurring visual motif.
- Reason: It makes monitoring state legible without generic gradient-heavy
  dashboard styling.

## KLR-005: Honest automation boundary

- Date: 2026-08-20
- Status: Accepted
- Decision: A test is live only when its check module is implemented,
  registered, persisted, and tested. Currently that applies only to
  `entra_mfa_coverage`.
- Reason: Compliance products must not imply monitoring or evidence that does
  not exist.

## KLR-006: Validated frontend API boundary

- Date: 2026-08-20
- Status: Accepted
- Decision: Frontend API data flows through `complianceApi.ts` with Zod
  validation, unknown-field stripping, path omission, and secret redaction.
- Reason: Prevent unsafe or malformed backend data from silently becoming UI
  state.

## KLR-007: Local service topology

- Date: 2026-08-20
- Status: Accepted
- Decision: Vite uses `127.0.0.1:5173`, the Python API uses
  `127.0.0.1:5001`, and Vite proxies `/api` during development. Python serves
  the built SPA for production-style local use.
- Reason: Keep development fast while retaining a dependency-light one-server
  distribution path.

## KLR-008: Product copy punctuation

- Date: 2026-08-20
- Status: Accepted
- Decision: Product copy must not contain em dashes.
- Reason: Explicit user preference.

## KLR-009: Shared cross-agent memory

- Date: 2026-08-20
- Status: Accepted
- Decision: `AGENTS.md` is the canonical agent instruction file, `CLAUDE.md`
  loads it for Claude Code, and `docs/ai` stores bounded shared project context.
  `LAST_SESSION.md` is overwritten before every final response.
- Reason: The user wants Codex and Claude Code to share accurate project context
  and leave a handoff after each task without storing full conversations.

## KLR-010: Single local operations script

- Date: 2026-08-20
- Status: Accepted
- Decision: `scripts/fides.sh` is the supported way to run the local stack. It
  covers start, stop, restart, pause, resume, status, logs, install, build,
  seed, verify, and doctor. Each service launches in its own process group so
  signals reach child processes. State lives in `.run/`.
- Reason: The user asked for one script that can start, stop, restart, and pause
  the whole application. Job-control process groups are required because
  signalling only the parent leaves Vite worker processes running.

## KLR-011: Shared component library before new surfaces

- Date: 2026-08-20
- Status: Accepted
- Decision: Shared data, filter, menu, and feedback primitives live in
  `frontend/src/components/ui.tsx`. New surfaces compose `DataTable`,
  `Pagination`, `MultiSelectFilter`, `Menu`, `SegmentedControl`, `KpiTile`,
  `EventTimeline`, `Stepper`, `Skeleton`, `Tooltip`, `AvatarGroup`, and the
  toast provider instead of hand rolling markup.
- Reason: Per-page markup was diverging. A shared library keeps sorting,
  selection, pagination, empty states, and keyboard behavior consistent, and it
  is additive so existing pages and tests keep working.

## KLR-012: Every sidebar link resolves to a real route

- Date: 2026-08-20
- Status: Accepted
- Decision: `/roadmap`, `/reports`, `/my-tasks`, `/access-requests`,
  `/monitoring`, `/ai-inventory`, and `/vulnerabilities` are real routes. The
  `/overview?view=...` placeholders are removed. Top bar help, notification,
  settings, and account controls open working menus.
- Reason: The project rule requires every visible control to work, navigate, or
  be explicitly disabled. Placeholder query links rendered the wrong page.

## KLR-013: Monitoring separates verified from demo activity

- Date: 2026-08-20
- Status: Accepted
- Decision: The Monitoring surface renders a verified panel sourced from
  `GET /api/dashboard` recent runs and evidence snapshots, and a separate event
  stream explicitly labeled as local demo state.
- Reason: A single blended feed would imply monitoring coverage that does not
  exist. This keeps the truth boundary visible in the product itself.

## KLR-014: Reference research uses public sources only

- Date: 2026-08-20
- Status: Accepted
- Decision: Product research uses publicly reachable documentation. Credentialed
  third-party learning platforms are not logged into or scraped, and their course
  content is not copied into Fides.
- Reason: KLR-002 already limits reference products to UX research. Using shared
  credentials to extract gated third-party training content is outside that
  boundary regardless of the requested feature scope.

## KLR-015: New visual direction, superseding KLR-004

- Date: 2026-08-20
- Status: Accepted
- Supersedes: KLR-004
- Decision: The design system is token driven. `styles.css` defines
  `--text-2xs` through `--text-6xl`, `--space-*`, `--radius-*`, and
  `--control-sm|md|lg`, and every rule resolves its font size to a token. Base
  body text is 15px and the smallest text in the product is 11px. The palette is
  cool slate neutrals with a blue accent (`--accent: #1d4ed8`) rather than the
  earlier warm grey and purple. The sidebar is white and the content canvas is
  tinted so cards layer against it.
- Reason: The user reported the interface was too small to read, and the audit
  confirmed it: body text was 12px with 71 declarations at 9px and 16 at 8px. The
  user also asked for a look distinct from Vanta, which the purple accent
  resembled. `--purple*` survives as an alias so older rules keep working.

## KLR-016: Policy builder writes original prose

- Date: 2026-08-20
- Status: Accepted
- Decision: `frontend/src/policyTemplates.ts` holds original Fides policy prose
  with a typed variable map. Substitution covers company name, legal entity,
  accountable owner and title, effective date, review cadence, jurisdiction, and
  security contact. An unfilled variable renders as a visible labelled gap in the
  UI and as `[Label not set]` in exported text, never as raw template syntax.
- Reason: The reference products informed the section structure only. Their
  policy text is proprietary product content, so KLR-002 applies. A single
  company-name variable is also insufficient for a policy that has to name an
  approver, an effective date, and a governing jurisdiction.

## KLR-017: Provider integration framework

- Date: 2026-08-20
- Status: Accepted
- Decision: `src/integrations` holds the provider contract, HTTPS-only read-only
  JSON transport with bounded retries and redaction, three auth strategies, and a
  registry that maps each registered check module to its provider. Credentials
  resolve from environment variables named in configuration and are never stored
  in config files, evidence, logs, or API responses. A provider that cannot be
  built produces visible `check_failed` evidence rather than a crashed run or an
  apparent pass. `GET /api/integrations` exposes declared providers with no
  credential values.
- Reason: The previous runner passed a single Microsoft Graph client to every
  check. Adding connectors required generalizing that. KLR-005 also means an
  untested API client is not an integration, so the framework ships with two
  connectors that have deterministic demo clients and real tests.

## KLR-018: TheCreditPros repositories were not readable

- Date: 2026-08-20
- Status: Accepted
- Decision: Integration scope is anchored to the connector catalog this product
  already declares, not to the applications in the TheCreditPros GitHub
  organization.
- Reason: The organization exists but the authenticated account
  (`venkatesh-bits`) is not a member. `gh api user/orgs`,
  `gh api /orgs/TheCreditPros/members`, and `gh repo list TheCreditPros` all
  returned empty, and no local clone of any org repository exists. Revisit once
  the account has member access.

## KLR-019: Application records live in a second database

- Date: 2026-08-20
- Status: Accepted
- Decision: Application data lives in `data/fides_app.db`, managed by
  `src/appstore` with versioned migrations in `src/appstore/migrations`. The
  evidence database `data/pci_mvp.db` and its immutability triggers are untouched.
  The two stores never share a connection.
- Reason: Evidence must stay append-only, and application records must mutate.
  Relaxing the evidence schema to support editing would destroy the only
  guarantee in this repository that is genuinely trustworthy. A second database
  costs one extra connection and preserves both properties.

## KLR-020: Every mutation is audited by construction

- Date: 2026-08-20
- Status: Accepted
- Decision: All writes go through `AppStore.write()`, which opens one
  transaction covering both the change and an `audit_events` row. `audit_events`
  is append-only, enforced by triggers. A refused transition rolls back and
  leaves no audit event.
- Reason: An audit trail added later is always incomplete. Because the helper
  that commits is also the helper that records, a caller cannot mutate without
  producing attribution. A consequence worth knowing: a user referenced by audit
  history can be deactivated but never deleted.

## KLR-021: Asserted identity, no authentication yet

- Date: 2026-08-20
- Status: Accepted
- Decision: A `users` table carries roles (`admin`, `owner`, `approver`,
  `employee`). The acting user travels in an `X-Fides-Actor` header and is chosen
  with the "Acting as" control in the top bar. There are no passwords or sessions,
  and the API labels this state openly in `GET /api/v1/session`.
- Reason: Publish needs a named approver, assignment needs an assignee, and the
  audit trail needs an actor. Without an identity concept those are impossible,
  which is what made the previous Policies surface non-functional. Real
  authentication, tenancy, and authorization remain required before production.

## KLR-022: Policy lifecycle is enforced server side

- Date: 2026-08-20
- Status: Accepted
- Decision: The state machine
  `draft -> in_review -> approved -> published -> needs_review -> archived`
  lives in `src/appstore/policies.py`. Editing appends a revision instead of
  overwriting. Approval requires the approver role and a different person from
  the revision author. Only an unpublished draft may be hard deleted; anything
  else must be archived. Each policy response carries a `can` object explaining
  why each action is or is not available.
- Reason: Rules enforced only in the UI are not rules. Returning the reason with
  the record lets the interface disable a control and say why, which is what the
  project rule about visible controls actually requires.

## KLR-023: Sample data is flagged and removable

- Date: 2026-08-20
- Status: Accepted
- Decision: Seeded records carry `origin='sample'`, are badged in the UI, and can
  be removed with `scripts/fides.sh samples purge`. Sample users still referenced
  by surviving records are deactivated rather than deleted.
- Reason: A populated app is far easier to evaluate, but a sample record that is
  indistinguishable from a real one violates the truth boundary. Flagging gives
  both.

## KLR-024: Framework readiness is derived, never stored

- Date: 2026-08-20
- Status: Accepted
- Decision: `framework_summary()` computes readiness from control state on every
  read. No readiness percentage is persisted. Controls excluded as not applicable
  leave the denominator rather than counting as satisfied.
- Reason: A stored readiness number drifts from the controls it claims to
  summarize, and the drift always favors looking compliant. Computing it costs
  one extra query and cannot lie.

## KLR-025: A control is only ready when something proves it

- Date: 2026-08-20
- Status: Accepted
- Decision: Marking a control implemented requires at least one linked document,
  a linked policy, or a registered check module. Removing the last proof from an
  implemented control demotes it to in progress automatically. Excluding a control
  requires a written exception note.
- Reason: A control register that lets you tick "implemented" while pointing at
  nothing is the most common way these tools mislead their owners. The demotion
  on unlink matters as much as the gate on the way in.

## KLR-026: Monitoring state distinguishes declared from registered

- Date: 2026-08-20
- Status: Accepted
- Decision: A control whose catalog entry names a check module that is not
  registered on the server reports `declared_only`, not "monitored". Registered
  modules with no evidence yet report `awaiting_first_run`. Only real evidence
  produces `passing`, `failing`, `check_failed`, or `stale`. The evidence view is
  composed in the API layer, so `src/appstore` never imports the evidence store.
- Reason: The catalog declares far more automation than exists. Collapsing
  declared and registered into one "automated" badge would reintroduce exactly
  the overstatement the truth boundary exists to prevent.

## KLR-027: Compliance core replaces the prototype page

- Date: 2026-08-20
- Status: Accepted
- Supersedes: the prototype implementation inside `CompliancePage.tsx`
- Decision: Frameworks, Controls, Documents, and Audits are now separate
  API-backed pages. `CompliancePage.tsx` held all five surfaces in 38 `useState`
  hooks with no persistence and has been removed. Controls are seeded from
  `controls_catalog.json`, which already declares automation intent and check
  modules, rather than from frontend demo data.
- Reason: One source of truth for controls, and no dead prototype left behind to
  be mistaken for the real surface.

## KLR-028: Personnel extend users rather than forming a second table

- Date: 2026-08-20
- Status: Accepted
- Decision: Personnel attributes (employment type and status, department, manager,
  start and end dates, background check) are columns on `users`. `active` stays
  the authoritative flag for "may be assigned work", because the policy publish
  fan-out and owner validation already read it; `employment_status` carries the
  lifecycle, and offboarding sets both.
- Reason: A separate personnel table means two identities for one human, and every
  existing reference (policy assignments, control owners, audit decisions, audit
  events) already points at `users`. Two identities would need syncing, and the
  sync would drift.

## KLR-029: Lifecycle transitions are gated by their own checklists

- Date: 2026-08-20
- Status: Accepted
- Decision: Onboarding and offboarding generate task sets. Activation requires
  every onboarding task resolved. Completing offboarding requires every
  offboarding task resolved **and** that the person owns no control, policy,
  document, or framework. Cancelling offboarding removes the generated tasks that
  were never actioned and keeps resolved ones as history.
- Reason: A checklist that does not gate anything is decoration. The ownership
  check is the one that matters most: offboarding someone who still owns controls
  is exactly how a control register acquires orphaned owners.

## KLR-030: Waiving is an approver decision with a written reason

- Date: 2026-08-20
- Status: Accepted
- Decision: A security task can be completed by anyone it is assigned to, but
  waived only by an approver or admin, and only with a reason recorded against
  their name.
- Reason: Completing means the work happened. Waiving means it did not and someone
  accepted the risk. Those are different acts and need different authority.

## KLR-031: Access grants are scoped and time limited

- Date: 2026-08-20
- Status: Accepted
- Decision: Approving an access request sets an expiry, clamped to 365 days.
  Expiry is derived from the date, so an approved grant past its date reports
  expired whatever the stored status says. Denials require a reason. Free mail
  domains are flagged on the record so a reviewer sees the risk rather than having
  to notice it.
- Reason: An access grant with no expiry is the one nobody ever revokes.

## KLR-032: Purge derives its foreign key references from the schema

- Date: 2026-08-20
- Status: Accepted
- Decision: `purge_samples` finds every foreign key pointing at `users` through
  `PRAGMA foreign_key_list` rather than enumerating tables by hand.
- Reason: The hand-written list broke in two consecutive phases as new tables
  referenced users. Deriving it means adding a table cannot break the purge.


## KLR-033: Severity implies the remediation window, so the window is not stored

- Date: 2026-08-21
- Status: Accepted
- Decision: Vulnerability SLA windows live in `SLA_DAYS` and are applied on read.
  Changing a finding's severity moves its due date immediately. Risk scores are
  likelihood times impact, also computed on read. Neither is persisted.
- Reason: Same argument as KLR-024. A stored window drifts from the severity that
  justified it, and the drift always favours looking compliant. Recorded here
  after the fact: phase 4 shipped in a session that did not write its decisions.

## KLR-034: Skipping remediation is an approver decision with a written reason

- Date: 2026-08-21
- Status: Accepted
- Decision: Deferring a vulnerability or dismissing it as a false positive both
  require an approver or admin and a written reason, recorded against their name.
  Resolving requires the remediation to be described first, and verifying is a
  separate act from resolving.
- Reason: Resolving means the fix shipped. Deferring means it did not and someone
  accepted the risk. Those need different authority, and the separate verify step
  is what stops "resolved" from meaning "we think we fixed it".

## KLR-035: A vendor cannot go live on trust alone

- Date: 2026-08-21
- Status: Accepted
- Decision: Critical and high criticality vendors need a completed assessment
  before activation, an assessment cannot complete without a current assurance
  document to point at, and termination is blocked while findings are open.
- Reason: An expired document is not assurance, and a terminated vendor with an
  open finding keeps that finding forever.

## KLR-036: A library answer is only approved when something backs it

- Date: 2026-08-22
- Status: Accepted
- Decision: Approving an answer in the answer library requires at least one linked
  policy, document, or control, and an approver who does not own the answer.
  Editing the wording of an approved answer, or removing its last source, demotes
  it to draft and clears the approval.
- Reason: The same rule as KLR-025, one layer out. Approval belongs to the text
  that was read and the evidence it rested on, not to the row. Without the
  demotion, an approved answer can be quietly rewritten into something nobody
  signed off, and that wording goes to customers.

## KLR-037: Questionnaire progress counts approved answers only

- Date: 2026-08-22
- Status: Accepted
- Decision: Progress is computed from item state on every read, never stored. A
  questionnaire cannot be submitted until every answer is approved, and only an
  approver or admin submits. Answering a question again withdraws its approval.
- Reason: A percentage that counts drafted answers reports work that nobody has
  checked, and this is the number an account team quotes to a customer. Gating
  submission on the same states the percentage counts makes the two agree by
  construction.

## KLR-038: Answer suggestion is term overlap and says so

- Date: 2026-08-22
- Status: Accepted
- Decision: Library matches are ranked by stemmed term overlap between the asked
  question and approved library questions, using a Dice coefficient with a noise
  floor. The score and the words that matched are both returned and shown, no
  suggestion is auto-filled, and the interface states that this is term overlap
  and not a language model.
- Reason: The prototype carried an "AI suggested" badge with nothing behind it.
  Real retrieval that admits its own method is more useful than a claim the
  product cannot support, and showing the matched words lets a reader judge a
  suggestion instead of trusting it.

## KLR-039: The Trust Center publishes references, and withholds what stops holding up

- Date: 2026-08-22
- Status: Accepted
- Decision: A published item stores a reference to a record, never a copy. The
  public projection re-reads every referenced record on each request and withholds
  any item the record no longer supports: an archived or expired document, a
  library answer that lost its approval, a terminated subprocessor. The operator
  view shows the withheld item and the reason. Selection refuses up front whatever
  the projection would withhold. Framework readiness on the public page is the
  same derived number the internal register reports.
- Reason: This is the one surface where a stale record becomes a public assertion
  about the company's security posture. Copying content at publish time would let
  the page keep claiming something after it stopped being true, which is the
  overstatement KLR-026 exists to prevent, one layer more visible and harder to
  retract.

## KLR-040: Publishing is an act, with a publisher and a revision

- Date: 2026-08-22
- Status: Accepted
- Decision: Nothing is public until an approver or admin publishes. Publishing
  records who did it and when, and increments a revision. Taking the page down
  clears the publication but does not rewind the revision count. Editing the page
  copy does not publish it.
- Reason: A boolean "live" flag cannot answer who put a claim in front of
  customers or when, which is the first question asked when a published claim
  turns out to be wrong.

## KLR-041: Archiving is not terminal

- Date: 2026-08-22
- Status: Accepted
- Decision: An archived evidence document can be restored, and comes back as a
  draft that must be made current again before it counts as evidence or can be
  published. Policies and library answers already worked this way.
- Reason: Archiving a document used to leave a record every action refused, with
  no path back. The restore-as-draft shape matters as much as the restore: an
  archived document must not become evidence again without someone deciding it is
  current.

## KLR-042: A polymorphic reference is resolved, never counted

- Date: 2026-08-22
- Status: Accepted
- Decision: `answer_sources.ref_id` and `trust_center_items.ref_id` each point at
  one of several tables, so neither can carry a foreign key and nothing cascades
  when the record they name is deleted. Both are therefore resolved on read rather
  than counted. An answer reports `live_source_count` alongside `source_count`, and
  an approved answer with no live source reports a derived `library_state` of
  `unbacked`, is refused for publication, and is withheld from the public page.
  `purge_samples` drops rows in both tables whose record has gone.
- Reason: Counting rows made the KLR-036 guarantee false. An answer linked to a
  control, whose control was then deleted, kept `source_count` of one and stayed
  approved and published with nothing behind it. Reachable through ordinary use:
  link an answer to a sample control, then purge the samples. The stored status is
  left alone and the effective state derived instead, for the same reason
  readiness and SLA windows are derived. See also KLR-032, which reached the same
  conclusion about foreign keys pointing at `users`.

## KLR-043: Policy document upload is an import, not storage

- Date: 2026-08-22
- Status: Withdrawn on 2026-08-23. The decoder and the dormant provenance hooks
  were deleted rather than left looking like a feature. The shape below still
  describes what to build if the slice is ever picked up, and a copy of the
  removed decoder is in the workspace backup archive. See KLR-047.
- Decision: If the unfinished policy-import vertical slice is completed, an
  uploaded text, Markdown, or DOCX document becomes policy revision text with
  recorded provenance. The original file is not retained. Unsupported formats
  and unreadable content must be refused rather than guessed.
- Reason: This build has no object storage. Calling extracted text a retrievable
  uploaded document would overstate what the system preserves. The decoder and
  dormant provenance hooks exist, but no API, UI, or tests make this feature
  active yet.

## KLR-044: Three checks satisfy the live-registration boundary

- Date: 2026-08-22
- Status: Accepted
- Supersedes: The count-specific sentence in KLR-005
- Decision: KLR-005's honesty criterion remains in force. The currently
  registered checks are `entra_mfa_coverage`, `github_branch_protection`, and
  `cloudflare_tls_minimum`. Four other catalog-declared modules remain
  declared-only.
- Reason: The provider framework expanded the original single-check registry.
  Shared instructions must follow verified registration rather than preserve a
  historical count.

## KLR-045: One table holds the policy to control relationship

- Date: 2026-08-23
- Status: Accepted
- Decision: `control_policies`, keyed by internal control id, is the only store of
  the policy to control relationship. `policy_control_mappings`, which the policy
  lifecycle wrote by control code with no foreign key, is migrated into it and
  dropped by `0006_one_policy_control_mapping.sql`. A caller may still name a
  control by its code, which is what people read, and the API resolves it to the
  row. An ambiguous code, or one that names no control in this workspace, is
  refused at write time instead of being stored. The policy detail still reports
  codes. Unmapping now exists on both sides, and removing the last mapping demotes
  an implemented control exactly as unlinking its last document does.
- Reason: A mapping made from the policy page never counted as proof for the
  control it named, because control readiness only ever read the other table, and
  there was no way to remove a mapping once made. Two tables for one relationship
  cannot stay honest: whichever one a reader consults, the other is invisible.
  Keyed by id with a foreign key, a mapping cannot outlive the control it points
  at, which is the same conclusion KLR-042 reached about references that cannot
  carry one.
- Migration behavior: a legacy row that resolves is carried over. One that cannot
  be resolved is written to the append-only audit trail as
  `policy.mapping.not_migrated` with its reason, because dropping it silently
  would lose the fact that someone once claimed the mapping. Applied to the
  current workspace database, all nine legacy rows resolved and nothing was
  recorded as lost.

## KLR-046: Proof means a document, a policy, or a passing registered check

- Date: 2026-08-23
- Status: Accepted
- Refines: KLR-025 and KLR-026
- Decision: `src/appstore/controls.py` has one definition of proof, `_proof`, and
  the readiness label, the permission reason, the implemented gate, and the
  demotion on unlink all read it. A `check_module` the catalog declares is not
  proof. Only a module that is registered and whose latest result is a fresh pass
  counts, so the write path needs the evidence view the reads already used. Every
  control mutation route now passes it. A caller that supplies no evidence view is
  treated as having no passing check, which refuses rather than allows.
- Reason: The gate accepted any declared `check_module` as proof while the UI
  refused it, so a direct API call could mark a control implemented on the
  strength of a module name, including one of the four catalog modules that has no
  code behind it. Two expressions of the same rule is how that divergence
  happened, so there is now only one.

## KLR-047: One implementation means no abstraction

- Date: 2026-08-23
- Status: Accepted
- Decision: A repository-wide over-engineering audit removed the abstractions that
  had exactly one implementation and the code nothing reached. `StorageAdapter`
  became `SQLiteStore` alone. `src/integrations/auth.py` keeps the one scheme both
  live connectors use and dropped an API-key class whose only caller was a test for
  a provider that does not exist, plus a client credentials grant that duplicated
  `src/checks/graph.py` and had no callers at all. `Router.get`, `Router.known_prefix`,
  `runner.build_graph_client`, `READY_REQUIRES_EVIDENCE`, and the `src/storage`
  re-export shim went the same way. `_Provider` is a `NamedTuple` and
  `ProviderSpec.as_dict` uses `dataclasses.asdict`, matching `src/checks/base.py`.
- Reason: Every one of these read as a seam for a second implementation that never
  arrived. A seam with one side costs a reader the question "what else implements
  this?" and answers it with nothing. Add the abstraction when the second case
  exists.

## KLR-048: The demo switch is one parameter

- Date: 2026-08-23
- Status: Accepted
- Decision: `run_checks` takes `demo: bool`. It previously took `graph_override`,
  `client_overrides`, and `demo_clients`, where the first named one provider and the
  third governed the rest. `DemoGraphClient` moved to `src/checks/graph.py` beside
  the live client and is registered as Entra's demo client, so `PROVIDERS` has no
  entry without one. `client_overrides` remains for tests that inject a fake client.
- Reason: The HTTP demo run set two of the three and silently reached for real
  GitHub and Cloudflare credentials, recording `check_failed` evidence for a run the
  caller asked to be deterministic. Three switches for one intention is how that
  happens. One switch cannot be half set.

## KLR-049: Charts are inline SVG, and a chart shows only what the data says

- Date: 2026-08-23
- Status: Accepted
- Decision: No charting library. `TrendArea` in `frontend/src/components/ui.tsx`
  draws the readiness trend as inline SVG: a zero baseline, one 2px line, a 10
  percent area wash, hairline gridlines, a crosshair readout on pointer and on
  arrow keys, one direct label on the last point, and a visually hidden table so
  every value is reachable without hovering. Removing Recharts took the Overview
  chunk from 356 kB to 7 kB. The change badge beside it is computed from the series.
  The fabricated five-point history behind one roadmap KPI tile was deleted with the
  `series` prop that carried it.
- Reason: A charting library for one area chart of eight points is most of a page's
  bundle. The truthfulness half matters more: the badge asserted a 12.4 percent rise
  next to a series that rises 50 percent, and the KPI sparkline drew five invented
  historical points to make one real number look like a trend. A chart that shows
  numbers nobody measured is the same defect as a control that claims proof it does
  not have.

## KLR-050: Real authentication replaces the asserted-actor header

- Date: 2026-08-24
- Status: Accepted
- Supersedes: KLR-021
- Decision: `X-Fides-Actor` and the client-side "Acting as" switcher are removed.
  `src/appstore/auth.py` adds password login (`hashlib.scrypt`, no new
  dependency) and server-side sessions: a random token whose SHA-256 digest is
  the only thing stored, delivered as an `HttpOnly; SameSite=Lax` cookie with a
  12 hour sliding expiry. `src/dashboard/app.py`'s `_actor()` resolves the
  cookie instead of trusting a header, and every `/api/v1/*` route except SSO
  discovery now returns 401 with no session, rather than falling back to the
  first admin. Eight failed attempts lock a password for 15 minutes.
  SSO is one generic OIDC connector configured per provider in a new `sso:`
  block in `config.yaml` (endpoints, `client_id`, `client_secret_env_var`,
  `redirect_uri`, `allow_signup`) rather than a bespoke integration per vendor,
  so Entra ID, Okta, or another standards-compliant IdP is a configuration
  change. The authorization code is exchanged for tokens directly against the
  provider's token endpoint and the access token is proven live by calling its
  userinfo endpoint, so no ID-token JWT verification code (and no new crypto
  dependency) is needed. A returning SSO subject resolves to its linked
  account; a first-time sign-in links by email to an existing account or, only
  if the provider's `allow_signup` is true, provisions a new employee account.
  `GET /api/v1/session`'s response shape is unchanged so the ~15 pages already
  reading `session.data.actor.*` and `session.data.users` needed no changes,
  only the trust mechanism underneath did.
- Reason: KLR-021 was explicit that identity was asserted, not proven, and
  that real authentication was required before production. The user asked for
  the platform's own login plus SSO with major identity providers. SailPoint
  was scoped out of this work (it is an identity governance/provisioning tool,
  not a login IdP) per an explicit user decision. Seeded sample users get a
  fixed, clearly-labeled dev-only password (`fides-dev-only`, see
  `src/appstore/seed.py`) so a fresh checkout still logs in; a new
  `python3 -m src.appstore.cli passwd <email>` command sets a real password.
  Migration `0007_authentication.sql` was written but deliberately not applied
  to the live `data/fides_app.db` in this session, since the one non-sample
  user in it would lose password login until an admin runs `passwd` for them.
  Applying it is the required next step before this build can be used for
  real login.

## KLR-051: Administration surface, and a token-and-primitives visual refresh

- Date: 2026-08-24
- Status: Accepted
- Supersedes: nothing in KLR-015; additive to it
- Decision: Added a real Administration surface: `org_settings` (migration
  `0008_administration.sql`, one row), `src/appstore/admin.py`
  (`create_user`, `update_user`, `set_password`, `get_org_settings`,
  `update_org_settings`, `list_sso_providers`, every write admin-only and
  refusing to leave the workspace with zero active admins), and
  `/api/v1/admin/*` routes. SSO configuration itself stays in `config.yaml`;
  the SSO admin page is read-only, because there is no runtime config writer
  and secrets must never reach the frontend. Four new frontend pages under
  `frontend/src/pages/admin/`, a new "Administration" nav group (hidden
  entirely for non-admins, not just disabled), and a route-level guard on
  `/admin/*` that redirects a non-admin to `/overview` — the first
  route-level gate in the app; every other surface gates per-control.
  Alongside this, refreshed the visual language: new elevation/wash tokens
  (`--shadow-lift`, `--accent-wash`, `--radius-2xl`) added to the existing
  KLR-015 token set, `frontend/src/lib/motion.ts` for shared Motion variants,
  a numeric count-up and hover-lift on `KpiTile`, a staggered fade-in on
  `DataTable` rows, an animated sliding active-nav indicator in `AppShell`
  (`motion.i` with `layoutId`), and a pulse on the unread notification badge.
- Reason: The workspace had real roles and a real audit trail (KLR-050) but
  no UI to manage users, see SSO config, set an org profile, or browse the
  audit log; "Workspace settings" in the top bar was a disabled placeholder.
  The visual refresh request was scoped to tokens and shared primitives
  rather than a page-by-page rewrite: every page already composes the same
  `ui.tsx` primitives and `AppShell` (KLR-011), so refreshing those once
  cascades everywhere with far less risk than 25 individual page rewrites.
  Deliberately out of scope: a runtime SSO secret editor (no config writer
  exists, and secrets must stay server-side) and a literal plugin system
  (no use case here; read as shorthand for polish). The existing
  page-specific CSS was left largely as-is after a normalization pass found
  it already mostly token-driven; the one safe change made was de-duplicating
  four raw hex literals (`#0b6c49`, `#a82a41`, `#8a5306`, `#0b5c73`) that were
  exact copies of `--green-ink`/`--red-ink`/`--amber-ink`/`--blue-ink` back
  into references to those tokens. A wider mechanical sweep (for example the
  81 literal `#fff` occurrences) was not attempted: they serve different
  semantic roles (background vs. text-on-color) and a blanket replace risked
  visual regressions for no real visual gain, which is not what "ground-up"
  was asked for. Full page-by-page bespoke widget treatment beyond the new
  Administration pages remains a fast-follow if wanted.

## KLR-052: A provider's integration state is derived from real evidence, not registration

- Date: 2026-08-25
- Status: Accepted
- Refines: KLR-005, KLR-026, and the count-specific detail in KLR-044
- Decision: `GET /api/integrations` (`DashboardState.integrations()` in
  `src/dashboard/app.py`) now reports one of five states per provider:
  `declared_only` (no registered check module), `registered` (registered,
  no credential found), `configured` (credential found via the new
  `provider_configured()` in `src/integrations/registry.py`, never run),
  `check_failed` (the latest recorded run for that module could not get
  evidence), or `verified` (the latest recorded run actually produced
  evidence). `verified`/`check_failed` come from `SQLiteStore.latest_by_module()`,
  a real run record; the rest are inferred with no network call.
  `provider_configured()` builds the live client (which already raises
  `ProviderNotConfiguredError` for missing required config) and additionally
  checks the credential environment variable for providers, like Entra's
  `GraphClient`, that read their secret lazily rather than at construction.
  The provider payload's `live_check_modules` field is renamed
  `registered_check_modules`, and gains a `configured: bool` field. The
  frontend (`IntegrationsPage.tsx`'s connector framework panel,
  `complianceApi.ts`'s Zod schema) was updated to match, with distinct copy
  and status color per state instead of a binary live/declared badge.
- Reason: The integrations API called a provider `live` purely because its
  check module was registered in code, which a prior session flagged as the
  sole open high-priority finding in `CURRENT_STATE.md`: registration proves
  nothing about whether a credential exists or the vendor was ever actually
  reached, and "live" in a compliance product's own API reads as exactly the
  kind of unproven claim KLR-005 and KLR-026 already ban for check state.
  Reusing the last recorded evidence row (rather than making a live network
  call on every dashboard read) keeps the honesty gain free of new runtime
  side effects, consistent with how control readiness and monitoring state
  are already derived from stored evidence elsewhere in the app.
- Also fixed in the same session, found by a live-browser QA pass using
  headless Chromium (an ad hoc throwaway install, not a project dependency):
  `OverviewPage`'s greeting was hardcoded to "Good morning, Venkatesh"
  regardless of who was actually signed in. It now reads the session actor's
  first name via the same `appApi.ts` session query the top bar already uses.
  This was not a stored decision on its own, since it is simply a bug fix
  matching the existing "prefer derived over hardcoded" principle, but is
  recorded here because it was found and fixed alongside KLR-052 in the same
  session.
- A first version of this fix had its own instance of the same class of bug:
  it called a provider `verified` from the latest evidence row for its check
  module regardless of that run's trigger. Since every run ever recorded in
  this workspace's evidence database has `trigger = 'demo'` (confirmed by
  querying `check_runs` directly), that meant a provider could be reported as
  `verified` from deterministic fictional evidence, never a real vendor call.
  Fixed by scoping `SQLiteStore.latest_by_module()` (renamed
  `latest_real_run_by_module()`) to `check_runs.trigger != 'demo'`, with a new
  test (`StorageTests.test_a_demo_run_never_counts_as_a_real_verified_result`)
  asserting a demo-only module reports no real run.

## KLR-053: The registered-check count is six, not three, and every recorded run is a demo run

- Date: 2026-08-25
- Status: Accepted
- Supersedes: The count-specific detail in KLR-005 and KLR-044
- Decision: `src/runner.py`'s `CHECK_REGISTRY` registers six checks, not
  three: `entra_mfa_coverage` (8.4.2), `entra_conditional_access` (8.4.3),
  `entra_privileged_roles` (7.2.4), `entra_stale_accounts` (7.2.5),
  `github_branch_protection` (6.2.1), and `cloudflare_tls_minimum` (4.2.1).
  Each has real check logic, a demo client, and tests (`tests/test_entra_checks.py`
  for the three Entra additions). `entra_password_policy` (8.3.1) remains the
  one declared-only catalog module. `README.md`, `AGENTS.md` (including its
  "non-negotiable" truth-boundary rule), `docs/ai/PROJECT_CONTEXT.md`,
  `docs/ai/REPOSITORY_MAP.md`, and `docs/ai/CURRENT_STATE.md` are corrected
  to match. Separately, and just as important: every run ever recorded in
  `data/pci_mvp.db`'s `check_runs` table (7 runs, 2026-08-19 through
  2026-08-24) has `trigger = 'demo'`. No registered check, old or new, has
  ever actually reached a real vendor in this workspace.
- Reason: `entra_conditional_access.py`, `entra_privileged_roles.py`, and
  `entra_stale_accounts.py` (file mtimes 2026-08-24 22:29-22:30) were
  implemented, registered, and tested in an earlier session that did not
  update `README.md`, `AGENTS.md`, `docs/ai/PROJECT_CONTEXT.md`, or
  `docs/ai/DECISIONS.md` (KLR-044) to match, and did not leave a
  `LAST_SESSION.md`/`SESSION_LOG.md` entry describing the work, so this
  session only found it by comparing `CHECK_REGISTRY` against the docs while
  investigating a user question about whether integrations/SSO work was
  "still pending". `docs/ai/PROTOCOL.md` requires correcting stale memory
  against verified code in the same task; a rule stated as "non-negotiable"
  in `AGENTS.md`/`CLAUDE.md` is not an exception to that when the rule itself
  is a factual count that the underlying code has legitimately moved past
  with real, tested implementation, which is what that rule's own reason
  (KLR-005: "must not imply monitoring or evidence that does not exist") is
  actually guarding against. The demo-only-runs finding matters more than the
  count: it means the entire evidence dataset in this workspace, for all six
  checks, is fictional, not just the frontend prototype surfaces already
  flagged elsewhere in `CURRENT_STATE.md`.

## KLR-054: A fresh database is clean by construction; the Demo Login is a separate, deliberately seeded one

- Date: 2026-08-25
- Status: Accepted. The no-auto-seed rule stands; the two-database operating
  model it describes is superseded by KLR-094 (2026-10-07)
- Decision: `DashboardState.__init__` (`src/dashboard/app.py`) no longer
  auto-seeds sample records when the `users` table is empty. Seeding is now
  always an explicit, opt-in act: `scripts/fides.sh samples seed` (demo/eval)
  or the new `python3 -m src.appstore.cli create-admin <email> <name>`
  (real use), which creates exactly one active admin with a password set on
  the spot and refuses once any active admin already exists
  (`src/appstore/admin.py::bootstrap_admin`). The intended operating model is
  two separate databases, not one database with per-account filtering: this
  workspace's existing, already-seeded `data/fides_app.db` and
  `data/pci_mvp.db` become the permanent Demo Login environment (untouched,
  left exactly as they are); a real deployment points `config.yaml`'s
  `storage` paths at a fresh pair of files, which now start with zero users
  and zero records rather than being auto-seeded on first boot.
- Reason: The user asked that a "Demo Login" retain all dummy data (sample
  records, connections, integrations) while real prod accounts host none,
  and picked two separate databases over one shared database with per-record
  visibility filtering (the latter would mean tagging and read-time-filtering
  every table in every `src/appstore/*.py` module by which account is
  asking, a far larger change with no clear stopping point). For that choice
  to actually hold, a fresh database had to stop auto-seeding on startup:
  before this decision, `DashboardState.__init__` unconditionally called
  `seed_samples()` whenever `users()` was empty, which is exactly the
  behavior that would have injected the same dummy data into a "clean" prod
  deployment the moment its server first started, regardless of database
  file. The trade-off, made deliberately: KLR-050's original reasoning
  ("Seeded sample users get a fixed, clearly-labeled dev-only password... so
  a fresh checkout still logs in") no longer holds by itself. A brand new
  checkout now needs one explicit step (seed the demo, or bootstrap a real
  admin) before anyone can sign in; `create-admin` exists specifically to
  make that step exist for the real-deployment path, since `passwd` requires
  a user to already exist and there was previously no way to create one
  without going through sample seeding first.
- Scope note: this decision covers the data layer only (seeded application
  records and evidence/check runs). The static frontend prototype surfaces
  (Roadmap, Reports, AI inventory, Assets, Privacy, the Trust agent, and most
  of the Integration marketplace catalog) are not gated by account and were
  explicitly left as-is per the user's own choice of scope; they remain
  visible identically to every login, demo or real, same as before this
  decision. Gating those per-account, if wanted later, is a materially
  larger change (see `CURRENT_STATE.md`'s "Additional product gaps").

## KLR-055: One running server, two live environments, routed by the session cookie

- Date: 2026-08-25
- Status: Superseded by KLR-094 on 2026-10-07 (the split stopped holding when
  application data moved to one Postgres database; one server now serves one
  configuration)
- Decision: `src/dashboard/app.py` now holds a small `Environment` object per
  database pair (`app_store` plus the evidence `store` plus `config`), keyed
  by id. `DashboardState` always has a `"demo"` environment (from `--config`,
  defaulting as before) and gains a `"prod"` one automatically whenever
  `--prod-config` (default `config/config.prod.yaml`) exists on disk; a new
  `config/config.prod.yaml` was added pointing at `data/prod/{fides_app,
  pci_mvp}.db`. Login (`auth.login_with_password_any`) tries each
  environment's `users` table in turn for the submitted email and
  authenticates against whichever one has it; the session cookie becomes
  `{environment_id}.{token}` instead of a bare token, so every later request
  - login, logout, every `/api/v1/*` route, and the three legacy
  `/api/dashboard` / `/api/integrations` / `/api/checks/run` routes - resolves
  its own environment from the cookie and reads and writes only that
  environment's stores. Every existing route handler already took its store
  as a per-request argument (`request.store`, `request.context
  ["evidence_store"]`), so this required no change to `src/api/routes.py` or
  any handler: every feature works on both environments for free. SSO
  discovery and the callback are a documented exception, fixed to the demo
  environment's config, because no session exists yet to resolve one and no
  SSO provider is configured on either environment today.
- Reason: The user wants to keep both the Demo Login and a real deployment
  live at once - not choose one - with signing in as either kind of account
  routing to its own database automatically, and every feature built going
  forward working identically on both. This app has no tenant column and no
  per-record authorization beyond the four roles, so filtering one shared
  database by account was rejected the same way KLR-054 rejected it: far
  larger, no clear stopping point, and every future feature would need to
  remember to filter too. Routing by session, decided once at login from
  which environment's own users table matches, reuses the per-request
  store-passing pattern every route already had, so nothing about "make a
  feature work on both databases" needed solving again per feature.
- Also fixed in the same change: `/api/dashboard`, `/api/integrations`, and
  `/api/checks/run` had no session check at all before this (only the
  versioned `/api/v1/*` surface got that in KLR-050); resolving an
  environment from the cookie for these now requires a valid session too,
  closing a real pre-existing gap, not just adding routing.
- Follow-up: a full page reload replaced `queryClient.clear()` in the
  frontend's sign-out handler (`AppShell.tsx`) - `clear()` does not reliably
  make an already-mounted `useQuery` observer refetch, which is why signing
  out used to need a manual browser refresh to actually show the login page;
  a reload also guarantees no cached data from one environment or account
  can be visible after switching to another. `LoginPage.tsx` also now shows
  a spinner and disables the form for the whole gap between submitting and
  the app swapping in, not just the network round trip, matching the
  spinning-icon pattern already used on `IntegrationsPage`/`MonitoringPage`/
  `TestsPage`.

## KLR-056: Reversal - the "prod" environment is seeded with sample data too, for now

- Date: 2026-08-25
- Status: Accepted (partially reverses KLR-054/KLR-055's "prod starts empty").
  Superseded by KLR-094 on 2026-10-07: the "prod" environment it seeded no
  longer exists
- Decision: Ran `python3 -m src.appstore.cli seed --config
  config/config.prod.yaml` and `python3 -m src.runner --demo --config
  config/config.prod.yaml` against the KLR-055 prod environment. It now has
  the same sample application records (policies, controls, vendors, risks,
  personnel, etc., all still tagged `origin='sample'`) and a demo evidence
  run as the Demo Login, on top of the one real admin (`admin@kelra.com`,
  a stored row left un-renamed by KLR-061) created earlier. `GET /api/integrations` still reports `registered`, never
  `verified`, for every provider, because the evidence came from a `demo`
  run (KLR-052/053's rule holds unchanged).
- Reason: The user cannot evaluate what is built or missing in an empty
  product. Before an actual go-live they need every section populated to
  review it, the same reason the Demo Login carries sample data at all.
  "Prod starts clean" was the wrong default for a not-yet-launched product;
  it is the right default only once someone is actually about to onboard a
  real customer.
- Caveat: application sample records are reversible (`python3 -m
  src.appstore.cli purge --config config/config.prod.yaml`, or the
  equivalent through `scripts/fides.sh` once it accepts a config override).
  The demo evidence run is not: `evidence_snapshots` and `check_runs` are
  append-only by design (triggers abort any `UPDATE`/`DELETE`), the same as
  in the Demo Login. A demo-triggered row can never be deleted; it only ever
  stops mattering because `latest_real_run_by_module()` already ignores
  every `demo` run. If a genuinely pristine evidence history is wanted
  later, start a fresh `data/prod-real/*.db` pair rather than trying to
  clean this one - do not attempt to delete evidence rows to "fix" this.

## KLR-057: Visual redesign, Monday.com-inspired direction (prototype: tokens + Login page)

- Date: 2026-08-25
- Status: Accepted, in progress
- Decision: The user asked for a full console redesign with "cool" animated
  UI referencing popular design apps, then named Monday.com's look
  specifically. Rather than hand-editing ~30 page files up front, changed
  the shared layer every page already renders through: `frontend/src/
  styles.css`'s root tokens (bolder indigo-violet accent `#5b4fe9`, a new
  decorative `--grape` accent, saturated semantic colors matching a
  status-pill board aesthetic, larger border radii, softer tinted shadows)
  and the shared components in `ui.tsx` that read those tokens (`.button`,
  `.badge`, `.status`, `.card`, sidebar/nav, topbar avatar). `.status`
  became a bold solid-color pill (Monday's signature "status column" look)
  instead of a muted dot-plus-text. This alone reskins every page that uses
  `Button`/`Badge`/`Status`/`Card` - effectively the whole console - with no
  per-page changes. Hand-designed `LoginPage.tsx` as the named, fully custom
  example: a two-panel layout with an original CSS/`motion` gradient-and-orb
  hero (no copied Monday assets or imagery, only inspired color/energy) and
  a clean form panel. Added `MotionConfig reducedMotion="user"` in
  `main.tsx` so the new looping decorative animations, and every existing
  `motion.*` transition in the app, respect the OS reduced-motion
  preference, closing a pre-existing gap where Framer Motion animations
  ignored it. Fonts unchanged (Inter Variable / Bricolage Grotesque
  Variable, both already properly licensed via `@fontsource-variable`),
  since that is a non-negotiable project rule and the user was not asked to
  override it before this pass.
- Reason: Committing to a hand-redesign of every page before the direction
  was validated risked a large amount of work in the wrong direction. The
  token/shared-component layer is the highest-leverage place to change:
  every page already renders through it, so a token-level pass previews the
  new direction almost everywhere at once, and the one page with genuinely
  unique markup (Login) got a full custom treatment to actually show the
  intended "cool, animated" effect the user asked for.
- Verified: `npx tsc -b` clean, 126 frontend tests still pass, `vite build`
  succeeds. Manually screenshotted (ad hoc Playwright, not a project
  dependency) both the signed-out Login page and a signed-in Overview page
  after login; confirmed the cascading badge/status/card/nav restyle reads
  correctly with no layout breakage or console errors beyond the expected
  pre-login 401.
- Open: whether to extend page-specific hand redesign (hero sections,
  charts, illustrations) to the rest of the console is explicitly deferred
  pending the user's reaction to this prototype.

## KLR-058: Self-service password reset by emailed link, gated to browser-originated requests

- Date: 2026-08-25
- Status: Accepted
- Decision: Added a "Forgot password?" flow. `POST /api/v1/auth/forgot-password`
  (email) and `POST /api/v1/auth/reset-password` (token, password) are new,
  unauthenticated routes handled directly in `src/dashboard/app.py` (like
  login/logout, not through the generic router, because they need the same
  try-every-environment resolution `login_with_password_any` already
  established). `src/appstore/auth.py` gained `request_password_reset`
  (looks up the email, mints a token, stores only its SHA-256 hash in the
  new `password_reset_tokens` table - `0009_password_reset.sql`, mirroring
  how `sessions` never stores a raw token - and emails it) and
  `redeem_password_reset` (validates the token once, sets the new password,
  and revokes every existing session for that user, since a reset should
  invalidate whatever the old password had authorized). A `smtp:` config
  block (new in `config.example.yaml`) sends the email via stdlib
  `smtplib`; with no host configured, the link is printed to the server log
  instead, so the flow works in local/demo use with no email provider.
  Neither response path (found account, unknown account, email send
  failure) is distinguishable by the caller, so this endpoint cannot be used
  to enumerate registered emails.
- Bot/automation gate: both routes require `Sec-Fetch-Site: same-origin` and
  a present `Origin` header before doing anything else
  (`DashboardHandler._looks_like_browser`). Both headers are attached by the
  browser itself for any state-changing `fetch()` and cannot be set or
  suppressed by page JavaScript; Vite's dev proxy and the one-server build
  both keep the frontend and `/api/*` on one origin as the browser sees it,
  so a real sign-in page load always sends `same-origin` here, while a
  plain `curl`/`requests`/CLI script does not send either header unless
  someone deliberately fakes them. This is a best-effort signal, not
  cryptographic proof of anything, but it is exactly the bar ordinary
  automation does not clear by default, which is what was asked for. A
  request that fails this check is refused with a generic message and never
  reaches `auth.py` at all.
- Security visibility: a blocked request is written to the existing
  `audit_events` table (KLR-005's append-only trail, not a new table) with
  `entity_type = "security"`, action `security.non_browser_request_blocked`,
  and the attempted email/token context in `detail`. `AdminAuditLogPage`
  already lists and filters by `entity_type` with zero code changes needed;
  it now also renders any `security.*` action as a red badge so it reads as
  a flag, not routine activity. Because no session exists yet for these
  routes, the environment to log into is unknown; it always logs to the
  Demo Login, the same documented default every other pre-login flow uses
  (KLR-055's SSO scope note). A legitimate reset request is also audited,
  as `auth.password_reset_requested`/`auth.password_reset_completed`
  against the environment that actually owns the email, following the same
  audit pattern as every login attempt.
- Also: a repeat request for the same account within 60 seconds is a silent
  no-op (skip sending a second link) rather than a full rate limiter, cheap
  insurance against someone using the form to spam a victim's inbox.

## KLR-059: Extend the Monday.com redesign through shared primitives, not per-page work

- Date: 2026-08-27
- Status: Accepted
- Decision: Continuing KLR-057, today's redesign pass targeted the shared
  component layer in `frontend/src/components/ui.tsx` /
  `frontend/src/styles.css` rather than hand-styling individual pages.
  Nearly every one of the 28 console pages is built from the same primitives
  (`KpiTile`, `EmptyState`, `Popover`/`Menu`, `Toast`, `Stepper`, `Avatar`/
  `AvatarGroup`), so fixing inconsistency once there reaches every page that
  uses them with no page-level edits: `.kpi-tile`, `.popover`, `.toast`, and
  `.menu-trigger` moved off hardcoded small radii (6-8px) onto the
  `--radius-sm`/`--radius-md` tokens the rest of the KLR-057 system already
  uses, so they read as the same design language as `.card`/`.button`
  instead of slightly boxier; `KpiTile` gained a tone-colored left accent
  bar matching the pattern already established by `queue-item`/
  `integration-status-strip`; `EmptyState`'s icon circle moved from flat
  gray to the accent/grape gradient wash already used on the reset-password
  confirmation icon; `Stepper`'s current-step marker gained the same
  gradient-and-glow treatment as the brand mark instead of a flat fill.
- Colorful per-person avatars: `Avatar`/`AvatarGroup` (used for owners,
  assignees, and requesters across Personnel, Controls, Vulnerabilities,
  Access Requests, Admin Users, and more) previously rendered every person
  as the same flat purple chip. Added a small deterministic name-to-hue hash
  (`avatarStyle` in `ui.tsx`, sets a `--avatar-hue` CSS custom property) so
  each person gets a stable, distinct pastel color, the colorful-people-chip
  look Monday.com/Asana-style tools are known for. Deliberately excluded
  `avatar--rest` (the "+N" overflow chip) from hue coloring - it isn't a
  person, so it stays neutral - enforced with `!important` since it has the
  same selector specificity as the hued base rule.
- Reason this shape over hand-designing more pages: the user asked to keep
  extending the Monday.com redesign "today" without naming specific pages;
  KLR-057 already left the full per-page hero treatment (gradients,
  illustrations, bespoke layout) open for later, page by page, once there's
  a reaction to the prototype. The shared-primitive pass is the highest
  ratio of visual consistency gained to code touched, and does not foreclose
  hand-designing individual page heroes later the way KLR-057 did for Login
  and Overview.
- Verified: `npx tsc -b` clean, `npx vitest run` 126 passed, `npm run build`
  succeeded. Manually screenshotted (ad hoc Playwright) Controls,
  Vulnerabilities, Personnel, Admin Users, and Access Requests after
  signing in as the seeded demo admin: KPI accent bars and colorful avatars
  render correctly on every page with no console errors beyond the expected
  pre-login 401, and a popover menu opened cleanly with the new radius.
- Open: which pages (if any) get a bespoke hero/signature section next,
  the way Login and Overview did under KLR-057, remains for the user to
  direct.

## KLR-060: Controls gets a bespoke hero, built from a per-family readiness breakdown

- Date: 2026-08-27
- Status: Accepted
- Decision: Asked the user which surface should get the next hand-designed
  hero (KLR-057/059 had deliberately left this open); they chose Controls.
  Added a `.controls-hero` card (`ControlsPage.tsx`, reusing the existing
  `.program-overview`/`.program-overview__grid`/`.program-measures`/
  `.program-next` classes Overview's hero already established, rather than
  writing new CSS for the same layout shape) directly below the page header:
  a `Ring` showing the selected framework's `readiness_percent`, a list of
  requirement families sorted worst-readiness-first (derived from the same
  `rows`/`framework.requirements` the table already has, not a new query),
  capped at 5 with a "+N more families need attention" note so the card
  cannot grow unbounded on a framework with many gaps, and a gradient
  "Focus next" panel naming the single worst family with a working
  **Review gaps** button that sets the existing `readiness`/`query` filter
  state so the table below actually re-filters to that family's gaps. Every
  number shown is derived from `Control.readiness`/`requirement_code`, none
  hardcoded. `.program-next a`'s styling was extended to `.program-next
  button` in `styles.css` (background/border/font reset plus the existing
  hover gap-widen animation) since this CTA changes in-page filter state
  rather than navigating, so it is correctly a `<button>`, not an `<a>`.
- Reason: The family-readiness breakdown is Controls' own equivalent of what
  Overview's hero already shows for the whole program (a ring plus ranked
  measures plus one actionable next step), so reusing those exact classes
  keeps the visual language identical for zero new layout CSS, while the
  data underneath is genuinely Controls-specific (per requirement family,
  not per program) and points at a real, clickable action instead of a
  decorative stat.
- Verified: `npx tsc -b` clean, `npx vitest run` 126 passed, `npm run build`
  succeeded. Manually screenshotted (ad hoc Playwright) the signed-in
  Controls page in light and dark color schemes and at a 390px mobile
  viewport - the hero reflows correctly using the mobile grid rules already
  written for Overview's hero, no console errors beyond the expected
  pre-login 401 - and clicked the "Review gaps" button live to confirm it
  sets the Readiness filter and search query and the table beneath actually
  narrows to the named family's gaps.

## KLR-061: The product is renamed Fides, superseding Kelra

- Date: 2026-08-29
- Status: Accepted
- Supersedes: KLR-001
- Decision: The product name is Fides. Kelra and Northstar are both rejected
  and must not be reintroduced. The rename was applied as three exact-case
  substitutions (`Kelra`->`Fides`, `KELRA`->`FIDES`, `kelra`->`fides`) across
  every text file outside `node_modules`, `dist`, `.run`, `__pycache__`, and
  `data/`, covering 66 files: product copy, the page title and meta
  description, the sidebar and login wordmarks, CSS class prefixes
  (`fides-theme`, `fides-shimmer`), the session cookie name (`fides_session`),
  every `FIDES_*` environment variable, the npm package name, config example
  hostnames, tests, and the shared `docs/ai` context. Three files were renamed
  on disk: `scripts/kelra.sh` -> `scripts/fides.sh`,
  `tests/test_kelra_script.py` -> `tests/test_fides_script.py`, and the
  application databases `data/kelra_app.db` -> `data/fides_app.db` plus
  `data/prod/kelra_app.db` -> `data/prod/fides_app.db` (with their `-wal`/
  `-shm` sidecars, both empty at the time, moved alongside so no committed
  page was orphaned; all four databases verified `integrity_check = ok` and
  13 users each afterwards).
- Reason: The user stated plainly that they disliked the name Kelra and asked
  for something unique. Fides is Latin for trust and good faith, the root of
  "fidelity" and "confide", which fits a product whose central principle is
  that a claim counts only when something proves it.
- Decision IDs keep the `KLR-` prefix. Renumbering 256 existing references
  would rewrite the identifiers that every prior decision, session log, and
  code comment already cites, for no gain; the prefix is now simply
  historical and carries no brand meaning.
- Stored values deliberately NOT renamed, because a cosmetic rebrand must not
  silently change credentials or identities:
  - `admin@kelra.com`, the one real admin row on the `config.prod.yaml`
    environment, is that account's actual login. Renaming it would change a
    credential the user holds. Change it through Administration > Users if
    wanted.
  - The demo evidence databases (`data/pci_mvp.db`, `data/prod/pci_mvp.db`)
    are append-only by trigger and were not touched at all.
- Password rotation, partially completed: `seed.py`'s `DEV_PASSWORD` is now
  `fides-dev-only`, which governs any future seed. The twelve existing
  seeded sample users on the Demo Login were rotated to it with
  `python3 -m src.appstore.cli passwd`. The twelve on the prod environment
  were NOT rotated and still accept `kelra-dev-only`; the bulk rotation was
  refused by this session's permission policy, correctly, since it targeted
  an environment named prod. `RUNBOOK.md` documents the exact command and the
  split rather than claiming a uniform password that does not exist.

## KLR-062: Progress indicators carry a value and scale with their container

- Date: 2026-08-29
- Status: Accepted
- Decision: Two rules for the shared readiness primitives in
  `frontend/src/components/ui.tsx`.
  - `Ring` derives its inner disc inset and its number size from the `size`
    prop, published as `--ring-size`, instead of the fixed 12px and
    `--text-4xl` that only ever fit the 112px default. A hardcoded type size
    inside a shape that callers resize is a defect waiting for the next
    caller, and it had already landed: the Frameworks card renders at 92px,
    where "24%" crossed the ring band.
  - A `Progress` bar is not shipped without a visible value beside it. The
    component draws a track only, so an unlabeled bar reads as a stray rule
    rather than a meter. Where a caller has no room for a label, the number
    belongs in adjacent copy, as Audits, Overview, Questionnaires, and
    Personnel already do. A nonzero percentage gets a `max(8px, n%)` fill so
    it stays visible; 0% stays an empty track, because inventing a minimum
    sliver would overstate readiness.
- Reason: The user reported the PCI DSS 4.0 readiness bar as "not proper" and
  said many others looked the same. Both causes were in shared primitives, so
  fixing them at the call sites would have left every future caller exposed.
- Consequence: `.framework-grid-v2` also takes `align-items: start`. A card
  stretched to a taller sibling pushed its footer down with `margin-top: auto`
  and stranded the bar above a band of dead space, which is what made the bar
  read as broken rather than merely unlabeled.

## KLR-063: The catalog declares which published standard Fides models, and says so out loud

- Date: 2026-08-29
- Status: Accepted
- Refines: KLR-005, KLR-026
- Decision: `controls_catalog.json` is the single source of truth for the
  standard itself, not just for its controls. `_meta` now carries `version`
  (4.0.1), `version_published`, `publisher`, `source_url`, `retired_versions`,
  `future_dated_requirements_effective_on`, a sourcing `note`, a `scope_note`,
  and a dated `announcements` list. Individual controls carry `future_dated`
  and `new_in_v4` where the standard flags them. `aggregate_dashboard` already
  passed `_meta` through, so the only change needed was adding an optional
  `meta` object to the dashboard Zod schema in `complianceApi.ts`; the Overview
  kicker and the knowledge base now read the version from there instead of
  hardcoding "PCI DSS v4.0". `seed_compliance.sync_catalog()` reads the version
  and scope note from the same place.
- Reason: The product hardcoded "PCI DSS v4.0" in the Overview header and
  seeded the framework row at version "4.0", while v4.0 was retired on
  31 December 2024 and v4.0.1 has been the only supported version since. A
  compliance console that names a retired version of its own framework is
  making exactly the kind of unproven claim KLR-005 bans. Putting version,
  dates, and announcements in the catalog means the next standards update is a
  JSON edit, not a code change, and there is one place to get it wrong.
- Sources read for the facts recorded in `_meta`: the PCI SSC standards page,
  the "Just Published: PCI DSS v4.0.1" and "Now is the Time" council blog
  posts, and the council's own "PCI DSS v3.2.1 to v4.0 Summary of Changes r1"
  PDF, which is the authority used for which requirements are new in v4 and
  which of them were best practices until 31 March 2025.
- Consequence: The catalog grew from 25 controls to 128 across the same 12
  requirement families, covering the requirements a GRC console actually
  operates on. Derived counts move with it: PCI readiness reads 6 of 128
  ready rather than 6 of 25, and 122 controls have no owner. That drop is the
  honest number, not a regression.

## KLR-064: A check is mapped to the requirement it actually evidences, and old evidence does not follow it

- Date: 2026-08-29
- Status: Accepted
- Supersedes: The mapping detail in KLR-053
- Decision: Two check-to-control mappings were wrong against PCI DSS v4.0.1
  and are corrected.
  - `entra_stale_accounts` moves from 7.2.5 to **8.2.6**. It reads enabled
    Entra member accounts with no recent sign-in, which is 8.2.6 ("inactive
    user accounts are removed or disabled within 90 days of inactivity").
    7.2.5 covers application and system accounts, which this check does not
    look at. `STALE_AFTER_DAYS` also moves from 45 to 90, the window the
    requirement names, so a failure is a requirement failure rather than a
    house threshold that over-reports.
  - `entra_password_policy`, still declared-only, moves from 8.3.1 to
    **8.3.6**. 8.3.1 is the general "authenticated by at least one factor"
    requirement; 8.3.6 is the minimum password complexity requirement the
    module was described as checking.
  Three control summaries were also wrong and are rewritten: 2.2.7 is
  non-console administrative access encryption (vendor default accounts are
  2.2.2), 9.1.1 is the Requirement 9 policy and procedure roll-up (facility
  entry controls are 9.2.1), and 11.4.1 is the penetration testing methodology
  (internal testing is 11.4.2, external is 11.4.3). The Requirement 4 family
  title was truncated and now reads "over Open, Public Networks".
- Reason: The user asked for the standard to be read and any incorrect entry
  corrected. A compliance product whose own control mappings are wrong reports
  coverage it does not have: 7.2.5 looked monitored while nothing checked
  application accounts, and 8.2.6 looked unmonitored while a check for it
  existed.
- Consequence, and the reason this needed a code change rather than only a JSON
  edit: evidence is append-only, so remapping a module leaves rows behind under
  the old control id. `aggregate_dashboard` keyed `latest` purely by control id,
  so 7.2.5 would have kept reporting a passing state from a check that no longer
  points at it. It now ignores a snapshot whose `check_module` is not the module
  the control currently declares, with a regression test. `seed_compliance` also
  gained `sync_catalog()`, an idempotent sync exposed as
  `python3 -m src.appstore.cli sync-catalog`, so a correction reaches an already
  seeded database. It refreshes only the fields the catalog owns on rows it
  seeded itself and never touches implementation status, ownership, exception
  notes, or user-created controls.

## KLR-065: The Trust agent is removed; a knowledge base replaces it, and the connector framework moves there

- Date: 2026-08-29
- Status: Accepted
- Supersedes: The Trust agent prototype listed in KLR-005's product surfaces
- Decision: `/agent` and `AgentPage.tsx` are deleted. `/knowledge` and
  `KnowledgePage.tsx` take their place, and `/agent` redirects there so an old
  link still lands somewhere. The knowledge base is a plain search index over
  records that already exist: framework readiness and monitoring coverage,
  the catalog's standard metadata and announcements, every cataloged control
  with its automation intent and flags, policies, evidence documents, the
  approved answer library, and seven written reference articles about rules
  this workspace actually enforces. Every result links to the record it came
  from. No model, no chat, no conversation history. The AI inventory's "Trust
  agent" entry is deleted with it, and the questionnaire suggestion entry's
  purpose is reworded to say plainly that it is term overlap.
  The connector framework panel moves off `/integrations` and onto the
  knowledge base as its connector reference, with a link back from the
  Integrations description.
- Reason: The user has no intention of integrating a language model, and the
  page claimed "answers are grounded in your live compliance program and
  immutable evidence trail" while returning one hardcoded string about twelve
  employees, which `CURRENT_STATE.md` had already flagged as a false claim.
  Deleting it removes the claim. What the user wanted instead was a place to
  ask about progress, documents, and questions, and every one of those answers
  already exists as a record, so the honest implementation is a search index,
  not a generator. Separately, the user reported that the connector framework
  should not be on the Integrations page: that page is where people come to
  browse integration options, and a server-side implementation detail sitting
  above the catalog is reference material in the wrong place.
- Consequence: The dead `.agent-*` and `.trust-agent-*` CSS is deleted with the
  page. The knowledge base is a search index, not a question answering system:
  it cannot answer anything that is not already in a record or in one of its
  reference articles, and `RUNBOOK.md` says so under production boundaries.

## KLR-066: The Dashboard is the program, My work is the person, and neither invents a number

- Date: 2026-08-29
- Status: Accepted
- Refines: KLR-005, KLR-024
- Decision: `/dashboard` is the first navigation entry and the landing route;
  `/` and any unknown path resolve there, and the wordmark links there. It
  carries the program-level content that used to sit on `/overview`: the
  program overview card, the readiness chart, framework readiness per
  framework, and a tile per register of what is open. Every figure is derived
  from an API: readiness and ready-of-applicable from `GET /api/v1/frameworks`,
  coverage and monitor health and evidence count from `GET /api/dashboard`,
  and the open-work tiles from the vulnerability, risk, audit, and access
  registers. `/overview` keeps the label "My work" and becomes the personal
  counterpart, its queue built from `GET /api/v1/people/{id}/workload` (that
  person's own open security tasks and their unacknowledged policy
  assignments) plus the access requests waiting on a decision.
- Reason: The user asked for a Dashboard first, instead of My work. Adding one
  that repeated the program overview already on My work would have been worse
  than not adding it, so the content split by audience rather than duplicating.
  The split also closed the second item on `CURRENT_STATE.md`'s recommended
  priorities: `/overview` asserted a 36 percent readiness ring, "38 / 47"
  automated tests, an invented "Identity controls review" milestone, "8 open"
  attention items, four hardcoded queue rows, and "5 systems connected,
  7,296 resources checked continuously". None of that came from a record. All
  of it is gone.
- Consequence, and a correction made while moving it: the old third measure
  paired an evidence count with a monitor-health percentage, so "14 snapshots"
  sat above a bar reading zero. Two different quantities in one meter is the
  defect KLR-062 was about, so the measure now reads "Monitor health, 0% of 6
  passing" against its own bar. A policy short of full acceptance is also an
  org-wide fact, not a personal one, so the attestation rows read the signed-in
  person's own assignments rather than the library's acceptance rate; claiming
  "Attest to X" from an org-wide percentage would have been an overclaim.

## KLR-067: Integrations is a browsable directory, with nothing to request

- Date: 2026-08-29
- Status: Accepted
- Supersedes: The request-an-integration flow introduced with the marketplace
- Decision: The "Request integration" button, its modal, the synthetic
  `requested-*` catalog entries, and the "Requested" status branches are
  deleted. The catalog grows from 15 entries to 85 across 11 groups, and
  `Integration` gains a `group` field that is the browse axis. The page renders
  a sticky category rail with a count per group, a search across name, group,
  and capability, and category sections when nothing is filtered, flattening to
  one result list as soon as a filter is applied.
- Reason: The user asked for integrations to be browsable rather than
  requestable, "just like Vanta and Drata". A directory that holds fifteen
  entries and offers a form for the rest puts the work on the person looking;
  a directory that already lists what exists lets them find it. The request
  flow also only ever added a row to local React state, so it recorded nothing
  and promised nothing, which is the weakest kind of control to ship.
- Truth boundary, unchanged and restated on the page: only the three providers
  with a registered server-side check can collect evidence. The other 82
  entries are directory rows with no connector behind them, and the six
  carrying a "connected" state are sample data. "How integrations work" says
  so and links to the connector framework reference on the knowledge base.
  Growing a catalog is not the same as claiming coverage, and the counts on
  this page (`6 connected`, `85 in the directory`) keep the two apart.

## KLR-068: Landing surfaces group into collapsible panels, and a collapsed panel keeps its number

- Date: 2026-08-29
- Status: Accepted
- Refines: KLR-011, KLR-062
- Decision: `ui.tsx` gains one `Panel` primitive built on native `details` and
  `summary`. It takes a `title`, an optional `summary` figure, an optional
  `badge`, and `defaultOpen`. There is no open state, no keyboard handler, and
  no ARIA wiring, because the browser already provides all three including the
  screen-reader announcement and the space/enter toggle; the global
  `prefers-reduced-motion` rule already shortens its chevron transition and its
  reveal animation. Dashboard and My work are rebuilt on it.
  - Dashboard went from six blocks in two columns to one hero plus three
    panels: **Open work** (open), **Readiness by framework** (open), and
    **Automation and evidence** (closed, holding the trend chart, integration
    health, and evidence integrity). The narrow right rail is gone, so the
    open-work rows now sit three across instead of stacked in a column.
  - My work went from a queue card plus a three card rail to a four tile
    `KpiTile` strip plus two panels: **Your work queue** (open) and
    **Program snapshot** (closed). The "A note on this queue" card was deleted
    and its one true sentence folded into the page description.
- Rule that comes with it: every panel `summary` carries a live figure, so
  collapsing a section hides its detail and never its number. "Open work, 16
  items waiting", "Automation and evidence, 6 registered checks, 14 snapshots,
  6 of 85 connected". A collapsed dashboard is still a readable dashboard,
  which is the only thing that makes collapsing it safe. This extends KLR-062's
  rule (a meter ships with its value) to a whole section.
- Reason: The user asked to review the landing sections, reduce and group them,
  and give them an expandable view. Six competing blocks in two columns meant
  the most important figure and the least important one were the same size, and
  the rail squeezed five open-work rows into a column narrow enough to wrap.
  Grouping by question (what needs doing, how ready are we, what is automated)
  reduces the page to one screen when folded, and the native element means the
  behaviour cost no state, no dependency, and no accessibility work.
- Also corrected while rebuilding: framework rows now print their percentage
  beside the bar rather than only in an `aria-label`, closing the same gap
  KLR-062 named; the "Assigned to you" row moved out of the open-work grid,
  since it is a link to another page rather than a count this page owns; and My
  work's header strapline was cut, because the tiles beneath it already carried
  those two counts.
- The two column landing layout went with it. `.overview-layout`,
  `.overview-primary`, `.overview-rail`, `.attention-summary`,
  `.attention-stat`, and `.work-queue` are deleted from `styles.css`, verified
  unreferenced by a grep over `frontend/src` first. A layout no page uses is
  not a spare; it is the next person's wrong turn.

## KLR-069: The sidebar categorizes into five groups, all closed by default, and two real defects are fixed with it

- Date: 2026-08-29
- Status: Accepted
- Refines: KLR-011, KLR-012, KLR-068
- Decision: `AppShell.tsx`'s `navigation` array is restructured. Seven daily
  surfaces (Dashboard, My work, Roadmap, Knowledge base, Tests, Reports,
  Monitoring) stay flat. Everything else falls into five named groups, every
  one closed by default including Compliance: **Compliance** (unchanged),
  **Customer trust** (unchanged), **Risk & vendors** (Vendors folded in, no
  longer a lone top-level link), **Workspace** (new: Privacy, Assets,
  Personnel, Integrations, the five ungrouped single links that used to sit
  in a row with nothing in common), and **Administration** (unchanged,
  admin only). A hairline rule marks two cluster boundaries: before Workspace
  and before Administration. Measured at 1440x900: 22 rows overflowing the
  rail by 274px, 15 of 22 visible, down to 12 rows with zero overflow, every
  row visible with no scrolling.
  `NavGroup` gained `defaultOpen`, `adminOnly`, and `sectionBreak` fields so
  none of this is decided by matching a group's display label at render time.
  `openGroups`' initial state is now derived from `defaultOpen` on each entry
  instead of a hand-maintained parallel object, so a future group cannot be
  added to the array and forgotten in the initializer. The disclosure chevron
  is one `ChevronRight` that rotates 90 degrees via `aria-expanded`, matching
  the `Panel` chevron treatment from KLR-068, rather than swapping two icon
  components; the group toggle now carries `aria-expanded` and `aria-controls`
  (an id it did not have before), which is a real accessibility improvement,
  not incidental to the redesign.
- Two defects were fixed in the same change, not part of the redesign itself:
  1. `.nav-item` and its icon hardcoded the light-mode hex values of
     `--ink-2` and `--muted` (`#3b4252`, `#676e82`), so they never picked up
     the dark palette. Measured contrast on the dark sidebar was 1.81:1,
     under half the 4.5:1 AA floor; moving both to their tokens brings it to
     11.41:1 with no visible change in light mode (10.06:1, unchanged).
  2. `filteredCommands`'s dependency array omitted `commands`, so the command
     palette's admin routes only ever appeared for whichever admin state was
     current when the component first mounted. Separately, "My security
     tasks" and "Access requests" were defined only as bespoke JSX in the
     utility strip and were never part of `commands` at all, so Cmd+K could
     not reach either one. Both utility items are now one shared
     `utilityItems` array feeding the strip and the palette, closing the gap.
- The two utility links also gained a real count each: "My security tasks"
  shows the overdue-task count, "Access requests" shows the pending-request
  count, both numbers the shell already fetched for the notification bell, so
  this is zero new API calls. The badge renders inside `aria-hidden="true"`,
  so a real number sits beside the label without changing its accessible
  name; `frontend/src/Surfaces.test.tsx`'s exact-name lookup for "Access
  requests" still passes unmodified, verified with Playwright's own
  accessible-name computation, not a naive text match.
- Reason: the user asked to reduce the left pane, categorize it, and make it
  feel considered rather than crowded. An automated four-lens workflow (jobs
  to be done, compliance lifecycle, frequency, domain objects) was run to
  generate and judge rival architectures, but its design and judge phases
  failed on the org's shared usage cap after the survey phase alone completed
  and returned constraints worth keeping: every route's only entry point,
  every test asserting on nav structure, the admin gate's literal-label
  coupling, the missing `aria-expanded`, and the two defects above. The
  regrouping in this decision was designed directly from those verified
  findings rather than left unfinished.
- Consequence: 129 frontend tests pass unmodified, meaning every existing
  accessibility contract (`aria-label="Primary navigation"`, "Fides home",
  Roadmap/Reports/Monitoring/Tests as first-paint links, "My security tasks"
  and "Access requests" reachable, "Administration" present only for admins)
  held through the restructure without a single test needing to change.
- Deliberately out of scope: the collapsed 62px rail still hides every group's
  children entirely rather than offering a flyout menu. Building that is a
  real feature, not a byproduct of this pass, and is left for a future
  session if wanted.

## KLR-070: Standalone architecture documentation package

- Date: 2026-09-02
- Status: Active
- Decision: Added `docs/architecture/` (README, source reconciliation,
  executive decision brief, current-system audit, target architecture with
  Mermaid diagrams, security/truth-boundary summary, phased roadmap, and
  five ADRs) as a structured, review-oriented architecture view of Fides.
  `docs/ai/*.md` remains the canonical, actively-maintained project memory;
  the new package is additive documentation, not a replacement, and
  introduces no code or data change.
- Reason: the user supplied `docs/archive/FIELDPOST_CLAUDE_ARCHITECTURE_PROMPT.md`, a
  master architecture prompt written for a different, unrelated project
  (Fieldpost). The user clarified they wanted its methodology (source
  reconciliation, tagged traceability, Horizon separation, ADRs) applied to
  Fides itself, not Fieldpost content imported into Fides. No Fieldpost
  facts appear anywhere in the new package.
- Content: five open decisions recorded as D-001 through D-005 (git
  initialization, catalog QSA review, prototype-surface gating, port
  documentation reconciliation, Assets hardcoded-data resolution), all of
  which restate existing open items from `docs/ai/CURRENT_STATE.md` rather
  than introducing new scope.
- Consequence: no implementation, test, or data change in this session.

## KLR-071: Git repository initialized, pushed to private GitHub repo

- Date: 2026-09-03
- Status: Active
- Decision: Ran `git init` in the project root and committed the full
  working tree (respecting the pre-existing `.gitignore`). Created GitHub
  repository `venkatesh-tcp/TCP_Compliance` (private, on the personal account) and
  pushed `master`.
- Reason: user asked to create a repo "in my Private org" and commit
  everything. No GitHub org named "Private" exists on the authenticated
  account (`gh api user/orgs` returns none); user confirmed via
  clarification that a private-visibility personal repo was the intent, not
  a literal org.
- Notes: initial push was rejected by GitHub's email-privacy protection
  because the local commit author email was a real address; resolved by
  setting `user.email` to the GitHub noreply address and amending the
  commit before pushing.
- Consequence: resolves open decision D-001 from `docs/architecture/`
  (git initialization). Repository revision claims in `docs/ai/*.md` are
  now verifiable via `git log`/`git remote -v` instead of "not available".

## KLR-072: SQLite-to-Postgres migration translator covers a third pattern

- Date: 2026-09-03
- Status: Active
- Decision: `scripts/translate_sqlite_migrations.py` (Task 3 of the
  data-tenancy-foundation plan) translates a third SQLite-specific pattern
  beyond the two the task brief named (AUTOINCREMENT, append-only triggers):
  `INSERT OR IGNORE INTO control_policies (...)` becomes `INSERT ... ON
  CONFLICT (control_id, policy_id) DO NOTHING` (that table's primary key is
  exactly that pair), and `strftime('%Y-%m-%dT%H:%M:%SZ', 'now')` becomes
  `to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`.
- Reason: `0006_one_policy_control_mapping.sql` is a data-carrying migration,
  not pure DDL, and real-Postgres verification (applying every file in
  `src/appstore/migrations_pg/` to a fresh test database) failed on it with
  a syntax error until this was added.
- Consequence: `src/appstore/migrations_pg/0006_one_policy_control_mapping.sql`
  and the translator script both encode this; all ten files (0000-0009) now
  apply cleanly to Postgres. No existing SQLite migration or the runtime
  migration path changed.

## KLR-073: RLS retrofit needed schema USAGE grant and dropped one table from the manifest

- Decision: `src/appstore/migrations_pg/0011_tenancy_rls.sql` (Task 5 of the
  data-tenancy-foundation plan) diverges from the task brief's literal
  36-table manifest and grant list in two ways. (1) `policy_control_mappings`
  is excluded from the `TABLES` list in
  `scripts/generate_tenancy_migration.py` (35 tables, not 36): migration
  `0006_one_policy_control_mapping.sql` drops that table before `0011` runs,
  so adding a column to it fails. (2) `GRANT USAGE ON SCHEMA public TO
  fides_app;` was added immediately before `GRANT ALL ON ALL TABLES IN SCHEMA
  public TO fides_app;`.
- Reason: Real-Postgres verification against `fides-postgres-test` caught
  both. Without (1), applying 0000-0011 in order raises `UndefinedTable` on
  `policy_control_mappings`. Without (2), the `fides_app` role can SELECT/
  INSERT/etc. on tables it has been granted, but cannot even resolve
  `public.<table>` in a query (`relation "users" does not exist`), because
  schema-level USAGE is a distinct privilege from table-level GRANTs.
  Also confirmed while verifying: the `fides` role used to apply migrations
  in this environment is a Postgres superuser (`rolsuper = t`), which always
  bypasses Row-Level Security. Any test of RLS behavior (this task's, and
  future tasks 7/9) must connect as `fides_app`, not as the superuser that
  ran the migrations, or the isolation check will falsely pass by reading
  every row regardless of policy.
- Consequence: `scripts/generate_tenancy_migration.py` and
  `0011_tenancy_rls.sql` encode both fixes. Section order in the generated
  file otherwise follows the pre-flight review's ruling exactly: per-table
  blocks, then the `org_settings` singleton-constraint fix, then the
  `fides_app` role bootstrap, then `GRANT ALL`, then the three append-only
  `REVOKE`s.
  Correction (see KLR-074): the claim above that `sso_config` "correctly has
  no policy generated for it" was wrong — it was a Task-4-added table missing
  from the generic manifest, and it plus `org` were readable/writable
  cross-tenant by `fides_app` until KLR-074's fix.

## KLR-074: RLS retrofit missed FORCE ROW LEVEL SECURITY and left sso_config/org ungoverned

- Decision: Task 5's `0011_tenancy_rls.sql` (via
  `scripts/generate_tenancy_migration.py`) now adds
  `ALTER TABLE {table} FORCE ROW LEVEL SECURITY;` after
  `ENABLE ROW LEVEL SECURITY` for every generic table, and adds an explicit
  `EXTRA_RLS` block giving `sso_config` the same tenant-isolation policy
  pattern and `org` a policy restricting each session to its own row
  (`org_self_only`, keyed on `org.id`, since `org` has no `org_id` column —
  it is the tenant root).
- Reason: code review of the Task 5 migration found (1) Postgres RLS
  policies do not apply to the table owner/superuser by default, so the
  `fides` owner role used to run migrations silently bypassed every policy
  this task wrote — `FORCE ROW LEVEL SECURITY` is required for the policy to
  bind the owner too; (2) `sso_config` and `org`, added by Task 4's
  `0010_org.sql` after the Task 5 `TABLES` manifest was written, were never
  covered by the generator's loop, so the blanket
  `GRANT ALL ON ALL TABLES IN SCHEMA public TO fides_app` left every org's
  `sso_config` row (client_id, endpoints, client_secret_ref) and every `org`
  row readable and writable by `fides_app` regardless of tenant. Verified
  against `fides-postgres-test`, connected as `fides_app` (not the `fides`
  superuser): before the fix this would have gone undetected because RLS
  checks against the owner role always no-op; after the fix, cross-org reads
  return 0 rows and cross-org updates report `UPDATE 0` for both tables,
  matching existing `users`/`policies` behavior.
- Consequence: any future table added directly by a later migration (like
  Task 4's `0010_org.sql`) that is tenant-scoped must either be added to the
  `TABLES` manifest before `0011` is regenerated, or get an explicit
  `EXTRA_RLS`-style block — the generic `GRANT ALL` grant makes an unpoliced
  table a silent cross-tenant leak, not a visible failure.

## KLR-075: Login and session lookup must run pre-org-known, exposing an RLS gap for fides_app

- Decision: `login_with_password()` and `resolve_session()` in
  `src/appstore/auth.py` are the only places in the codebase allowed to call
  `AppStore.read(org_id=None)`/`AppStore.write(..., org_id=None)` against the
  `users`/`sessions` tables, because email is globally unique and the org is
  not yet known at that point in the flow. `Actor` now carries `org_id`,
  and both functions return it once resolved (Task 8).
- Reason: verified against `fides-postgres-test` connected as the
  non-superuser `fides_app` role (the role the app is meant to run as in
  production, per Task 5/7): with RLS enforced and no `app.current_org` set,
  a `SELECT ... FROM users WHERE email = %s` for a real, correctly-passworded
  account returns zero rows, so login fails with "Invalid email or
  password". `current_setting('app.current_org', true)` is NULL when unset,
  and `org_id = NULL` never matches any row under Postgres RLS.
- Consequence: this is an unresolved design tension between Task 5's
  per-row RLS model and pre-org-known authentication, not a bug fixed by
  this task. No workaround (e.g., an "org_id IS NULL" policy clause, or a
  broader bypass) was added, since that would change the RLS security model
  Task 5 built without sign-off. It must be resolved before the app is
  actually run as `fides_app` rather than the `fides` superuser — either a
  narrowly-scoped RLS policy for the login path, a `SECURITY DEFINER`
  lookup function, or another approach the controller chooses.
- **Resolved (fix round 1, controller ruling)**: added
  `src/appstore/migrations/0012_login_lookup_policy.sql` — a second,
  additive PERMISSIVE RLS policy (`users_login_lookup`,
  `sessions_login_lookup` for SELECT, `sessions_revoke_lookup` for DELETE)
  that opens row visibility only when `current_setting('app.current_org',
  true) IS NULL`. Postgres ORs multiple PERMISSIVE policies together, so
  `tenant_isolation` from Task 5 is unchanged once org context is set;
  `FORCE ROW LEVEL SECURITY` from `0011_tenancy_rls.sql` remains in effect
  on both tables. Verified end-to-end against the real `fides_app` role
  (socket-level auth, not a session-variable trick): login, resolve, and
  revoke all now work, org B's rows stay invisible once org context is set
  to org A, and a revoked session row is actually deleted (checked as the
  `fides` superuser afterward, which bypasses RLS). Did not add the
  `OR current_setting(...) = ''` defensive clause the brief suggested:
  `AppStore._connect()` opens a brand-new `psycopg.connect()` per call, so
  the "stale `''` from a prior transaction" scenario cannot occur in
  AppStore's real connection lifecycle — verified directly (`NULL`, not
  `''`, on a fresh connection). Regression test:
  `TestAuthTenancyUnderRealRLS` in `tests/test_auth_tenancy.py`.

- **org-scope-appstore-modules Task 8**: `frameworks`/`framework_requirements`/
  `controls` kept a global TEXT primary key on `id` even after migration
  0011 added `org_id` + RLS, so two orgs cannot both seed a row literally
  named `pci-dss-4`. Rather than a composite-PK migration cascading through
  every table with an FK into these three, `sync_catalog` (in
  `seed_compliance.py`) now namespaces every catalog row id it writes with
  `::{org_id}` (e.g. `pci-dss-4::<org uuid>`); `code`, the human-facing
  catalog identifier, is unaffected. This is a workaround, not a fix: a
  future task should replace it with a real composite-key migration
  (`(id, org_id)` on all three tables, with matching composite FKs on
  `control_documents`, `control_policies`, `audits`, `risk_controls`,
  `information_requests`) so catalog row ids can go back to being
  human-readable.

- **org-scope-appstore-modules Task 14**: `trust_center` had the identical
  class of bug as Task 8's catalog tables, but with a real fix instead of a
  workaround. `trust_center.id` was still the table's actual PRIMARY KEY (a
  fixed literal, `'default'`) after migration 0011 added `org_id` + RLS,
  unlike `org_settings` which got a proper `UNIQUE(org_id)` fix in that same
  migration -- two orgs both inserting `id='default'` would collide. Fixed
  via `src/appstore/migrations/0015_trust_center_per_org.sql`: drops
  `trust_center_pkey`, adds `UNIQUE (org_id)` as
  `trust_center_one_row_per_org`, mirroring `org_settings`' shape exactly.
  Safe against existing data -- no FK anywhere references `trust_center.id`
  (only `trust_center_items` exists, itself org-scoped separately), and
  every environment's `trust_center` table only ever held the single
  pre-tenancy row before this migration ran.

- **org-scope-appstore-modules plan (Tasks 1-18), CLI breaking change**:
  `src/appstore/cli.py`'s `seed`, `purge`, `create-admin`, and `sync-catalog`
  commands now require an explicit `--org <id>` argument (Task 2); an org
  must already exist (create one first with the new `create-org <name>`
  command, which prints the new org's id). This is a deliberate breaking
  change to ops tooling, not a bug -- every one of those commands now
  operates on real, org-scoped Postgres tables where "which org" is no
  longer implicit. `passwd` and `status` are unchanged (global lookups by
  email / migration state, neither is tenant-scoped). README.md, RUNBOOK.md,
  and `docs/ai/REPOSITORY_MAP.md` were updated in the final whole-branch
  review to reflect the new required flag and the `create-org` bootstrap
  step.

- **framework-agnostic-catalog-soc2 plan (Tasks 1-8)**: the catalog is no
  longer a single `controls_catalog.json` file. It moved to `catalogs/`
  (`pci_dss.json`, `soc2.json`, and an `index.json` listing both), and
  `src/catalog.py`, `src/runner.py`, `src/dashboard/app.py`, and
  `src/appstore/seed_compliance.py` were all generalized to load, run,
  aggregate, and seed every shipped catalog by default rather than assuming
  PCI DSS is the only one. SOC 2 (Common Criteria + Availability, 37
  controls) got real content, not a stub: the same six registered check
  modules that evidence PCI controls are reused for SOC 2 controls under
  their own control ids (CC6.1/CC6.2/CC6.3/CC6.6/CC6.7/CC8.1; CC6.9 maps to
  the declared-only `entra_password_policy` module, same as PCI 8.3.6).
  `AGENTS.md`'s truth-boundary and catalog-source-of-truth bullets were
  updated to name both catalog files and both frameworks' control ids per
  check module. Deliberately out of scope: the shipped frontend
  (`frontend/dist`) still has no UI to switch which framework's dashboard it
  requests -- `GET /api/dashboard?framework=` works server-side but nothing
  in the frontend calls it with anything but the PCI default. That is the
  next open item, not a regression of this plan.

- **org-scope-evidence-store plan (sub-project 3a, Tasks 1-7), complete**:
  the evidence pipeline moved off the standalone `src/storage/` SQLite
  subsystem (now deleted entirely) and onto org-scoped Postgres tables in
  `src/appstore/evidence.py` (`check_runs`/`evidence_snapshots`, RLS-enforced,
  same database as every other app table); `src/runner.py`'s CLI gained a
  required `--org <id>` flag. Along the way, fixed a real cross-org evidence
  leak: `src/api/routes.py`'s `build_monitoring_view` now calls
  `evidence.latest_by_control(request.store, request.actor.org_id)` scoped to
  the caller's own org, instead of reading unscoped evidence. `data/evidence/`
  filesystem snapshots are no longer written. Four long-stale, partly-skipped
  test classes in `tests/test_mvp.py` were rewritten/un-skipped against the
  current architecture (Task 6). Final combined verification:
  `tests/test_mvp.py` + `tests/test_evidence_store.py` +
  `tests/test_routes_monitoring_view.py` = 43 passed, 0 failed, 0 skipped.
  Sub-project 3b (per-org connector credentials) is next, not yet specced.

- **org-scope-connector-credentials plan (sub-project 3b, Tasks 1-8),
  complete**: connector credentials (client id/secret, tokens) for the three
  registered checks (`entra_mfa_coverage`, `github_branch_protection`,
  `cloudflare_tls_minimum`) move from `config.yaml`'s global `entra:`/
  `github:`/`cloudflare:` blocks to per-org rows in Postgres, matching the
  same tenant model as everything else in sub-project 3a. Secrets are
  pgcrypto-encrypted at rest with a passphrase resolved from an environment
  variable named by `storage.connector_secret_key_env_var` (default
  `FIDES_CONNECTOR_SECRET_KEY`) via `src.config.resolve_connector_passphrase`
  -- never a literal in `config.yaml`, matching every other secret in that
  file. `src/appstore/connectors.py` holds the store; admin-only API routes
  and three CLI commands (`connector-set`/`connector-status`/
  `connector-clear`) manage it; secrets are write-only and returned masked.
  `src/runner.py` and the registry resolve each provider's client per org, and
  a provider with no configured credentials does not stop the run -- the
  affected check records visible `check_failed` evidence naming the missing
  connector, same contract as the old env-var-missing case. The `entra:`/
  `github:`/`cloudflare:` blocks in `config.yaml` are retained but now read
  only by `--demo` runs. Task 4's config-key name
  (`storage.connector_secret_key_env_var`) needed no reconciliation in this
  closeout task; it was only added to `config.example.yaml`/
  `config.prod.yaml`, which had not caught up yet. One real regression was
  found and fixed during this task's full-suite verification:
  `tests/test_cli_connectors.py` (from an earlier merged task) relied on the
  ambient `FIDES_CONNECTOR_SECRET_KEY` shell env var for its pgcrypto
  passphrase rather than setting it itself, so it failed wherever that var
  is unset; fixed by patching the env var in the test's own `setUp`. Beyond
  that fix, no new failures surfaced past the pre-existing, already-
  documented `test_compliance.py` sqlite-tempfile-DSN failures.

## 2026-09-06: connector-credentials final review fix wave - a stored row must have a secret

- **Decision**: `build_client` (`src/integrations/registry.py`) treats a
  `connector_credentials` row with no secret set the same as no row at all -
  both raise `ProviderNotConfiguredError` rather than falling through to a
  provider's env-var construction path. Root cause: a config-only save (e.g.
  a GitHub org name saved with no token, which the admin UI makes easy to do
  by accident) left `_secret_value: None`, and every `_build_*` function
  interpreted that as "use the server process's env var instead" - letting
  one org's check silently run against a different org's (or the demo
  deployment's) vendor account. `provider_configured` inherited the same bug
  (its org-scoped branch trusted `build_client` not raising as proof a
  secret existed, which was false pre-fix) and is fixed by the same guard.
- **Decision**: `connectors.set_credentials` now requires a non-empty
  passphrase before encrypting a *new* secret (`ValidationError` if not),
  closing a gap where an unset `FIDES_CONNECTOR_SECRET_KEY` env var silently
  encrypted every org's secrets under an empty string. Read paths and
  config-only writes stay permissive by design - only the "encrypt a new
  secret" path is guarded, so admins can still inspect what's stored (see
  next decision) and edit non-secret config with no passphrase configured.
- **Decision**: `connectors.get_status` now tolerates a wrong/rotated
  passphrase per-row: on a decrypt failure it rolls back and retries the
  whole query with hints skipped, rather than 500ing the entire Connectors
  page because one row's stored secret doesn't decrypt under the current
  passphrase.
- **Resolved (same-day follow-up, commit `0faf1e0`)**: the review that
  produced the four decisions above parked one Moderate finding as
  non-blocking rather than triggering a second fix wave --
  `connectors.get_credentials_for_check` (the check-execution path) had the
  identical unguarded `pgp_sym_decrypt` that `get_status` (the read path)
  was just fixed to tolerate, so a wrong/rotated passphrase still raised an
  uncaught `psycopg.errors.ExternalRoutineInvocationException` through
  `build_client`/`provider_configured` into the dashboard's Integrations
  tile, for any org that actually had a secret stored. Fixed with the same
  try/rollback/retry-without-decryption pattern once the user asked to
  proceed with the parked follow-up; a decrypt failure now yields
  `_secret_value: None`, which `build_client`'s existing guard already
  turns into a normal `ProviderNotConfiguredError`/`check_failed` state.
  Also narrowed both this and `get_status`'s exception catch from bare
  `except Exception` to the specific
  `psycopg.errors.ExternalRoutineInvocationException`, per the review's own
  note that the broader catch was a deviation.

## KLR-076: Policy Builder's Generate action persists real draft policies

- Date: 2026-09-06
- Status: Accepted
- Refines: KLR-054 (moves Policy Builder off the "local prototype" list)
- Decision: `PolicyBuilderPage.tsx`'s Generate action now calls the
  existing, unmodified `createPolicy` API once per selected template,
  independently via `Promise.allSettled` so one template's failure cannot
  block the rest, with a per-row created/pending/failed status and a Retry
  button on failure. Each of the 8 templates in `policyTemplates.ts` gained
  a `controls: string[]` field mapping it to real PCI/SOC 2 catalog control
  ids, distinct from the pre-existing, informal `mappedControls` display
  field. `origin` is deliberately never passed to `createPolicy`, so a
  builder-created policy is indistinguishable from any other user-created
  one; passing anything other than `'sample'`/`'user'` would also be
  rejected outright by the `policies.origin` column's own
  `CHECK (origin IN ('sample', 'user'))` constraint.
- Reason: the builder previously only held generated policy text in local
  React state with copy stating Fides "does not store them server side
  yet" - an honest label for a real gap, but one KLR-054 flagged for future
  work. `createPolicy` already existed and enforces the full policy
  lifecycle (KLR-022), so the fix was wiring the builder to it, not
  building new persistence. Per-template independence matters because a
  multi-template Generate action where one bad template's failure silently
  drops the rest would be a worse regression than the local-only preview it
  replaces.

## KLR-077: The seven remaining prototype surfaces persist, and none invents a state

- Date: 2026-09-25
- Status: Accepted
- Refines: KLR-054 (closes its list of local prototype surfaces), KLR-067
- Decision: AI inventory, roadmap, assets, custom test definitions, reports,
  privacy processing activities, and saved integrations are stored in Postgres
  (migrations 0019 to 0025, org-scoped with FORCE RLS, granted to `fides_app`)
  behind `/api/v1`, one domain module each, every mutation through
  `AppStore.write()`. Each follows the existing gate style: derived facts, a
  `can` block with reasons, and rules enforced server side.
  - AI systems: approve only from review, by an approver who does not own the
    system, with every approval gap closed; editing a governed field on an
    approved system withdraws the approval.
  - Roadmap: progress is derived from linked controls and never typed; a
    milestone completes only when its dependencies are complete and its
    controls implemented; blocking needs a note; dependency cycles refused.
  - Assets: nothing is discovered or synced, so the page makes no coverage or
    live-sync claim; attention reasons are derived; leaving scope needs an
    approver and a reason.
  - Custom tests are definitions only: no result column, always "not run",
    Run disabled, because no check module executes them.
  - Reports are built at request time from the same domain modules the pages
    read, exported as CSV or JSON (no PDF renderer exists), each run kept for
    re-download, sample rows marked by an `origin` column; the audit trail
    export is admin-only. Cadence controls were removed: nothing schedules.
  - Privacy: activation needs purpose, lawful basis, subjects, categories,
    locations, retention, an owner, and a current linked assessment document
    for special category data or legitimate interests; an edit that opens a
    gap returns an active record to draft.
  - Integrations: connector state comes only from `/api/integrations`; the
    directory's demo `status`, `systems`, and `resources` fields were deleted,
    as were the simulated setup, disconnect, resource scope, and activity
    panels. Bookmarks are per person.
- Reason: KLR-054 left these surfaces visibly identical for every login with
  nothing persisted, and several stated things that were not true (94% coverage,
  "Live sync", six "connected" integrations, local tests turning "passing").
  The truth boundary forbids that, so each one was built on the same
  persistence pattern as the rest of the product rather than relabelled.
- Consequence: workspaces seeded before these migrations show empty registers
  until records are added or `samples seed` is re-run.


## KLR-078: Premium design layer, Figtree, and preloaded navigation

- Date: 2026-09-26
- Status: Accepted
- Supersedes: the visual language of KLR-057, KLR-059, KLR-060, and KLR-062
  (Inter plus Bricolage, Monday-style solid status pills, KLR-060 blue)
- Decision: Figtree Variable (OFL 1.1) is the single UI and display font. The
  look is an obsidian navigation rail beside a cool gray canvas of white
  surfaces, near-black primary buttons (inverted light in dark theme), cobalt
  for brand and focus, lime only on one dark `KpiTile feature` per page.
  Buttons, badges, and statuses are rounded rectangles, never pills; no cream
  backgrounds, italic heading accents, monospace labels, numbered section
  labels, or uppercase micro labels. The layer lives in
  `frontend/src/styles/foundation.css` (shell and primitives) and one file per
  page group in `frontend/src/styles/pages/`, loaded after `styles.css` from
  `main.tsx`. New primitives: `Button loading`, `Switch`, animated `Tabs` and
  `SegmentedControl`, `ErrorBoundary`, `trackSpotlight`, className on
  `Drawer`/`Modal`. Navigation: `frontend/src/routes.ts` preloads a page's
  chunk on link hover or focus and every chunk when idle, and routes no longer
  wait on an exit animation. A top progress bar reflects in-flight queries and
  mutations. Production builds ship without source maps.
- Reason: the user asked for a premium redesign with a font in the family
  Shopify and Monday.com use, fast navigation, and richer motion. The topbar's
  hardcoded "Evidence sync complete" was removed as an invented state, and the
  command palette's advertised arrow keys now work.
- Consequence: old page rules in `styles.css` are overridden, not deleted; a
  later cleanup can fold them. `AGENTS.md` names Figtree as the font (updated
  2026-09-26).

## KLR-079: Visual review uses a dev-only design preview built on the test fakes

- Date: 2026-09-26
- Decision: Pages are visually verified through `?preview=1` on the Vite dev
  server, which swaps `window.fetch` for the same in-memory fakes the Vitest
  suite uses (`frontend/src/test/fake*.ts`) plus sample payloads in
  `frontend/src/dev/`. It loads only through a dynamic import inside
  `if (import.meta.env.DEV)` in `main.tsx`, awaited before React renders, and a
  fixed corner label reads "Design preview: sample data".
- Reason: agents may not type passwords, and a second set of fixtures would
  drift from the API shapes the fakes already mirror.
- Consequence: the fakes must stay importable in a browser, so none may import
  `vitest`; actor state lives in `src/test/actingAs.ts` and `fakeSession.ts`
  re-exports it. New API endpoints need a fake route (or a preview payload) or
  the preview logs a 404 warning for them. Preview output is never evidence.

## KLR-080: Authorization becomes a permission catalog with per-org roles

- Date: 2026-09-29
- Decision: Replace `may_author`/`may_approve`/`is_admin` with
  `resource:action` permissions checked centrally (`Actor.can/require`, and a
  `permission=` argument on `router.add` that fails closed, with a test that
  every `/api/v1` route declares one). Roles are permission sets: five system
  roles (admin, approver, owner, employee, new read-only auditor) plus per-org
  custom roles stored in Postgres with RLS. Employee reads narrow to policies,
  own work, and published Trust Center content. `owner` stays org-wide.
- Reason: reads were ungated, `owner` and `approver` could not be split by
  sensitive action, and PCI/SOC 2 buyers need a read-only auditor. Phasing
  keeps behavior identical until the read restrictions land.
- Consequence: permission keys are a stable contract once custom roles exist.
  Design and phases in
  `docs/design/specs/2026-09-29-authorization-design.md`. Supersedes the
  "four roles" limits stated in KLR-055/056 and RUNBOOK once built.
- Phase 2 addendum (2026-09-29): permissions live in one table,
  `src/api/route_permissions.py`, not on each `router.add`; the real router is
  strict, so a new route without an entry fails at startup. Route-level
  enforcement is authoritative; in-module `may_author`/`may_approve` stay as
  defense in depth until phase 4 swaps them for `can()`. Regenerating
  `tests/golden/route_access.json` is allowed only after reviewing the diff
  and confirming no role gained access unintentionally.
- Phase 3 draft (2026-09-29): narrow reads and the auditor role are specified
  in `docs/design/plans/2026-09-29-authorization-phase3.md`, pending the
  user's read-scope decisions. Routes served outside the router (`/api/dashboard`,
  `/api/integrations`, `/api/checks/run`) must call `_permit` in `app.py`; the
  strict route table cannot see them.
- Phase 3 built (2026-09-29, user chose the plan's defaults): employee reads
  narrowed, read-only `auditor` added (migration 0026), auditor cannot see
  vendors, people, answers, or reports but reads the whole audit log (so vendor
  change events are visible). Access requests are external inquiries and are
  closed to employees. The frontend gates only cosmetically and treats a
  session without a `permissions` list as unrestricted. Reconsider giving
  auditors vendor read (SOC 2 CC9.2, PCI 12.8) before real audits.
- Phase 4 built (2026-09-30, user chose the plan's defaults): system roles stay
  in code and only custom roles are stored (`roles`, migration 0027; triggers
  guard `users.role` and refuse deleting an assigned role); `roles:manage` is
  admin-only by default; any permission may go in a custom role, bounded by
  no escalation (grant or edit only what you hold, manage only users whose role
  you could assign); built-in roles are not editable, "Duplicate as custom
  role" instead; no sample custom role. Owners and approvers also hold the
  narrow `read_own`/`read_published` keys so escalation is a plain subset test.
  This closed a real hole: `people.update_person`/`create_person` let an owner
  set any role, admin included. Report generate and run download routes moved
  to `reports:write`, which the module always required.
- Addendum (2026-09-30): Personnel carries the Users page guards. A role
  change through `PATCH /people` and completing offboarding (`active = 0`)
  refuse the last active admin (`admin.active_admin_count`, which now locks
  the admin rows so concurrent demotions queue), and starting or completing
  offboarding calls `require_manageable`, so an owner cannot deactivate an
  admin.

## KLR-081: User rows never leave the server with credential columns

- Date: 2026-09-30
- Decision: every users row that can reach an API response goes through
  `store.public_user()`, which drops `password_hash`, `sso_subject`,
  `failed_login_count`, and `locked_until` (`USER_SECRET_COLUMNS`). New code that
  returns users must use it or select explicit columns.
- Reason: `store.users()` (behind `GET /api/v1/users` and the user list in every
  `GET /api/v1/session`), the admin user responses, and Personnel records sent
  whole rows, so any signed-in user received every account's password hash.
  Found by the access-review sub-agent, fixed in `46cf7cb`.
- Consequence: `tests/test_no_secret_fields.py` sweeps every GET route and the
  user mutations for those column names and the real secret values.

## KLR-082: Readiness history is a recorded copy, never the current value

- Date: 2026-09-30
- Decision: refines KLR-024. Current readiness is still derived on every read.
  `readiness_snapshots` (migration 0029) keeps a dated copy of that same figure
  (`controls.framework_summary`) per org, framework, and UTC day, written after
  each check run (trigger `check_run` or `demo_check_run`) and by the
  `snapshot-readiness` CLI (`scheduled`). It is read only for the trend chart,
  behind `frameworks:read`, the same permission as the headline figure.
- Consequence: the chart's last point can trail the headline until the next
  run or snapshot; the card shows the recorded date. Snapshots taken while an
  org holds seeded sample records reflect them, and `samples purge` does not
  remove them.

## KLR-083: The public Trust Center is the only unauthenticated data route

- Date: 2026-09-30
- Decision: `/trust/{slug}` (API `GET /api/v1/public/trust/{slug}`, migration
  0028 adds `trust_center.slug` and the `trust_center_public_lookup` policy)
  runs as a visitor actor with no user, org, or permissions, so a handler bug
  fails closed. The payload is an explicit field list built over `public_view`
  (no ref ids, org ids, emails, or user names). Unknown, malformed, and
  unpublished addresses all return the same 404 body. Slugs are global and
  unique. A 200 is cacheable for 5 minutes.
- Consequence: any new public route needs its own review; it must not reuse
  `Actor.system()`. Rate limiting and non-localhost serving are not built.

## KLR-084: SSO group-to-role mapping follows the identity provider

- Date: 2026-09-30
- Decision: a provider's optional `role_mapping` block (groups claim, ordered
  exact-match rules, optional default) sets the role at every SSO sign-in, so
  the IdP stays the source of truth. The mapping is operator configuration,
  not an in-app actor, so the no-escalation rule does not apply to it. It
  never creates an account, never grants a role unknown to the org, applies
  nothing when the block is malformed, and never demotes the last active
  admin. Every change and every skipped entry is audited. Groups come from
  userinfo only.
- Consequence: Entra ID group support needs id_token claims or Graph, and
  first-time signup still needs a decision about which org a new user joins.

## KLR-085: Notifications are derived on read; the digest reuses them

- Date: 2026-09-30
- Decision: `GET /api/v1/notifications` (authenticated, any role) asks each
  register one question, only when the actor may read it, and shapes the
  rows into `{id, kind, title, detail, href, due_at, severity}`. Nothing is
  stored, so an item disappears as soon as its record is resolved. Each
  overdue or expiring state comes from the owning module's helper, so the
  bell matches the page it links to. `cli send-digests` mails the same list
  through the shared `mail.send_mail`; the audit event holds counts only.
- Consequence: there is no read or dismissed state. The Access requests
  sidebar badge now counts only for people who can decide requests.

## KLR-086: Evidence files are content-addressed on local disk behind a two-call store

- Date: 2026-09-30
- Decision: `POST/GET/DELETE /api/v1/documents/{id}/files[/{file_id}]`
  (`documents:write` to add or remove, `documents:read` to download, so
  auditors can download). Migration 0030 adds `document_files` under RLS; the
  app role may insert and delete rows but never update one. `file_store.py`
  exposes only `put(org_id, bytes)` and `open(org_id, sha256)`, so object
  storage can replace local disk later; no client input becomes part of a
  path. Downloads are attachments with `nosniff` and a sandbox CSP, and are
  refused on a checksum mismatch. Removal is for drafts only, and stored bytes
  are never deleted.
- Consequence: retention and external object storage are still open. The
  upload body is base64 JSON, so the per-route body limit (about 13.4 MiB)
  sits above the 10 MiB file limit.

## KLR-087: Vendors hold their own assurance files, and a current report can pass the assessment gate

- Date: 2026-09-30
- Decision: `vendor_files` (migration 0031) stores uploaded vendor documents
  through the shared `uploads.py` checks and `file_store.py`. Routes
  `POST/GET/PATCH/DELETE /api/v1/vendors/{id}/files[/{file_id}]`
  (`vendors:write` to change, `vendors:read` to download). The app role may
  update only `valid_until`; the kind, title, and file never change. SOC 2 and
  ISO 27001 reports must carry a date, and the one valid the longest sets the
  vendor's `assurance` status. A newer document of the same kind
  supersedes an older one. The KLR-035 gate now also accepts a current
  uploaded SOC 2 or ISO 27001 report; pen test letters do not count.
- Consequence: `vendor_documents` (linked evidence documents, 0004) and
  `vendor_files` (uploaded files) are different things, shown as "Linked
  evidence" and "Documents" on the page.

## KLR-088: The runtime role never holds TRUNCATE, TRIGGER, or REFERENCES

- Date: 2026-09-30
- Decision: migration 0032 revokes all three from `fides_app` on every table.
  `GRANT ALL` had given it TRUNCATE on 56 tables, and TRUNCATE bypasses both
  row-level security and the `REVOKE UPDATE, DELETE` that keeps audit_events
  and evidence_snapshots append-only. `tests/test_db_privileges.py` checks the
  catalog: none of the three on any table, no UPDATE on the append-only
  tables, and no DELETE on those or on check_runs (which may UPDATE its own
  status, 0017).
- Consequence: new migrations grant explicit privileges instead of `ALL`. The
  live dev database gets this only once migrations are applied to it.

## KLR-089: Personnel CSV import is all-or-nothing and never changes a role

- Date: 2026-09-30
- Decision: `POST /api/v1/people/import` (`people:write`) takes
  `{csv, dry_run, update_existing}`, validates every row with the same helpers
  as `create_person` (now shared: length limits, employment type, case-
  insensitive email), applies no-escalation per row as a row error, and commits
  in one transaction only when no row has an error. Existing people are
  skipped unless `update_existing`, which touches profile fields only, so an
  import can never change a role or deactivate anyone. One `person.import`
  audit event with counts.
- Consequence: `create_person` now refuses over-long fields and unknown
  employment types with a 422, and an email held by another org is a 409
  (it was a 500). A dry run cannot see another org's emails, so that case is
  caught only at commit.

## KLR-090: The compliance calendar is the bell's org-wide sibling

- Date: 2026-09-30
- Decision: `GET /api/v1/calendar` and `/api/v1/calendar.ics` (both
  `AUTHENTICATED`, range required, at most 400 days) ask nine registers for
  their dated items, each only when the actor may read that register
  (`tasks:read_own` sees own tasks only). Every status comes from the owning
  module's helper (`access.expiry_state` and `roadmap.due_state` were
  extracted for it), so the calendar agrees with each page. Nothing is stored.
  Drafts, closed items, and submitted requests are left out. Events link to
  the register page, because no page supports record deep links yet.
- Consequence: a subscribable feed needs token auth, which is not built.
  Calendar is a top-level sidebar entry (13 rows, one more than KLR-069
  counted), so a custom role without Compliance access still gets it.

## KLR-091: The public landing page claims only what the code proves

- Date: 2026-10-07
- Status: Superseded by KLR-109 for the page itself (the console no longer serves
  it); the rule that public claims are tested against the code lives on in the
  `site/` truth tests.
- Decision: `/welcome` (always) and a signed-out `/` render
  `LandingPage.tsx`, a frontend-only marketing page outside the console shell
  with no API call; every other signed-out path still shows sign-in. Its
  concept is "show your work": a ledger-style editorial layout that states what
  is automated (the six registered checks), what the team tracks, and what
  people decide. No customer logos, testimonials, ratings, time-saved figures,
  AI claims, or certification claims; illustrative UI is labeled "Sample
  record". Counts and check pairings live in `frontend/src/lib/landingFacts.ts`
  and `landingFacts.test.ts` asserts them against `catalogs/*.json` and
  `src/runner.py`'s `CHECK_REGISTRY`.
- Reason: The user asked for a landing page informed by Vanta, Drata, and
  similar GRC sites but distinct from them. Competitor pages share logo walls,
  badge stacks, teal card grids, and AI and hours-saved claims; Fides
  differentiates on honesty about automation boundaries and evidence provenance.
- Consequence: adding a check, framework, or control changes the landing facts
  test, which fails until `landingFacts.ts` is updated. No contact or demo flow
  exists, so the page offers only "Sign in" and in-page anchors.

## KLR-092: Backend tests clone a migrated template database; CI Postgres runs without durability

- Date: 2026-10-07
- Status: Accepted
- Decision: Backend CI runs Postgres on tmpfs with fsync, synchronous_commit,
  and full_page_writes all disabled; per-test schema setup clones a pre-migrated
  `<dbname>_template` database (keyed by SHA-256 fingerprint of migrations;
  advisory lock; DROP ... WITH (FORCE) then CREATE ... TEMPLATE if the
  fingerprint changes). ~109 test call sites switched from `fresh_database()`
  to `migrated_database()`, except `tests/test_db_privileges.py` which retains
  `fresh_database` for migration-inspection tests. CI backend job: 714 tests OK
  (skipped=4) in 1404s total, ~24 min job time (down from 41.7 min baseline).
- Reason: Initial CI backend run timed out at 41.7 min of 45 min (slow runner
  disk; ~450 per-test schema drops plus all 32 migrations per test). Template
  cloning amortizes migration cost across tests; tmpfs on a dedicated Postgres
  service avoids disk I/O for test durability (immaterial in CI; evidence
  append-only guarantees are enforced in application code). Parallel sharding
  across matrix jobs remains possible but not implemented (open item).
- Consequence: template database must be explicitly rebuilt when the
  fingerprint changes. CI recreates it automatically; agents get their own
  `FIDES_TEST_POSTGRES_DSN` per task. Parallel runs must use distinct
  `FIDES_TEST_POSTGRES_DSN` values (database names) to avoid contention on the
  advisory lock.

## KLR-093: Product renamed from Fides to NullExpert

- Date: 2026-10-07
- Status: Accepted
- Supersedes: KLR-061 (the product name only; its record of the earlier rename
  stays as history)
- Decision: The product name is NullExpert. Fides, Kelra, and Northstar are all
  rejected and must not be reintroduced. The scope is everything, not just
  copy: product copy and email subjects/From names, the iCalendar PRODID
  (`-//NullExpert//Compliance calendar//EN`), the HTTP server banner and health
  service name (`nullexpert`), every `FIDES_*` environment variable
  (`NULLEXPERT_*`, a clean rename with no fallback to the old names),
  `scripts/fides.sh` -> `scripts/nullexpert.sh`, the pyproject name and console
  scripts (`nullexpert`, `nullexpert-run`), the session cookie
  (`nullexpert_session`), the dev and test Postgres containers, users, and
  databases (`nullexpert-postgres-dev`/`-test`, `nullexpert`, `nullexpert_test`),
  CI, the AI agent definitions, and the docs. The GitHub repository name
  `TCP_Compliance` is unchanged. The runtime role `fides_app` is replaced by
  `nullexpert_app` through migration `0033_rename_app_role.sql`, which
  transfers the role's privileges instead of renaming it (below).
- Historical records keep the old name: applied migrations `0001` to `0032`
  (the runner records versions by filename, and 0011 to 0032 name `fides_app`
  in their GRANT/REVOKE statements), existing entries in this file and in
  `SESSION_LOG.md`, `docs/ai/archive/`, `docs/archive/`, `docs/design/`,
  `scripts/generate_tenancy_migration.py` (it reproduces 0011), and the
  legacy `data/fides_app.db` file name.
- Why 0033 transfers: roles are cluster-wide but privileges are per database,
  and a fresh database in a cluster where an earlier database already ran 0033
  recreates `fides_app` through 0011. `ALTER ROLE ... RENAME` would break every
  other database still using the old name. 0033 therefore creates
  `nullexpert_app` when missing (dev-only password, as 0011 did), then reads
  what `fides_app` holds in the current database from the catalogs
  (`aclexplode` over database, `public` schema, table/view/sequence, column, and
  routine ACLs), grants exactly that to `nullexpert_app`, revokes it all from
  `fides_app`, and attempts `DROP ROLE fides_app`, tolerating
  `dependent_objects_still_exist` (another database still uses it) and
  `insufficient_privilege`. It is idempotent and safe when `fides_app` does not
  exist. Append-only audit and evidence tables, the `check_runs` UPDATE, the
  document and vendor file UPDATE revokes, the `vendor_files(valid_until)`
  column grant, and the TRUNCATE/TRIGGER/REFERENCES revoke all carry over
  because nothing about the grants is hard-coded. RLS policies name no role.
  `tests/test_db_privileges.py` replays 0001 to 0032, runs 0033, and proves the
  new role holds exactly what the old one did and the old one nothing.
- Consequence: Existing sessions are signed out once (the cookie name changed).
  Operators must rename `FIDES_*` environment variables (and the names inside
  `config.yaml`), provision `nullexpert_app` credentials and update
  `storage.postgres_app_dsn`, and run 0033 in every database of the cluster; see
  RUNBOOK "Upgrading from the Fides name". Users seeded before the rename keep
  the password they had; the seed constant is now `nullexpert-dev-only`. Decision
  IDs keep the `KLR-` prefix.

## KLR-094: Production mode and the Docker deploy bundle

- Date: 2026-10-07
- Status: Accepted
- Supersedes: KLR-055 (two environments, one server) and the two-database
  operating model in KLR-054 and KLR-056. The no-auto-seed rule in KLR-054
  stands.
- Decision: The product gains a production mode and a deploy bundle for one
  Linux VM.
  - Environment-driven configuration. `NULLEXPERT_ENV` (or `environment` in
    `config.yaml`) is `development` (default) or `production`; any other value
    stops the server. `NULLEXPERT_DATABASE_URL`, `_APP_DATABASE_URL`,
    `_FILES_DIR`, `_PUBLIC_URL`, `_HOST`, `_PORT`, `_API_ALLOWED_NETWORKS`, and
    `_SMTP_HOST/_PORT/_USERNAME/_FROM/_SECURITY` override `config.yaml` when set
    and not empty. An unusable value raises a `ConfigError` instead of being
    ignored, so a typo cannot leave a deployment in development mode. A
    deployment needs no `config.yaml`; only SSO providers still come from an
    `sso:` block (mounted from `deploy/config/`). `config/config.prod.yaml` and
    `--prod-config` are gone: one server serves one configuration, and separate
    orgs inside a database are isolated by row-level security.
  - Startup validation (`src/production.py`). Production exits non-zero, before
    any migration or listener, unless the public URL is `https://`, both
    database URLs are explicit (not the built-in defaults) and carry no known
    development password, the runtime role is neither superuser nor
    `BYPASSRLS`, and the connector encryption key is at least 32 characters. It
    lists every problem at once and never prints a secret. A loopback-only API
    allowlist is a warning, not a failure.
  - A network allowlist replaces the hard-coded loopback check. Every `/api`
    route (including the public Trust Center) accepts only the socket peer
    addresses in `dashboard.api_allowed_networks`, default `127.0.0.1/32` and
    `::1/128`, never a forwarded header. `/api/health` is exempt. The Docker
    bundle lists the proxy's fixed address plus loopback.
  - Hardening. Production sends the session cookie `Secure` and
    `Strict-Transport-Security` on every response. In every mode: a CSP that
    allows scripts from this origin and each inline script by hash, a
    `Permissions-Policy`, `HEAD` support, a health probe that checks the
    database (503 otherwise), no query strings in logs, and a `Content-Length`
    guard (400 for a malformed value, 413 before reading an oversized body).
    Password sign-in refusals (unknown address, wrong password, inactive,
    locked, SSO-only) share one message and one time cost; a lockout is audited
    as `security.account_locked`. An SSO sign-in is refused when the provider
    says `email_verified` is false, and the post-login redirect is a same-site
    path only. Reset and digest links come from `dashboard.public_url`, never a
    request header; production with no SMTP host logs no link and no address.
  - Deployment commands (`src/appstore/cli.py`, owner DSN): `provision-app-role`
    (creates or re-passwords `nullexpert_app`, `NOSUPERUSER`, password sent as a
    SCRAM verifier), `bootstrap` (first org, first admin, and catalog sync;
    refuses once an active admin exists; password from env or `--password-stdin`),
    and `run-daily` (per org: readiness snapshot, digests, purge of expired
    sessions and reset tokens; steps isolated, exit 1 on any failure). It
    replaces the separate `snapshot-readiness` and `send-digests` cron lines,
    which remain for one-off use. `passwd` and `create-admin` gained
    `--password-stdin`. `AppStore.migrate()` holds a Postgres advisory lock so
    concurrent starts take turns.
  - The bundle (`Dockerfile`, `deploy/`, `docs/DEPLOY.md`). One image: a Node
    build stage for the SPA and a Python 3.13 runtime as non-root UID 10001 on a
    read-only root filesystem. Compose runs `db` (Postgres 16), `app`, `proxy`
    (Caddy, automatic HTTPS, the only published ports), `scheduler`
    (`run-daily` at 00:15 UTC), and `backup` (nightly 02:00 UTC `pg_dump` plus a
    files archive, 14 sets kept, `deploy/restore.sh` to restore). A CI `docker`
    job validates the Compose file and Caddyfile, builds the image, and runs
    `deploy/smoke-test.sh` against it in production mode.
  - Removed as dead weight: `config/config.prod.yaml` and the one-time
    generators `scripts/translate_sqlite_migrations.py` and
    `scripts/generate_tenancy_migration.py`. Their output (the migrations in
    `src/appstore/migrations/`) is committed and nothing runs them. KLR-072,
    KLR-073, and KLR-074 keep describing what they did, and the header comment
    of `0011_tenancy_rls.sql` still names the latter.
- Reason: The product only ran as a local development stack. A real deployment
  has to fail closed on development defaults, take its settings from the
  environment, and keep the runtime database role from bypassing row-level
  security, which is the tenant boundary. One VM with Docker is the smallest
  deployment that is still operable.
- Consequence: Known limits of this MVP, all listed in `docs/DEPLOY.md`: a
  single app instance and a single Postgres with no failover; evidence files on
  a local Docker volume with no object storage, so no replicas; files are never
  deleted and there is no retention policy; rate limiting is not in the app
  (accounts lock after repeated failures, but nothing throttles by IP, and stock
  Caddy has no rate limiter, so a WAF, a CDN, or a plugin build is needed);
  backups stay on the VM until copied off it; schedules run in UTC and a missed
  run is not retried; migrations are one-way, so a rollback after a migration
  means restoring a backup. Development is unchanged: `scripts/nullexpert.sh`
  still starts the local stack (API on 8444 and Vite on 8443 by default).

## KLR-095: Demo runs never count as proof; production builds hide local demo surfaces

- Date: 2026-10-07
- Status: Accepted
- Refines: KLR-013 (monitoring separates verified from demo activity), KLR-048
  (the demo switch is one parameter), KLR-052 and KLR-053 (provider state and
  the live-registration boundary).
- Decision:
  - Backend. A check run records its trigger in `check_runs.trigger`; `demo` is
    fiction. `evidence.monitoring_view` (the input to every control and
    framework read, and to the readiness history) now holds only non-demo
    evidence, and `controls._monitoring_state` distrusts a row flagged
    `is_demo` even if one is passed in. A control backed only by demo evidence
    reads as awaiting its first real run: never passing, implemented, or ready.
    Demo results are still available (`evidence.latest_demo_by_control`,
    `is_demo` on every snapshot row), and the dashboard payload shows them
    labeled `demo` while the control stays `not_monitored` and a demo failure
    raises no alert. A real run always wins over a newer demo row. Production
    refuses to record a demo run at all: the HTTP route answers 403,
    `src.runner --demo` exits 1, `run_checks` raises, and CLI `seed` exits 1.
  - Frontend edition switch (`frontend/src/lib/edition.ts`). `demoSurfaces`
    is true when `VITE_DEMO_SURFACES` is exactly `on`, or when it is unset and
    the build is not a production build (`vite` dev and tests). Any other value
    hides them, so a typo fails closed. A production `vite build` therefore drops
    the Tests page (the local demo catalog and its "Run all" button) and the
    custom test definitions managed there, the Monitoring local event stream,
    and the knowledge article about demo data, and the bundler leaves the Tests
    chunk out. `/tests` links redirect to Monitoring, which lists the runs and
    snapshots the server really recorded. The custom test routes and module
    stay in the API (KLR-077); only the interface for them is hidden, because a
    definition that no check module can run is an unfinished feature that a
    customer should not meet.
  - Stale knowledge copy corrected in the same change: the reference articles
    no longer say the registers do not persist, that nothing is stored on a
    schedule, or that connector secrets live in environment variables or
    configuration files (they are per org and encrypted in Postgres), and the
    evidence article now describes Postgres and the runtime role's lack of
    UPDATE and DELETE instead of an "append only database" of JSON snapshots.
- Reason: AGENTS.md's truth boundary says demo content is never audit evidence.
  Before this, a demo run could still turn a control "passing" in the monitoring
  state, and a production build still showed simulated results and a catalog of
  tests that nothing executes. A deployed product must not let fiction count or
  appear as a feature.
- Consequence: In development, demo runs and the demo surfaces still work for
  reviewing the interface, and they are labeled. Describing a check as
  connected or verified still requires a non-demo `check_runs.trigger` row, and
  the Dashboard trend marks days that came from demo runs. A new demo-only
  surface must read `demoSurfaces` from `lib/edition.ts` and nowhere else, and
  load through that module so a production bundle omits it. Tests:
  `tests/test_demo_truth_boundary.py`, `tests/test_http_hardening.py`,
  `frontend/src/lib/edition.test.ts`, and `frontend/src/Edition.test.tsx`.

## KLR-096: SOC 2 catalog is the full 2017 Trust Services Criteria; checks map to many controls

- Date: 2026-10-30
- Status: Accepted
- Supersedes: the 37-control SOC 2 catalog and `entra_password_policy` at CC6.9
- Decision: `catalogs/soc2.json` holds exactly the 61 criteria of the AICPA 2017
  Trust Services Criteria (revised points of focus 2022): CC1.1 to CC9.2, A1.1
  to A1.3, C1.1 to C1.2, PI1.1 to PI1.5, P1.1 to P8.1, each with a category,
  original paraphrased summary and points of focus, and the COSO principle for
  CC1 to CC5. CC6.9 was a NullExpert invention and is removed. Both catalogs use
  `check_modules` (a list); the loader still reads the legacy `check_module`
  and refuses a control that has both. A control the seeder created that leaves
  the catalog is retired (not applicable, exception note, modules cleared),
  never deleted, because evidence is append-only. Five checks were registered:
  `github_org_two_factor`, `github_dependabot_alerts`,
  `cloudflare_waf_managed_rules`, `cloudflare_always_use_https`,
  `intune_device_compliance`. A control is `automatable` only when no human
  judgment is needed; partially checked criteria are `hybrid`.
- Reason: The earlier catalog covered two of five categories and carried a
  criterion that does not exist, and a SOC 2 report can include any category.
- Consequence: AGENTS.md lists 11 registered checks. Auditor-facing text never
  reproduces AICPA wording.

## KLR-097: One check execution, one evidence snapshot per mapped control

- Date: 2026-10-30
- Status: Accepted
- Decision: The runner executes each registered module once per run and records
  one snapshot per catalog control that lists it, with `control_id` set to that
  control (the module's own `CONTROL_ID` no longer decides where evidence
  lands). Latest evidence is keyed by (control, module). A control with several
  registered modules takes the worst state: fail, then check_failed, then stale,
  then not monitored, then pass; it is passing only when every registered module
  has a fresh non-demo pass. Declared-only modules are listed and never change
  state. An unparseable evidence timestamp counts as stale. Control objects
  carry `check_modules` and `checks`.
- Reason: Evidence was stored under hard-coded PCI ids, so SOC 2 criteria never
  received any.
- Consequence: Vendor listing paginates fully and refuses redirects; a page cap,
  an empty population, a rate limit, or an ambiguous permission answer is
  `check_failed`, never a partial pass.

## KLR-098: SOC 2 operating records enforce separation of duties on the server

- Date: 2026-10-30
- Status: Accepted
- Decision: The SOC 2 program (one per org) sets report type, period and
  categories in scope; readiness, DC5 and DC8 exclude out-of-scope categories
  rather than count them as gaps. Separation of duties is enforced in the
  domain modules, under row locks: nobody who edited a system description
  section since its last approval may approve it; lowering an incident's
  severity, reclassifying it, clearing a notification requirement, closing a
  high or critical incident, or reopening a closed one needs
  `incidents:approve`; recording a continuity exercise result needs
  `continuity:approve`, and a failed exercise means "retest needed", not done;
  an access reviewer never decides their own account (matched on id, email,
  name, or email local part), and remediation is confirmed by someone other
  than the decider. Significant changes (DC9) are archived, never deleted.
  Incident references come from a per-org counter that never goes backwards.
- Reason: Auditors sample these records; a control one person can satisfy alone
  is not a control.
- Consequence: The owner role can plan exercises and edit incidents but not
  approve their outcomes.

## KLR-099: Control monitors are proof only over real, passing, non-empty populations

- Date: 2026-10-30
- Status: Accepted
- Refines: KLR-046
- Decision: Monitors (`src/appstore/monitors.py`) are rules evaluated on read
  over the org's own records and mapped to criteria. A monitor proves a control
  only when it is passing, its population is non-empty, and no record in it is
  sample data. A mapped monitor that is failing over real data blocks "ready"
  and the implemented gate, naming the monitor. Failing items from incidents or
  access reviews show only kind and id to viewers without read access to that
  register.
- Reason: Same rule as demo runs: sample or empty data proves nothing, and one
  narrow passing rule must not hide a failing one on the same criterion.

## KLR-100: Only current, real documents and approved policies prove a control

- Date: 2026-10-30
- Status: Accepted
- Refines: KLR-046
- Decision: A linked document proves a control only when it is current, not
  expired, and not sample data; a linked policy only when it is approved or
  published and not sample data. The same rule feeds readiness, the implemented
  gate, and unlink demotion. Controls report `proving_evidence_count` and
  `proving_policy_count` beside the linked counts. SOC 2 framework summaries
  (Frameworks page, public Trust Center, readiness history) exclude categories
  outside the org's SOC 2 program scope when a program exists. A demo run is
  always recorded with trigger `demo`.
- Reason: Sample data proved PCI controls ready, and the Trust Center showed a
  lower SOC 2 figure than the SOC 2 page for the same org.
- Consequence: Seeded sample controls stay implemented but read "unproven". With
  no SOC 2 program, framework summaries still count every category while SOC 2
  readiness counts security only.

## KLR-101: GitHub home moves to the 0xven personal account

- Date: 2026-10-07
- Status: Superseded by KLR-116 on 2026-10-30 (was: Active, superseding the
  repository location in KLR-071)
- Decision: `origin` is now https://github.com/0xven/TCP_Compliance (private,
  the user's personal account). The former `venkatesh-tcp/TCP_Compliance`
  remote is kept read-only as `tcp` for history and its open branches. README
  badge, Dockerfile source label, docs/DEPLOY.md, AGENTS.md, and the
  repository map point at the new repo. (Recorded on the 0xven line as KLR-096
  because the unmerged `wip/production-docs` branch already used KLR-094 and
  KLR-095; renumbered KLR-101 on merge, see KLR-116.)
- Mechanism: the machine's `gh` CLI holds both accounts with `venkatesh-tcp`
  active, and `gh auth git-credential` only serves the active account. A
  repo-local helper scoped to `credential.https://github.com/0xven/TCP_Compliance.git`
  asks `gh auth token --user 0xven` instead, so pushes to origin use 0xven
  without switching the global `gh` account. No token is stored in git config.
- Consequence: GitHub Actions secrets, Dependabot, and branch protection set on
  the old repo do not carry over; recreate them on 0xven if needed. Fresh
  clones on other machines need the same helper or `gh auth switch --user 0xven`.

## KLR-102: Landing page hosted on Cloudflare Pages; console on Azure VM

- Date: 2026-10-07
- Status: Accepted. The landing build path (`frontend/dist-landing`,
  `npm run build:landing`, `VITE_CONSOLE_URL`, `frontend/_headers`) was
  superseded by KLR-109 (standalone Astro site in `site/`) and removed from the
  console by KLR-109's rebuild (commit 99d36c3): the console has no landing page
  and no `/welcome` route, and the public landing lives in `site/` (Worker
  `nullexpert-landing`, `docs/LANDING_DEPLOY.md`). The two deployment shapes
  stand. The `config.prod.yaml` mention below was superseded by KLR-094.
- Decision: The NullExpert product has two deployment shapes: (1) landing page
  (marketing, public, static, no API calls) deployed on Cloudflare Pages;
  (2) GRC console (React SPA + Python API, same-origin cookie auth, CSP, proxy)
  deployed together on an Azure VM behind Cloudflare DNS at an app subdomain.
  Landing build outputs to `frontend/dist-landing/`, built via `npm run
  build:landing` with `vite.landing.config.ts` and a separate entry
  `frontend/src/landing-main.tsx`. Console uses `VITE_CONSOLE_URL` at build
  time to generate correct links into the app. Landing headers file
  (`frontend/_headers`) sets strict CSP (no unsafe-inline, hash-based), HSTS
  max-age=31536000 (without preload/includeSubDomains), and Cloudflare security
  headers. Production console config points `data` paths to a real Postgres
  database on the same VM.
- Reason: Separating static public content from the interactive GRC app keeps
  infrastructure simple (no Node.js on CF Pages, no database connection), reduces
  the attack surface of the landing page (no backend, static serving only), and
  lets the console do real auth/session/database work on a predictable VM with
  full control over the runtime environment. The single app domain reduces the
  credential surface vs. separate domains.

## KLR-103: Catalog origin column marks real catalog content

- Date: 2026-10-07
- Status: Accepted
- Decision: The existing `origin` column on `frameworks` and `controls` marks
  each row's source: 'sample' (seeded by `samples seed` or sample-seed
  bootstrap) or 'catalog' (created by `sync-catalog` from the shipped
  `catalogs/*.json` files). Migration 0034 widens both origin CHECK constraints
  to ('sample','user','catalog') and relabels existing 'sample' rows whose id
  starts with `pci-dss-4-` or `soc2-`; there is no `catalogs` table or
  `catalogs.origin` column. Rows with `origin='catalog'` are never
  deleted by `purge_samples`; only 'sample' rows are purged. The empty ISO
  27001 placeholder framework is created only in sample seed, not in real orgs.
  Dashboard empty state and framework readiness now distinguish between "no
  framework seeded" and "frameworks exist but none lead".
- Reason: The first-run bug in fresh orgs showed an empty Dashboard because
  `seed_compliance` was auto-creating an ISO 27001 placeholder on every org,
  then marking the seeded frameworks with `origin='sample'`. When `purge_samples`
  ran (or was the default), every framework vanished, leaving a broken state.
  Splitting origins lets the product keep a consistent framework set
  (the catalog) while still allowing users to purge their own sample records.
  The ISO placeholder remains useful only as a placeholder in demo/sample
  environments, not in real orgs that will eventually link real controls and
  evidence.
- Amended 2026-10-31 at the KLR-116 merge: the catalog sync refreshes rows
  labelled 'sample' (a database before 0034) or 'catalog', and the SOC 2
  line's retirement of removed criteria (KLR-096) handles either label and
  keeps the row's origin. The ISO placeholder is created by
  `_seed_placeholder_frameworks()`, which only `seed_compliance()` calls. A
  database that already applied 0035 to 0044 applies 0034 on its next start,
  after 0044, because `AppStore.migrate()` applies every file missing from
  `schema_migrations` in filename order (`tests/test_catalog_origin.py`).
  0034's two UPDATEs set no `app.current_org`, so they rely on the migration
  role bypassing row-level security (true for the superuser in dev, tests,
  and `deploy/compose.yaml`). Known gap: a sample purge keeps catalog
  controls, so the six PCI controls the sample seed marks implemented stay
  implemented (shown as unproven) with a deactivated sample owner; resetting
  them in `purge_samples` is undecided.

## KLR-104: CI publishes the tested app image to GHCR; small VMs pull it

- Date: 2026-10-07
- Status: Active. The image path follows the repository that runs CI
  (`ghcr.io/${GITHUB_REPOSITORY,,}` in `ci.yml`), so under KLR-116 it is
  `ghcr.io/venkatesh-tcp/tcp_compliance`; the 0xven path below was the original.
- Decision: the CI `docker` job, after the production smoke test passes on a
  push to master, pushes the same image to `ghcr.io/0xven/tcp_compliance` as
  `latest` and `sha-<7-char commit>` (job-scoped `packages: write`, the
  built-in GITHUB_TOKEN, never on pull requests). `deploy/compose.yaml` reads
  `NULLEXPERT_IMAGE` (default `nullexpert`, built locally), so a VM can
  `dc pull app` + `dc up -d --no-build` instead of building.
- Reason: the deploy VM (Azure B2ats_v2) has 1 GiB RAM; building there is not
  viable, and shipping the exact smoke-tested image is safer than rebuilding.
- Consequence: the package is private; the VM needs a `read:packages` token,
  entered by the user via `docker login ghcr.io`, never stored in the repo.
  Runtime memory still matters: 1 GiB needs swap and leaves little headroom.

## KLR-105: Landing early access requests are emailed by a same-origin Worker via Resend

- Date: 2026-10-08
- Decision: The public landing site gets an early access form. It posts JSON
  to `POST /api/request-access` on the same `nullexpert-landing` Worker
  (`frontend/worker/index.ts`, `run_worker_first = ["/api/*"]`), which
  validates (shared `src/lib/requestAccessValidation.ts`), checks Origin,
  Content-Type, size, a honeypot and a per-IP rate limit, then sends a plain
  text email through the Resend HTTP API with Reply-To set to the visitor.
  Secrets `RESEND_API_KEY` and `CONTACT_TO` live only in Cloudflare; no
  address or key is in the repo. Nothing is stored. CSP moves to
  `connect-src 'self'; form-action 'self'`.
- Reason: nullexpert.com mail is Google Workspace (MX at Google), so
  Cloudflare Email Routing's send_email binding would require taking over MX.
  The user chose Resend over Postmark and Formspree; a server-side call keeps
  visitor data off third-party browser endpoints.
- Consequence: Until the domain is verified in Resend, the sandbox sender
  only delivers to the Resend account owner's address. Verifying adds DNS
  records on a subdomain and must leave the Google MX untouched. Local
  `wrangler dev` needs `--local-upstream 127.0.0.1:8787` or the Origin check
  sees `http://nullexpert.com` and returns 403.

## KLR-106: Public landing page redesigned from scratch around the truth boundary

- Date: 2026-10-08
- Decision: `frontend/src/pages/LandingPage.tsx` and `styles/pages/landing.css`
  were rewritten (user: "I like 0% of the landing page"). Spec is
  `docs/marketing/CLAUDE_DESIGN_BRIEF.md`. Sections: hero with a live sample
  dashboard mockup, frameworks and integrations strip, problem split, truth
  boundary cards, how it works flow, interactive checks table (framework
  filter, expandable "reads / fails when", planned 8.3.6 row), platform bento,
  dark append-only record (the page's one lime moment), Trust Center preview,
  security grid, FAQ, early access form. Evidence Pulse is a shared component.
  Same tokens as the console; buttons, badges, and statuses stay rounded
  rectangles; no numbered section labels; no "continuous" claim (a test
  asserts it). Every product visual is labeled sample or demo data.
- Reason: the brief's honesty rules and the KLR-078 visual language.
- Consequence: the console (`index.html`, app pages) is unchanged and still
  titled "Continuous trust"; the user scoped this work to the public site.
  Only the Home page exists; the brief's other pages (Pricing, About, etc.)
  are not built.
- Superseded for the public site by KLR-109 (2026-10-08).

## KLR-107: The public site is a multi-page site with real paths

- Date: 2026-10-08
- Decision: nullexpert.com becomes a routed site (`frontend/src/site/`,
  react-router `BrowserRouter` in `landing-main.tsx`): `/`, `/product`,
  `/product/evidence` (evidence and artifact management), `/product/checks`,
  `/product/trust-center`, `/frameworks`, `/frameworks/pci-dss`,
  `/frameworks/soc-2`, `/security`, `/pricing`, `/about`, `/resources`,
  `/contact` (the request form), and a 404. Header has Product, Frameworks,
  and Company menus. Pages lazy-load. Workers static assets already serves
  `index.html` for unknown paths (`not_found_handling`), so deep links work.
  The console still renders the home page at `/` and `/welcome` through
  `LandingPage` (`SiteFrame` + `HomePage`); there `SiteLink` points at
  `VITE_SITE_URL` (default https://nullexpert.com).
- Reason: the user wanted a Monday.com-style site where each header item
  opens its own page, more information, and an artifact management page.
- Consequence: page copy was checked against code; corrections made on the
  way: renewing a document overwrites its content (no version kept), and an
  expired linked document still counts as proof (`controls._proof`), so the
  site claims neither. `content.test.ts` ties family counts to the catalogs.
  Placeholder business copy for the user to confirm: pricing terms, "reply
  within two business days", guided setup, founder story wording.
- Superseded for the public site by KLR-109 (2026-10-08). The console's `/` and
  `/welcome` landing described above was removed with it: there is no
  `/welcome` route now.

## KLR-108: The public site adopts the Perch design structure

- Date: 2026-10-08
- Decision: At the user's request ("take complete inspiration" from their
  Perch design language), the public site (`.landing` scope only) moves to
  Perch's structure with NullExpert identity: OKLCH tokens on one neutral hue
  (265) with only lightness moving, three ink levels, cobalt and lime as the
  two brand hues locked per theme, four reserved status colours (pass,
  stale, could not run, fail) whose pills always carry a cause, fluid type
  (`--step-*`, `--data-xl`), Geist Mono (OFL) for every number and label,
  route-style mono eyebrows (`/the problem`), one accent phrase per heading
  in `--accent-2` (colour, not italic), 4pt space, radius by role, three
  depth steps, glass only on the header, menus, and palette, an evidence
  ledger texture instead of terrain, a reference-record instrument in the
  hero, hairline reading strips with provenance, and a ⌘K palette that
  shows parsed chips before acting. Amended 2026-10-08 at the user's request
  ("industry standard" sizing): content max width 1280px, gutters up to
  40px, 16px body, section heads up to 44px, hero h1 up to 60px, 48px large
  buttons. The earlier 1520px and 90px hero read as oversized.
- Supersedes for the public site only: KLR-078's bans on monospace labels,
  uppercase micro labels, pill statuses, and the single lime moment. The
  console keeps KLR-078 unchanged.
- Consequence: `@fontsource-variable/geist-mono` 5.3.0 added (license in
  `public/licenses/OFL-GeistMono.txt`). Old token names are aliased inside
  `.landing`, so page CSS keeps working.
- Superseded for the public site by KLR-109 (2026-10-08).

## KLR-109: Public site rebuilt as a standalone Astro project with tiered claims

- Date: 2026-10-08
- Status: Accepted (deployed 2026-10-08, Worker version ee58de3f)
- Decision: nullexpert.com moves out of `frontend/` into a new `site/`
  Astro project (light "Clean Trust" visual system, Figtree plus Geist
  Mono). Every framework, check, integration, and feature is labeled Live,
  In build, or Roadmap from one claims file, and a truth test fails the
  build if a Live claim is not backed by `catalogs/` and `CHECK_REGISTRY`.
  Headline differentiators: proof-gated status, no fake "connected",
  append-only evidence (all Live), open-source check modules (Roadmap).
  NullExpert is offered hosted on NullExpert infrastructure only; the site
  makes no self-hosting claim. ISO 27001 is In build, CIS v8 Roadmap.
  Forms use a Web-standard core handler with a per-host adapter; the
  Worker `nullexpert-landing` and its secrets are reused in place. The
  console's landing code is removed after cutover.
- Reason: the user wants a startup grade site that wins trust and feedback
  without overclaiming; separation and portability were explicit asks.
- Supersedes for the public site, once implemented: KLR-106, KLR-107, KLR-108.
- Amended 2026-10-30 (KLR-116 merge). The claims were re-synced to the merged
  backend: the site now states 11 Live checks (exactly the `CHECK_REGISTRY`
  modules), 61 SOC 2 criteria, and 128 PCI DSS controls (189 mapped in all).
  `entra_password_policy` is In development and maps to PCI DSS 8.3.6 only: the
  SOC 2 CC6.9 mapping the old claims gave it is gone because KLR-096 retired
  CC6.9. `npm test` in `site/` now excludes `test/dist.test.ts`, which needs a
  build; `npm run test:dist` runs it after `npm run build`, as `site.yml` does,
  and `npm run build` runs the truth and copy tests first (`prebuild`). The
  console has no landing page and no `/welcome` route (commit 99d36c3): `/` and
  unknown paths show sign-in when signed out and go to `/dashboard` when signed
  in.
- Spec: `docs/design/specs/2026-10-08-public-site-design.md` (moved from
  `docs/superpowers/specs/` during the KLR-116 merge; the plan is
  `docs/design/plans/2026-10-08-public-site.md`).

## KLR-110: Public site uses a dark-first "evidence console" theme

- Date: 2026-10-09
- Status: Accepted (built, not deployed)
- Decision: `site/` keeps KLR-109's pages, claims, tiers, fonts, and sizes,
  but its visual system becomes dark first with a light theme through the
  same role tokens (`--surface`, `--solid`, `--band-bg`, and so on). The
  OS setting picks the theme unless the header switch stored a choice
  (`localStorage` key `nx-theme`, applied by `public/theme-init.js`). The
  hero shows an evidence log of the Live checks with labeled sample
  results in place of the product card.
- Reason: the user asked for a cyber-minimalist, high-density terminal look
  that still reads as trustworthy B2B compliance.
- Guard: `site/test/contrast.test.ts` fails the build-time suite if any
  token pair drops below WCAG 2.1 AA, or if the two light blocks diverge.
- Supersedes: KLR-109's "light theme only" visual rule.

## KLR-111: nullexpert.com is a company page for investors and buyers

- Date: 2026-10-11
- Status: Accepted (built on `feat/site-fundraising`, not deployed)
- Decision: `/` becomes the company page: thesis, one Live product with its
  tracks, a Now / Next / Later roadmap, proof of execution, security and
  trust, a founder note, and an investor form (`kind=investor`, firm
  optional). The buyer homepage moves to `/product`. Tier labels read Live,
  In development, Planned (ids unchanged). Execution figures (commits,
  decision records, backend tests, migrations) are read from the repo at
  build time and omitted when unreadable; milestones cite decision numbers
  and a test checks their dates. The founder note states beliefs only: no
  name, background, metrics, logos, or funding until the founder supplies
  facts. Bricolage Grotesque Variable (SIL OFL 1.1) is the display face for
  h1 and h2; Figtree stays the text face. The mobile nav switches below
  1100px, and `public/theme-init.js` adds `html.js` before first paint.
- Reason: the user asked for a fundraising-grade site for seed investors and
  enterprise buyers that shows the problem, an ordered roadmap, shipped
  work, and scale, with no invented traction.
- Supersedes: KLR-109's homepage audience and tier wording; KLR-078's
  "Figtree for display" on the public site only.

## KLR-112: Public site uses Figtree only, a dev-only showcase, and fewer pages

- Date: 2026-10-11
- Status: Accepted (on `feat/site-fundraising`, not deployed)
- Decision: the public site uses Figtree for everything, matching the
  console sign-in page (Bricolage and Geist Mono removed). Sign-in links go
  to `<console>/login`; `PUBLIC_CONSOLE_URL` sets the console origin
  (default https://app.nullexpert.com), and the console redirects a
  signed-in `/login` to `/dashboard`. Pages removed with 301s: about,
  changelog, compare, design partners, glossary, guides, how it works, open
  checks, roadmap, solutions, custom tests. Frameworks kept: PCI DSS, SOC 2,
  ISO 27001, ISO 42001, CIS v8, NIST CSF, NIST SP 800-53, GDPR. A showcase
  mode (`SHOWCASE` in `site/src/data/claims.ts`) renders every claim as Live
  and adds 324 planned checks from `site/src/data/showcase.ts`; it turns on
  only when `import.meta.env.DEV` and `PUBLIC_SHOWCASE=true`, which
  `scripts/nullexpert.sh` sets for its local `site` service. `astro build`
  can never enable it, and a dist test checks that.
- Reason: the user wants the company look of the console sign-in font, a
  leaner site, and a local preview of the full planned catalog that is not
  published.
- Supersedes: KLR-111's Bricolage display face; KLR-109's page list.

## KLR-113: The public site lists names, not detail; detail belongs in docs

- Date: 2026-10-11
- Status: Accepted (on `feat/site-fundraising`, not deployed)
- Decision: the site has 10 pages: home, product, frameworks, integrations,
  security, pricing, contact, privacy, terms, 404. Frameworks and
  integrations render as name tiles (`TileGrid`); integrations show the 16
  in `TOP_INTEGRATIONS` plus a "+N more" count. Per-framework pages, the
  check list, per-integration check detail, and the product subpages are
  removed with 301s. Requirement and check detail is for a future docs
  subdomain (not built; no link until it exists). Home drops the printed
  response headers and keeps four milestones.
- Reason: the user wants a clean, easy-to-scan site in the style of the
  major compliance vendors, with no explanatory bulk.
- Supersedes: KLR-109's check library and framework detail pages.

## KLR-114: Public site visual rules: plain MVP look for laptops and monitors

- Date: 2026-10-11
- Status: Accepted (on `feat/site-fundraising`, not deployed)
- Decision: no slash eyebrow labels (`/products`, `/thesis`); every section
  leads with a plain h2. No Live badge anywhere (`TierPill` renders only In
  development and Planned). No gradient text, glows, or grid background.
  Type: body 16px, lede 18px, h1 up to 48px, h2 up to 34px, h3 17px;
  container 1200px; no character-count caps on headings, so they stay on one
  line when there is room. One card style across pages; hero visual is a
  plain "Latest check results" panel marked Sample data. Header has six
  plain links (hamburger under 900px). Count-up animation removed.
- Reason: the user wants a clean MVP product site, not a decorative AI
  site, that reads well on laptops and monitors.
- Supersedes: KLR-110 and KLR-111 visual details (eyebrows, terminal log,
  gradient accents).

## KLR-115: No Dependabot; CI runs only for changes it can affect

- Date: 2026-10-12
- Status: Accepted
- Decision: `.github/dependabot.yml` is removed and its open PR closed.
  Dependency upgrades are done deliberately by hand. `ci.yml` ignores
  `site/**`, `docs/**`, Markdown, `.claude/**`, and site/issue-template
  workflow files, so site and docs pushes no longer run the 24 minute
  backend suite; `site.yml` still covers the site. Automated security-fix
  PRs stay off; Dependabot alerts (no PRs) are unaffected.
- Reason: bot PRs and full runs on unrelated changes used too many CI
  minutes.

## KLR-116: venkatesh-tcp/TCP_Compliance stays the canonical GitHub home; the 0xven line is merged into it

- Date: 2026-10-30
- Status: Accepted
- Supersedes: KLR-101 (GitHub home moves to the 0xven personal account)
- Decision: `origin` stays https://github.com/venkatesh-tcp/TCP_Compliance
  (private). The private copy at https://github.com/0xven/TCP_Compliance
  (git remote `personal`) is secondary. Its 2026-10-07 to 2026-10-12 work
  (production docs and deploy bundle, catalog origin, GHCR publishing, the
  standalone Astro public site, no Dependabot) is merged into this history on
  branch `merge/0xven-site-work`. The 0xven decisions that were numbered
  KLR-096 to KLR-110 there are renumbered KLR-101 to KLR-115 here, because
  KLR-096 to KLR-100 are the SOC 2 platform decisions on this line; old commit
  messages keep the old numbers. The 0xven history had been rewritten without
  the Claude co-author trailers, so its commits were rebuilt on this history
  with identical trees before merging.
- Reason: one canonical repository, no loss of either line's work, and a
  decision numbering with no collisions.
- Consequence: README badge, Dockerfile source label, `deploy/.env.example`, and
  the deploy docs name the venkatesh-tcp repository. GitHub Actions secrets,
  GHCR packages, and branch protection live on that repository. CI publishes
  `ghcr.io/venkatesh-tcp/tcp_compliance` only after a master push passes there.
- Not switched: nothing in this merge repointed the live deployment. KLR-104
  set the console VM up around pulling `ghcr.io/0xven/tcp_compliance`, and
  Cloudflare Workers Builds (not connected when checked on 2026-10-08) would be
  linked to the 0xven repository if it was connected since. The edits to the
  Dockerfile label, `deploy/.env.example`, and the deploy docs change names in
  files, not running machines. An operator must repoint the VM
  (`docs/DEPLOY.md`, "Using the image CI built") and, if connected, Workers
  Builds (`docs/LANDING_DEPLOY.md`); no record shows either done.
- Merge reconciliation: the public site's claims, its test script split, and the
  console's missing `/welcome` route were reconciled at the merge (KLR-109
  amendment).

## KLR-117: The console picks default frameworks by rule, never by a hardcoded id

- Date: 2026-10-31
- Status: Accepted
- Decision: `frontend/src/lib/frameworks.ts` holds two default rules. The
  Controls library starts on the first framework with any controls
  (`control_total > 0`), so a framework whose controls are all excluded stays
  listable and its controls can be re-included. The Dashboard headline, its
  framework switcher (`useFrameworkSelection({ onlyApplicable: true,
  fallback: 'largest' })`), the Frameworks mapped count, and the first-run
  empty state all use `hasApplicableControls` (`control_applicable > 0`) and
  headline the largest such framework. No framework id is hardcoded in the
  console, because row ids are org-namespaced. `Control.origin` accepts
  'sample', 'user', and 'catalog' (migration 0034, `sync_catalogs`). The 0xven
  line's `lib/leadFramework.ts` is deleted; `frameworks.ts` covers it.
- Reason: `control_applicable` leaves out excluded controls and readiness is 0
  when none apply, so headlining an all-excluded framework would read "0 of 0
  applicable controls ready" while the mapped count says 0. The library must
  not jump to another framework when its last applicable control is excluded.
- Consequence: `frontend/src/App.test.tsx` (all-excluded framework cases and no
  hardcoded `pci-dss-4` request), `FrameworkAgnostic.test.tsx`, and
  `lib/appApi.test.ts` pin the rules.

## KLR-118: The public site counts an integration only for a connector a customer sets up

- Date: 2026-10-31
- Status: Accepted
- Decision: the site's integration and provider counts follow the product's
  connector registry (`PROVIDERS` and `CHECK_PROVIDERS` in
  `src/integrations/registry.py`): three today, Microsoft Entra ID, GitHub, and
  Cloudflare. Intune device compliance is a check read through the Entra
  connector and Microsoft Graph, not an integration. Planned integrations are
  never counted or named as connected (the integrations page description is
  derived from live integrations). The dev showcase adds no Intune provider and
  repeats no setting a live check reads. The ISO 27001 summary carries no date,
  because no ISO catalog exists.
- Reason: the merged site had counted four integrations and named planned
  tools as connected; a vendor name inside a check is not a connector.
- Consequence: `site/test/truth.test.ts` ("claims vs the connectors a customer
  sets up") and `site/test/showcase.test.ts` enforce it, and `site.yml` also
  runs on `src/integrations/**` and `docs/ai/DECISIONS.md`, which the site
  tests read. The console directory keeps a Microsoft Intune entry with no
  connector state. Open founder decision: ISO 27001 is tiered In development
  although no catalog exists; Planned may be more accurate.

## KLR-119: Self-service actions act only on the actor's own records

- Date: 2026-11-20
- Status: Accepted
- Decision: `policies:acknowledge` records only the signed-in person's own
  attestation; nobody, an admin included, may acknowledge an assignment for
  someone else (`policies.acknowledge`). `tasks:complete` covers the actor's own
  security tasks; completing or attaching evidence to another person's task
  needs `tasks:write`, and the attached document must be readable by the actor
  (`documents:read`, or their own upload). The Policies drawer offers Accept
  only on the signed-in person's row.
- Reason: both keys are self-service and held by every role, so any employee
  could forge another person's policy attestation or close their onboarding or
  background check task by id (found in the 2026-11-20 release review).
- Consequence: `tests/test_policies.py` and `tests/test_people.py` pin the
  refusals; `frontend/src/Policies.test.tsx` pins the UI. Task `can.complete`
  flags still ignore ownership; built-in roles that can read others' tasks all
  hold `tasks:write`, so they stay accurate unless a custom role grants
  `tasks:read` without `tasks:write`.

## KLR-120: Browser-signaled cross-site writes and form-encoded sign-ins are refused

- Date: 2026-11-20
- Status: Accepted
- Decision: every POST, PATCH, PUT, and DELETE the browser marks
  `Sec-Fetch-Site: cross-site` or `same-site` is refused with 403 before routing
  (`DashboardHandler._refuse_cross_site_write`). Sign-in refuses `text/plain`,
  `application/x-www-form-urlencoded`, and `multipart/form-data` bodies (415).
  SSO start sets an HttpOnly `nullexpert_sso_state` cookie (path
  `/api/v1/auth/sso`, 10 minutes) and the callback signs in only when its
  `state` matches it. An SSO email claim never re-points an account already
  linked to another subject at that provider. Sessions also end 7 days after
  sign-in regardless of activity, and an admin-set password ends the user's
  sessions.
- Reason: SameSite=Lax does not stop login CSRF (a cross-site form or a
  captured SSO callback URL could sign a victim into the attacker's account),
  and requests with no Fetch Metadata (scripts, the CLI, tests) must keep
  working.
- Consequence: `tests/test_auth.py`, `tests/test_http_hardening.py`, and
  `tests/test_admin.py` pin each rule. Not addressed: SSO accounts still link by
  email across orgs when `email_verified` is absent (Entra userinfo omits it),
  user email and id are unique across all orgs (an existence oracle between
  tenants), password reset timing differs for known addresses, and there is no
  per-IP rate limit. These are listed in `CURRENT_STATE.md`.

## KLR-121: Tests that need the demo seed clone a per-process seeded template

- Date: 2026-11-20
- Status: Accepted
- Decision: `tests/pg_helper.py` gains `seeded_database(dsn) -> org_id`, which
  clones `<test database name>_seeded_template` (the migrated template plus one
  org, "Org A", run through `seeder.seed`). The seeded template is rebuilt once
  per test process, never reused across runs, under the same advisory lock as
  the migrated template. Per-test `setUp()`s in `test_admin`, `test_compliance`,
  `test_people`, `test_questionnaire_import_export`, `test_roles`, and
  `test_trust` use it; tests of the seed itself and `setUpClass` seeds still
  call `seeder.seed` directly.
- Reason: `seeder.seed` takes about 8s (871 new connections, about 11,800
  queries), and 210 tests ran it per test. Local full suite went from 2,280s to
  777s (1,456 tests, 2 skips, 0 failures both runs). The seed stamps dates
  relative to now, so a template kept across runs would make date-sensitive
  tests flaky.
- Consequence: each test process pays one seed (about 8s; once per CI shard).
  Parallel runs still need distinct test database names. Not done: the
  connection-per-call cost in `AppStore` (about half of seed time, also hits
  production requests; needs a reviewed pooling design because the org scope is
  transaction-local), and `_seed_trust_center` recomputing readiness per item.

## KLR-122: The production server is operated through deploy/nullexpert-server.sh

- Date: 2026-11-20
- Status: Accepted
- Decision: `deploy/nullexpert-server.sh` is the operator entry point for the
  Docker Compose deployment (`status`, `start`, `stop`, `restart`, `logs`,
  `backup`, `backups`, `restore`, `update`, `check`, `shell`). It never runs
  `down -v` or prints a `deploy/.env` value; `check` reports names only and
  discards `compose config` output. `update` follows docs/DEPLOY.md (backup
  first, pull or build, health wait), records the running version, and prints
  rollback steps that reset the version before any restore. Its one write to
  `deploy/.env` (`NULLEXPERT_VERSION`) is in place and interrupt-safe.
  `scripts/nullexpert.sh` stays the local development lifecycle script.
- Reason: operators typed raw `docker compose -f deploy/compose.yaml` commands;
  a review found the first draft could report a successful upgrade as failed,
  corrupt the last `.env` line, and give a rollback that re-ran migrations.
- Consequence: tested only with a stub `docker` (tests/test_server_script.py);
  first real use on the VM should start with `check` and `status`.

## KLR-123: Local Python runs from .venv; the dev database is on port 7777 with a volume

- Date: 2026-11-21
- Status: Accepted
- Decision: `scripts/nullexpert.sh` uses `$NULLEXPERT_PYTHON`, else
  `.venv/bin/python`, else `python3`; `install` creates `.venv` (first of
  python3.13 down to 3.9 that passes the pyproject minimum) with
  `psycopg[binary]`, and rebuilds it with `--clear` when its interpreter no
  longer runs. `scripts/dev_postgres.sh` is idempotent: it starts a stopped
  container, creates a missing one, refuses a busy port, and never removes a
  container. Dev: `nullexpert-postgres-dev`, `postgres:16-alpine`,
  127.0.0.1:7777 (`NULLEXPERT_DEV_PG_PORT`), volume `nullexpert_dev_pgdata`.
  Test stays on 5433 without a volume. `src/config.py` defaults and
  `config/config.example.yaml` use 7777; a test keeps them equal.
- Reason: a Homebrew upgrade to Python 3.15 left `python3` without psycopg, the
  old script force-removed both containers (dev data was lost), and port 5432
  was taken by another project's container.
- Consequence: existing checkouts with a `config/config.yaml` on 5432 must
  change it (or keep their own container there). Production is unaffected: it
  rejects the built-in default DSNs.

## KLR-124: Checks run on pull requests; a master push only builds and publishes the image

- Date: 2026-11-21
- Status: Accepted
- Decision: in `ci.yml` the frontend, backend, and context jobs run only on
  pull requests; a push to master runs only the `docker` job (validation, image
  build, smoke test, GHCR publish). The backend runs in two shards instead of
  four. `context.yml` and `site.yml` run on pull requests only. Agents do not
  push, open or update PRs, merge, or start workflows without the
  maintainer's explicit say-so, and verify locally first.
- Reason: the repository is private on the personal account `venkatesh-tcp`, so
  every job spends its Actions minutes. 2026-11-20 to 21: 40 runs, 130 jobs,
  about 464 billed minutes. A master push re-ran checks its pull request had
  just passed (about 25 to 30 minutes per merge), and four shards each paid
  setup and a seed once the suite was down to about 13 minutes (KLR-121).
- Consequence: a commit pushed straight to master (not through a pull request)
  gets no frontend, backend, context, or site checks, only the image build and
  smoke test; run `scripts/nullexpert.sh verify` locally before such a push.
  Each backend shard takes longer (about 41 test files each). Required-check
  names in any branch protection must match "shard 0 of 2" and "shard 1 of 2".

## KLR-125: One control script at the repository root

- Date: 2026-11-21
- Status: Accepted
- Decision: `./nullexpert` is the entry point for local work and the
  production server. It starts the dev database before `start`, `restart`,
  `demo`, `migrate`, `seed`, `samples`, and `dbstatus`; both databases before
  `verify`; stops the services and then both databases on `stop` (data kept,
  `--keep-db` to skip); adds database state to `status`; offers `db
  start|stop|status`, `server <command>` (exec `deploy/nullexpert-server.sh`),
  and `config` (file locations, database host and port only, never values).
  Everything else passes to `scripts/nullexpert.sh`. The existing scripts stay
  where they are and still work alone.
- Reason: start, stop, status, and config were spread across three scripts and
  plain `docker` commands, and forgetting the database step broke `verify`.
- Consequence: tests in `tests/test_root_script.py` (stubbed scripts and
  docker). A missing container is still created only by `scripts/dev_postgres.sh`.

## KLR-126: Public site redesign: the "Shows its work" system, a product-led homepage, and a company page

- Date: 2026-11-21
- Status: built on the working tree, not committed, not deployed
- Decision: `site/` is rebuilt as "Compliance that shows its work". A solid
  mark means proven or checked, a hollow mark means not. Tokens are light-first
  with a dark theme (OS preference by default; the footer switch stores
  `nx-theme`). Layouts are ruled and editorial, not card grids. Figtree is the
  only face. There are 11 pages: `/`, `/product`, `/frameworks`,
  `/integrations`, `/security`, `/pricing`, `/company` (new: why, now, roadmap,
  founder, work with us), `/contact`, `/privacy`, `/terms`, and 404. The
  homepage is product-led (hero, proof, how, product, honesty, cta) and no
  longer holds the investor form, roadmap, founder note, or repository
  statistics; those live on `/company` or are gone. Header: Product,
  Frameworks, Integrations, Security, Pricing, Company, Sign in, Book a demo.
  Motion follows the `site/src/scripts/motion.ts` contract (`data-reveal`,
  `data-reveal-stagger`, `data-count`): nothing is hidden without JS, under
  reduced motion, or in a hidden tab. `/about` redirects to `/company` and
  `/roadmap` to `/company#roadmap`.
- Reason: the user asked for a genuine creative reset of a site that read like
  an engineering project update. Spec:
  `docs/design/specs/2026-11-21-public-site-redesign.md`.
- Supersedes, for the public site only: the KLR-110 visual theme, the KLR-111
  homepage audience and execution section, and the KLR-114 visual rules (h1 up
  to 48px, no motion).
- Unchanged: KLR-112 (Figtree only); the truth rules of KLR-109 and KLR-118;
  KLR-113 names-only, relaxed for the product check table and framework panels.
  The console keeps KLR-078.
- Consequence: `execution.ts` and `execution.test.ts` are removed (the build no
  longer reads git history); `dist.test.ts` checks the new structure and that
  redirect targets exist; `contrast.test.ts` covers the new tokens. A truth
  audit corrected copy: Cloudflare is only DNS for the console, checks run when
  a team starts a run (no schedule; results go stale after 48 h), connector
  states use console labels, and three fails-when texts say "Check failed" for
  empty results. Deploy is a separate decision.

## KLR-127: Lead the homepage with an illustrated evidence record

- Use a labeled MFA record for the introduction. The interactive ledger follows the workflow explanation. Preserve framework mappings from the check data and identify showcase content on local pages. Updates the hero composition in KLR-126.

## KLR-128: Keep the buyer homepage short

- One introduction and illustrated check, followed by three decision links. Framework counts and product detail belong on the corresponding pages. Supersedes the homepage section sequence in KLR-126 and the homepage ledger placement in KLR-127.

## KLR-129: Scope reviewer access to a submitted manifest

An explicitly assigned workspace identity with only `audits:review_assigned` can inspect
and decide prepared requests for its assigned audits. Selection checks tenant, control,
module, collection origin and inclusive UTC observation dates. A submitted manifest
freezes the document metadata and observation reference at submission. The current
organization-wide auditor role remains read-only. A scope exclusion requires a reason.

## KLR-130: Make daily vendor collection optional by organization

Manual is the default. An organization administrator can enable daily collection
for connectors configured in that organization. The scheduler locks per tenant and
labels collection as scheduled. Investigation notes and configurable response windows
are separate from append-only observations and readiness. Demo runs stay excluded from proof.

## KLR-131: Public editorial identity

The Varve public site uses self-hosted Cormorant Garamond for headings and the wordmark, DM Sans for body text, and IBM Plex Mono for readings. Its folded V appears in navigation, favicons and social cards. Burgundy, parchment and copper are decorative colors. Evidence statuses retain their existing meanings.

## KLR-132: Organize the buyer homepage around product workflows

The homepage introduces evidence collection, control review and audit preparation, then lists supported connectors. The landing and product pages omit the instruments catalog. An illustrative record links to the detailed product walkthrough. Public connector claims remain limited to implemented providers.

## KLR-133: India pack regulatory deadlines are data, unverified until counsel signs off

- Date: 2026-11-23
- Status: Accepted (first slice on branch `feat/india-pack`)
- Decision: each regulator reporting duty (CERT-In, DPDP, RBI, SEBI) is a row
  in `regulatory_clock_rules` (migration 0045) with `source_ref`,
  `effective_from`, `verified_on`, and `placeholder`. Seeded rows ship with
  `verified_on` NULL; the API returns `rule_verified: false` and the console
  shows an "Unverified rule" badge on every such clock, plus the line
  "Deadlines are research grade and not yet confirmed by counsel." Clock states
  are derived on read from incident facts (`detected_at`, `noticed_at`,
  `aware_at`), the org's regulatory profile, and append-only filings. DPDP
  consent events are keyed by a server-side per-org HMAC of the subject id; the
  raw id is never stored or returned (migration 0050). Rights-request due dates
  are org policy (default 30 days), not a legal maximum.
- Reason: Indian rules use different triggers and change by notification; a
  law change must be a data edit, and the truth boundary forbids presenting
  research as verified legal fact.
- Consequence: setting `verified_on` needs counsel sign-off recorded outside
  code. SEBI rows stay placeholders until the circulars are read on
  sebi.gov.in. Research notes live in git-ignored `REA/research/`.

## KLR-134: Position the public homepage around buyer reviews

The Varve homepage leads with readiness for customer and audit reviews. Buyers explore evidence, risk and vendor oversight, audit preparation and customer trust, followed by an illustrative India privacy workflow. Framework coverage and connector listings belong on their dedicated pages. This supersedes the homepage connector listing in KLR-132. The legal rule verification boundary in KLR-133 continues to apply.

## KLR-137: Keep the NullExpert console; the Varve rename is withdrawn

- Date: 2026-12-07
- Status: Accepted
- Decision: commit `02c8fba` (the 2026-12-05 rename to Varve, migrations 0051
  and 0052, the sign-in-only console root and the light-only UI, recorded
  there as KLR-135 and KLR-136) is reverted at the owner's request. The
  console is NullExpert again with its login page, `ConsoleWelcomePage`
  landing and dark theme; env vars stay `NULLEXPERT_*` and the script is
  `./nullexpert`. Codex's Varve public site (KLR-126 to KLR-134) is kept.
- Consequence: KLR-135 and KLR-136 do not apply. A local database that ran
  0051 or 0052 has the `varve_app` role and must be recreated or use the old
  `nullexpert-postgres-*` containers.

## KLR-138: Wave 1 Vanta/Drata MVP re-architecture (pooling, unified tests, connector SDK, audit ZIP, Trust NDA, onboarding)

- Date: 2026-12-07
- Status: Accepted
- Decision: Executed an evolutionary in-place re-architecture preserving Postgres
  `FORCE ROW LEVEL SECURITY`, `nullexpert_app` privilege boundaries, append-only
  `evidence_snapshots`/`audit_events`, and the 11-check / 3-connector truth
  boundary:
  - **Runtime & SQL (`0051`)**: Added zero-dependency bounded `ConnectionPool`
    (`src/appstore/pool.py`) with `DISCARD ALL` reset and transaction-local
    `SET LOCAL app.current_org`; fixed the silent `sessions` `FOR UPDATE` RLS
    sliding-expiry bug; added leading `(org_id, ...)` indexes; added per-IP
    token-bucket rate limiting and `X-Request-ID` (`src/api/middleware.py`);
    batched N+1 read paths in `controls`, `documents`, `policies`, and
    `evidence`.
  - **Background Jobs & Unified Tests Engine (`0052`)**: Added Postgres
    `SKIP LOCKED` `background_jobs` (`src/jobs/`), `monitored_resources`, and
    time-boxed `entity_exceptions` (snoozes transparently disclosed and never
    counted as silent proof), unifying the 11 vendor checks and 19 internal
    monitors under `/api/v1/tests` with server-owned remediation steps and a
    production live check run trigger (`POST /api/v1/tests/run`).
  - **Connector SDK (`0053`)**: Added schema-driven setup metadata, run-scoped
    `ProviderInventoryCache`, read-only `POST /api/v1/connectors/{provider}/test`
    (never writes fake evidence), and per-provider `POST /api/v1/connectors/{provider}/sync`
    without altering `PROVIDERS`/`CHECK_PROVIDERS` contracts read by `site/test/repo.ts`.
  - **Audit Export & Scoped Reviewer Fix**: Added scoped file downloads
    (`GET /api/v1/audits/{id}/requests/{req_id}/files/{file_id}`) for
    `audits:review_assigned`, idempotent PBC request seeding
    (`POST /api/v1/audits/{id}/seed-requests`), and deterministic Audit Evidence
    Package ZIP export (`GET /api/v1/audits/{id}/export` with `MANIFEST.json`,
    `SHA256SUMS.txt`, verified binaries, non-demo observations, and snooze disclosures).
  - **Buyer Trust Center NDA & Share Tokens (`0054`)**: Added versioned clickwrap
    NDAs, public buyer access requests, admin approve/deny/revoke queue, and
    SHA-256-hashed expiring share tokens for verified document downloads.
  - **Guided Onboarding & Policy Profile (`0055`)**: Added `GET /api/v1/onboarding`
    deriving 6 non-bypassable setup milestones (excluding demo/sample data) and
    persisted `org_settings.policy_profile` for Policy Builder defaults.
  - **Feature Router Extension**: `src/api/route_permissions.py` now merges
    optional `PUBLIC_ROUTES` and `AUTHENTICATED_ROUTES` from `src/api/features/*`.
- Reason: A 16-agent architectural audit identified unpooled DB connections, a
  broken RLS session touch policy, 750+ N+1 queries on Frameworks load, a scoped
  auditor 403 deadlock, and key Vanta/Drata MVP workflow gaps. An evolutionary
  refactor closed all P0/P1 bottlenecks without breaking existing security
  goldens or truth tests.
- Consequence: Migrations now run through `0055`; `tests/golden/route_access.json`
  updated to cover the 26 new routes across 5 new feature modules. Wave 2
  (ASGI/OpenAPI, S3 `ObjectFileStore`, Cross-Framework Common Controls, Multi-Org
  Identity Split, AWS/Okta/Google Workspace connectors) remains cleanly staged.

## KLR-139: Wave 2 Vestra product branding, 8 live connectors (24 checks), Integration Ops, Common Controls, S3 SigV4, OpenAPI 3.1, and MCP Server

- Date: 2026-12-07
- Status: Accepted
- Decision: Executed Wave 2 across 28 specialized agents (design, backend, and
  frontend) without adding any Python dependency beyond stdlib + `psycopg`:
  - **Vestra Product Brand**: Replaced all user-facing `"NullExpert"` product
    surfaces with **Vestra** (`src/brand.py`, `frontend/src/lib/brand.ts`) while
    keeping internal infrastructure identifiers (`nullexpert_app`,
    `NULLEXPERT_*`, `./nullexpert`) unchanged so existing databases do not break.
  - **8 Live Connectors & 24 Automated Checks**: Added `aws` (4 checks:
    `aws_iam_mfa_root`, `aws_s3_public_access`, `aws_cloudtrail_enabled`,
    `aws_rds_encryption`), `okta` (3 checks: `okta_mfa_enforcement`,
    `okta_admin_roles`, `okta_inactive_users`), `gws` (2 checks:
    `gws_two_step_verification`, `gws_super_admins`), `jira`
    (`jira_change_tracking` + outbound ticket creation), `slack`
    (`slack_workspace_security` + outbound drift alerting), plus
    `entra_password_policy` (PCI 8.3.6 / SOC 2 CC6.1) and
    `github_secret_scanning` (SOC 2 CC6.1), all synchronized across
    `CHECK_REGISTRY`, `PROVIDERS`, `CHECK_PROVIDERS`, `catalogs/*.json`,
    `AGENTS.md`, and `site/src/data/claims.ts`.
  - **Zero-Dep AWS SigV4, S3/R2 Storage & OpenAPI 3.1**: Added
    `src/integrations/sigv4.py`, `S3FileStore` (`NULLEXPERT_STORAGE_BACKEND=s3`)
    in `src/appstore/file_store.py`, and live OpenAPI 3.1 generation at
    `GET /api/v1/openapi.json`.
  - **Cross-Framework Common Controls (`0056`)**: Added `common_controls` and
    `common_control_links` ("Test Once, Satisfy Many" across PCI DSS 4.0.1 and
    SOC 2) + `/common-controls` UI workspace.
  - **Integration Operations (`0057`)**: Added per-connector sync schedules,
    HMAC-SHA256 inbound webhooks (`POST /api/v1/webhooks/ingest/{id}`),
    append-only `webhook_deliveries`, outbound Slack alerts, and tracked
    remediation tickets (`remediation_tickets`).
  - **Model Context Protocol (MCP `2025-03-26`, `0058`)**: Added scoped per-org
    `vst_mcp_...` tokens (`mcp_tokens`, SHA-256 hashed, `FORCE RLS`), dual
    Streamable HTTP (`POST /api/v1/mcp`) and `stdio`
    (`python3 -m src.mcp_server.stdio`) transports, 9 compliance tools, 4
    resources, 2 prompts, and `/integrations/mcp` MCP Studio + Live Playground.
- Consequence: Migrations run through `0058`; frontend `total JS` budget raised
  from `451 KiB` to `514 KiB` (`466.80 KiB` measured across 60 chunks) to cover
  the two new lazy pages (`McpIntegrationsPage`, `CommonControlsPage`) and Wave 2
  API clients; `tests/golden/route_access.json` regenerated cleanly.

## KLR-140: Ground-up Vestra public site and Console Welcome redesign (Obsidian Precision + Architectural Daylight)

- Date: 2026-12-07
- Status: Accepted
- Supersedes: KLR-126, KLR-127, KLR-128, KLR-131, KLR-132, KLR-134 (legacy Varve editorial identity and homepage structure)
- Decision: Discarded the legacy `Varve` burgundy/parchment/Cormorant Garamond public site (`site/`) and rebuilt all 11 Astro pages, shared components, stylesheets, client scripts, OG images, Worker config, and tests from scratch for **Vestra** (`vestra.example`, `vestra-site`), alongside an Obsidian Precision upgrade to `frontend/src/pages/ConsoleWelcomePage.tsx`:
  - **Design System & Strict CSP**: 4 ordered external stylesheets (`tokens.css`, `base.css`, `components.css`, `sections.css`) with Dark Obsidian default (`:root`) and Architectural Daylight (`:root[data-theme="light"]`), permanent dark terminal tokens (`--term-*`), bundled Figtree Variable + IBM Plex Mono (SIL OFL 1.1), WCAG 2.1 AA contrast >= 4.5:1 verified in `site/test/contrast.test.ts` (393 checks), zero `<style>` tags, zero `style=` attributes, zero inline scripts, and zero `element.style` mutations in `site/src/scripts/`.
  - **7-Section Interactive Homepage (`index.astro`)**: `#hero` (interactive 4-tab Vestra Console Showcase: Checks Ledger, Common Controls, MCP Server, Trust Center), `#integrations` (interactive 8-Connector Explorer with PCI DSS/SOC 2 filters + Integration Ops strip), `#platform` (4-pillar bento), `#mcp` (permanent dark MCP `2025-03-26` developer showcase with 4-client config switcher + copy button), `#architecture` (Proof-Gated vs Checkbox GRC + 6 security architecture cards), `#privacy` (4-tab India DPDP & Regulator Clocks with `Unverified rule` badges), and `#close` (split demo request form).
  - **Brand & Legacy Cleanup**: Removed `varve-fold.webp`, `folds.svg`, 36 `public/skies/*.png`, `gen-skies.ts`, `dither.ts`, `MarkField.astro`, `Bulletin.astro`, `global.css`, and 4 unused legacy font packages. Enforced zero `"Varve"` and zero `"NullExpert"` across `site/` via `brand.test.ts` and `copy.test.ts`.
- Consequence: `site/` and console now share one cohesive **Vestra** brand and Obsidian Precision design language while keeping strict CSP and backend/catalog truth parity.

## KLR-141: Wave 3 Open-Source MVP, 36 live connectors (73 checks), Bidirectional MCP v2, and Security/RLS hardening

- Date: 2026-12-12
- Status: Accepted
- Decision: Completed the open-source MVP release preparation across coordinated backend, frontend, public site, security, and OSS hygiene workstreams without adding any Python dependency beyond stdlib + `psycopg`:
  - **Open-Source Governance, Hygiene & DX**: Adopted **Apache-2.0** (`LICENSE`), added `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, root `THIRD_PARTY_NOTICES.md` (covering `psycopg` LGPL-3.0-only notice, Figtree + IBM Plex Mono OFL-1.1 fonts, JS/CSS deps, and PCI SSC/AICPA paraphrase notices), `.github/ISSUE_TEMPLATE/{config.yml,connector_request.md}`, root 1-command local evaluation `docker-compose.yml`, and `./vestra` CLI wrapper (keeping `./nullexpert`, `nullexpert_app`, and `NULLEXPERT_*` backwards-compatible). Removed tracked private/fundraising/competitor/withdrawn artifacts (`docs/marketing/`, `docs/design/research/`, `docs/archive/`, `output/`, Varve plans/specs), scrubbed employer/personal placeholders (`The Credit Pros`, `Venkatesh C`, `venkatesh-tcp`, `0xven`), hardened `.gitignore` and `.dockerignore`, pinned `psycopg[binary]==3.3.5`, added container resource limits (`mem_limit`, `cpus`, `pids_limit`) and S3/R2 + `NULLEXPERT_TRUSTED_PROXIES` env pass-through in `deploy/compose.yaml` with `X-Real-IP` forwarding in `deploy/Caddyfile`, and refreshed `README.md`, `RUNBOOK.md`, `docs/DEPLOY.md`, `docs/LANDING_DEPLOY.md`, `docs/README.md`, and `docs/architecture/README.md`.
  - **Modular Connector Plugin Architecture (8 -> 36 Live Connectors, 24 -> 73 Registered Checks)**: Extended `src/integrations/{http,auth,registry,sdk}.py` with stdlib `post_json`, SSE parsing, `ApiKeyHeaderAuth`, `BasicTokenAuth`, `OAuth2ClientCredentialsAuth`, `parse_paired_secret`, SSRF guards (`validate_public_https_host`/`validate_public_https_url`), dynamic `SETUP_SCHEMA`/`probe` plugin hooks, and canonical `evidence["entities"]` extraction. Added 28 new self-contained read-only provider plugins and 49 new checks across Cloud (`gcp`, `azure`, `digitalocean`, `vercel`, `kubernetes`), Identity/Code/CI (`auth0`, `jumpcloud`, `onelogin`, `gitlab`, `bitbucket`, `circleci`), Edge/Obs/Security/EDR (`fastly`, `datadog`, `sentry`, `snyk`, `crowdstrike`, `sentinelone`), CSPM/MDM/HRIS (`wiz`, `kandji`, `jamf`, `bamboohr`, `rippling`), Ops/Data/Payments (`linear`, `pagerduty`, `snowflake`, `mongodb_atlas`, `stripe`), and AI/MCP Federation (`mcp`), mapping 33 PCI DSS v4.0.1 controls and 14 SOC 2 criteria across `catalogs/*.json`, wiring `ProviderInventoryCache` into `src/runner.py`, and keeping 100% parity with `site/test/repo.ts`.
  - **Bidirectional MCP (`2025-03-26`) v2**: Upgraded the inbound MCP server (`src/mcp_server/*`, `src/api/features/mcp_server.py`) to 15 annotated tools (11 `read_only`, 4 `compliance_ops`), 6 static resources, 4 resource templates, 4 prompts, bounded JSON-RPC batching, `GET /api/v1/mcp` 405 + `MCP-Protocol-Version` headers, federation loop guard with `ContextVar` hop propagation (`X-Vestra-Federation-Hop`), and 6 client config templates (`claude_desktop`, `claude_code`, `cursor`, `antigravity`, `vscode`, `stdio`). Added the outbound federated `mcp` connector (`src/integrations/providers/mcp.py`, `mcp_server_governance`, `mcp_tool_evidence_check`) with SSRF validation, Streamable HTTP SSE parsing, and a fail-closed read-only tool guard.
  - **Security, RLS (`0059`), Background Worker & Console/Site Parity**: Hardened SSRF parsing against BSD/hex/octal IPv4 literals (`socket.inet_aton` + strict TLD regex), added multi-header trusted-proxy `X-Forwarded-For` resolution and dedicated rate limits for `/api/v1/mcp` and `/api/v1/webhooks/ingest/`, added migration `0059_security_rls_hardening.sql` dropping overly broad public `UPDATE` policies, added per-org SSO scoping (`org_id`, `allowed_domains`, `require_verified_email` defaulting `True`), async password-reset SMTP dispatch, shared savepoint-retry user-ID allocation (`ConflictError` on duplicate email), KLR-103 `purge_samples` catalog-control reset, scoped audit reviewer file attachment serialization, `trigger="webhook"` end-to-end support, per-org RLS background worker (`run-worker`, `run_due_schedules`, `reclaim_stale_jobs`, best-effort Slack drift alerts), frontend live `/api/integrations` Zod schema fix + array `.max()` widening + production Custom Test Definitions on `/monitoring` + 36-connector Integrations/Admin/Unified MCP Studio UX, and full `site/` truth sync (36 connectors, 73 checks, MCP v2, Apache-2.0 OSS copy).
- Consequence: Migrations run through `0059`; all 36 connectors and 73 checks are synchronized across backend registries, catalogs, frontend console, docs, and `site/` truth tests. Public release must be published to a fresh clean public repository (squashed initial commit) rather than flipping existing private git history (which contains historical `REA/` and work email merge commits) to public.
