# NullExpert platform design

Date: 2026-10-11. Status: `[RECOMMENDATION]`, not an owner decision yet.
Supersedes the container and storage view in `03-target-architecture.md`,
which predates the move to Postgres. Tags follow `README.md` in this folder.

This is the end-to-end design for the whole platform: the public site, the
console, the API, the database, and the check engine. It starts from what
runs today and says, phase by phase, what changes and what would trigger the
change. It is written so an investor or a first hire can see that the system
is built to grow without a rewrite.

## 1. Requirements

### Functional

1. Model compliance frameworks control by control (PCI DSS v4.0.1 and SOC 2
   live; ISO 27001, CIS, NIST, GDPR, ISO 42001 in the catalog plan).
2. Connect to customer systems with read-only credentials and run automated
   checks that map to controls.
3. Record every check result as append-only evidence. A control turns green
   only on a document, a policy, or a passing real (non-demo) check.
4. Run the rest of a GRC program: policies, people, vendors, risks, audits,
   questionnaires, a public Trust Center.
5. Multi-tenant: each organization sees only its own data.
6. Public marketing site, separate from the console.

### Non-functional

| Property | Target | Why |
| --- | --- | --- |
| Correctness of evidence | No result is ever edited or invented | It is the product |
| Tenant isolation | Enforced in the database, not only in code | A leak ends the company |
| Freshness | Each enabled check runs at least every 24 h, configurable down to 1 h | Auditors ask "as of when" |
| Console availability | 99.5% now, 99.9% once customers pay | Not on a customer's critical path |
| API latency | p95 under 300 ms for console reads | Feels instant |
| Cost | Lowest that meets the above | Solo founder, pre-revenue |
| Operability | One person can run it | Team size is one |

### Constraints

- One engineer. Every moving part must earn its place.
- Stack in place: Python 3 server, React 19 SPA, Postgres 16, Docker Compose,
  Cloudflare, one Azure VM, Astro site on a Cloudflare Worker. `[VERIFIED]`
- Claims on the website must stay backed by code (KLR-091, KLR-109).

## 2. Current system `[VERIFIED]`

```
                      Cloudflare (DNS, TLS, WAF, proxy)
                 ┌────────────────────┴─────────────────────┐
     nullexpert.com (Worker: static Astro      app.nullexpert.com
     site + /api/request form -> Resend)              │
                                              Azure VM (B2ats_v2, ~1 GiB)
                                              Docker Compose:
                                              ┌──────────────────────────┐
                                              │ proxy   Caddy (TLS)      │
                                              │ app     Python API +     │
                                              │         built React SPA  │
                                              │ scheduler run-daily      │
                                              │ backup  pg_dump          │
                                              │ db      Postgres 16      │
                                              └──────────────────────────┘
```

- API: one `ThreadingHTTPServer` process, about 200 `/api/v1` routes, real
  authentication (scrypt, HttpOnly cookie, lockout, OIDC SSO).
- Data: Postgres with row-level security per org; connector credentials
  encrypted with pgcrypto; append-only `check_runs` and
  `evidence_snapshots`; an append-only audit trail; 35 migrations.
- Checks: 6 registered Python modules (`src/checks/`), run in-process and
  in series by `run_checks` when someone triggers a run. Nothing schedules
  checks yet; the daily scheduler records readiness, sends digests, and
  cleans sessions.
- Files: evidence documents are content-addressed on local disk (KLR-086).

What is good and stays: the single codebase, Postgres as the system of
record, RLS, the append-only evidence model, the truth rules.

What does not scale: checks run in the request process and in series, there
is no check scheduling, everything is on one small VM, and adding a check
means writing a Python module by hand.

## 3. Target architecture

```
                         Cloudflare (DNS, WAF, TLS, cache)
        ┌──────────────────────┼───────────────────────────────┐
  nullexpert.com          app.nullexpert.com            docs.nullexpert.com
  Worker (static site)         │                        static docs (built from
                               │                        catalogs/ + check specs)
                   ┌───────────┴───────────┐
                   │  API  (1..N stateless)│  React SPA served as static files
                   └───────────┬───────────┘
                               │ SQL (RLS, least-privilege role)
        ┌──────────────────────┼──────────────────────────────┐
        │                 Postgres 16                          │
        │  app tables · check_runs · evidence_snapshots ·      │
        │  check_schedules · check_jobs (queue) · audit_events │
        └───────▲─────────────────────────────▲────────────────┘
                │ enqueue due jobs            │ claim jobs (SKIP LOCKED),
        ┌───────┴────────┐            ┌───────┴────────────────┐
        │ scheduler (1)  │            │ check workers (1..N)   │──► provider APIs
        └────────────────┘            └───────────┬────────────┘   (read-only)
                                                  │ large payloads
                                          object storage (evidence blobs)
```

Same code, same image, three process types: `api`, `worker`, `scheduler`.
Postgres stays the only stateful service, plus object storage for blobs.

### Data flow for one check

1. The scheduler finds `check_schedules` rows that are due and inserts one
   `check_jobs` row each (idempotent on `(org, check, due_at)`).
2. A worker claims a job with `SELECT ... FOR UPDATE SKIP LOCKED`, loads the
   org's decrypted connector credentials in memory only, and runs the check.
3. The worker writes one `check_runs` row and one `evidence_snapshots` row in
   a transaction, then marks the job done. Payloads over a size limit go to
   object storage, keyed by SHA-256, and the row keeps the hash.
4. Control status is derived on read from the latest real result, as today.

## 4. Deep dive

### 4.1 The check engine: declarative checks

Going from 6 to 300+ checks by hand-writing Python modules is the single
biggest scaling risk for a one-person team. Most checks have the same shape:
call a read-only API, select fields, assert a condition. So a check becomes
a versioned spec, with Python kept as an escape hatch for the hard ones.

```yaml
id: aws-s3-block-public-access
version: 3
provider: aws
reads: "S3 account-level Block Public Access settings"
request: { service: s3control, op: GetPublicAccessBlock }
select: "$.PublicAccessBlockConfiguration"
assert: "all(v == true for v in [BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets])"
fails_when: "Any of the four account-level settings is off"
controls: { pci: ["1.3.1"], soc2: ["CC6.1"], iso: ["A.8.20"] }
```

- Specs live in the repo, are reviewed like code, and carry a `version`.
  Evidence records the spec id and version, so a changed rule never
  rewrites history (same rule as KLR-064).
- One provider adapter per vendor handles auth, pagination, rate limits, and
  retries. Checks never talk HTTP directly.
- The truth test grows to cover specs: a check is Live only if its spec is
  registered, mapped in `catalogs/`, and has a passing fixture test.
- The same specs generate the docs site pages and the website counts, so
  marketing, docs, and product cannot drift apart.

### 4.2 Data model additions

| Table | Purpose | Key columns |
| --- | --- | --- |
| `check_schedules` | What runs, how often, per org | `org_id`, `check_id`, `interval`, `enabled`, `next_due_at` |
| `check_jobs` | The queue | `id`, `org_id`, `check_id`, `due_at`, `state`, `attempts`, `locked_by`, `locked_until`, unique `(org_id, check_id, due_at)` |
| `check_runs` (exists) | One row per execution | add `spec_version`, `job_id`, `duration_ms`, `error_class` |
| `evidence_snapshots` (exists) | The evidence | add `content_sha256`, `blob_ref` for large payloads |
| `provider_limits` | Per-org, per-provider rate budget | `org_id`, `provider`, `tokens`, `refilled_at` |

All new tables carry `org_id` with RLS, like every other table. `check_jobs`
rows are deleted after 30 days; `check_runs` and `evidence_snapshots` are
never updated or deleted by the app role (KLR-088).

### 4.3 API

REST under `/api/v1` stays; it is already the contract for the SPA.
Additions:

| Method and path | Purpose |
| --- | --- |
| `POST /connectors/{provider}/test` | Validate credentials with one cheap read call |
| `GET /checks?status=failing&provider=aws` | Filterable check list for an org |
| `PUT /checks/{id}/schedule` | Enable, disable, set interval |
| `POST /checks/{id}/runs` | Run now; `Idempotency-Key` header prevents double runs |
| `GET /runs/{id}` | Run detail with evidence link |

Run-now enqueues a job and returns `202` with the run URL; the UI polls the
run. Nothing long-running happens in a request thread any more.

### 4.4 Failure handling

| Failure | Example | Handling |
| --- | --- | --- |
| Transient | 429, 5xx, timeout | Retry up to 3 times, exponential backoff with jitter, honor `Retry-After` |
| Configuration | Missing or expired credentials | No retry. Record `check_failed` naming what is missing; flag the connector |
| Permission | 403 on a needed scope | No retry. Record `check_failed` with the missing scope |
| Check bug | Exception in spec evaluation | Record `check_failed` with `error_class=internal`; alert the operator |
| Worker crash | Process killed mid-run | `locked_until` expires and another worker reclaims the job |

A failure is always written as a failure. Nothing is retried into a pass,
and a run that never finished never counts as evidence. A check with no real
result inside twice its interval shows as stale (the existing stale rule).

### 4.5 Security

- Tenant isolation stays in the database (RLS) and the least-privilege
  runtime role; workers use the same role.
- Credentials: pgcrypto today. Phase 1 moves the master key to a cloud key
  vault; Phase 3 adds per-tenant data keys for enterprise customers.
- Read-only provider scopes only, listed per check spec so a customer can
  see exactly what is requested.
- Workers have outbound access only to provider APIs and object storage.
- NullExpert runs its own SOC 2 program on NullExpert. The product is its
  own first customer.

### 4.6 Caching

Very little, on purpose. Dashboards derive from Postgres with the right
indexes. Cloudflare caches the static site, the SPA assets, and the docs.
Add a per-org readiness cache only if dashboard p95 passes 300 ms. Evidence
is never served from a cache.

## 5. Scale and reliability

### Load estimate (assumptions, not traction)

| Input | Assumption |
| --- | --- |
| Organizations | 500 (planning horizon) |
| Enabled checks per org | 50 of 300+, depending on connected tools |
| Interval | Every 6 hours |
| Average run time | 10 s, mostly waiting on provider APIs |
| Snapshot size | About 20 KB of JSON |

- Runs per day: 500 x 50 x 4 = 100,000, about 1.2 per second on average.
- Concurrent runs: 1.2/s x 10 s = about 12; plan for 5x bursts, so about 60.
  Checks are I/O bound, so 2 to 4 worker processes with 16 threads each
  cover it.
- Evidence: 100,000 x 20 KB = about 2 GB/day raw. Most results do not
  change between runs, so store the payload once per distinct
  `content_sha256` and keep a small "observed again" row otherwise. Expected
  under 300 MB/day.
- Postgres queue: about 1.2 claims per second is far below where
  `SKIP LOCKED` struggles (hundreds per second). No broker is needed.

### Phases and the trigger for each

| Phase | Trigger | Changes |
| --- | --- | --- |
| 0, now | Pre-revenue | One VM, Compose. Add: off-site backup copy, uptime check, error alerts by email |
| 1 | First design partner with real credentials | Managed Postgres with point-in-time recovery; VM 2 to 4 GiB; split `worker` and `scheduler` process types; key vault for the master key; object storage for evidence files |
| 2 | 10+ paying orgs, or a 99.9% commitment | 2+ API instances behind a load balancer (sessions already live in Postgres); workers autoscale on queue age; read replica for dashboards; metrics and dashboards |
| 3 | Enterprise or regulated customers | Region pinning (US and EU stacks); per-tenant keys; SCIM; audit-log export; formal on-call |

Each phase reuses the same code. What changes is the number of processes
and where state lives, not the design.

### Monitoring and alerts

| Signal | Alert when |
| --- | --- |
| Oldest due job age | Over the check interval |
| Run failure rate by provider | Over 20% for 1 hour (usually a vendor or credential issue) |
| API 5xx rate and p95 latency | Over 1% or over 300 ms for 10 minutes |
| Backup job | Missed or failed once |
| TLS certificates, disk, DB connections | Standard thresholds |

`/api/health` already exists; Phase 1 adds a `/metrics` endpoint scraped
from inside the private network.

## 6. Trade-offs

| Decision | Chosen | Alternative | Why |
| --- | --- | --- | --- |
| Service shape | Modular monolith, 3 process types | Microservices | One engineer; the boundaries already exist as modules and can split later |
| Queue | Postgres table with `SKIP LOCKED` | Redis or a managed queue | Transactional with the evidence write; one fewer system; ample headroom |
| Tenancy | Shared database with RLS | Database per tenant | Cheap and enforced by Postgres; per-region stacks cover data residency |
| Check authoring | Declarative specs plus Python escape hatch | One Python module per check | 300+ checks by one person; specs also feed docs and site claims |
| Hosting | One VM now, managed Postgres at Phase 1 | Full PaaS from day one | Lowest cost while pre-revenue; the data layer is the first thing worth paying to have managed |
| HTTP server | Keep `ThreadingHTTPServer` until Phase 2 | Move to an ASGI server now | Works today; revisit when API instances scale out |
| Evidence storage | Postgres rows plus content-addressed blobs | Everything in Postgres | Keeps the database small as payloads grow |

## 7. What to revisit as it grows

- When workers exceed about 200 claims per second, or need priorities and
  delayed retries at scale: move the queue to a broker.
- When one tenant's data dominates the database: partition evidence by
  `org_id` and time.
- When API instances scale out: an ASGI server and connection pooling
  (PgBouncer).
- When customers ask to run checks inside their own network: a signed,
  outbound-only runner agent that uses the same specs.
- When AI governance (ISO 42001) goes live: AI systems become evidence
  sources like any other provider, through the same spec and job model.

## 8. First steps, in order

1. Off-site backups and an uptime check (Phase 0 gaps).
2. `check_schedules` and `check_jobs` tables and a `worker` process; move
   `run_checks` off the request path.
3. The declarative spec format, with the 6 existing checks ported to it and
   their tests passing unchanged.
4. Provider adapters for AWS, Google Workspace, and Okta; write specs on top.
5. Generate the docs site and the website counts from the specs.
