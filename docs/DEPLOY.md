# Deploying Vestra to production

A production guide for **one Linux VM running Docker**. Everything lives in
`deploy/` and the root `Dockerfile`.

```text
internet :80/:443
      |
   proxy (Caddy, automatic HTTPS)  ->  app (Python server + React SPA)  ->  db (Postgres 16)
                                         scheduler (daily job)               backup (nightly)
```

Only the proxy publishes ports (`80`, `443`). The app and database are reachable
only on the private Docker network, `/api` accepts calls only from the proxy,
and Caddy forwards `X-Real-IP` so Vestra's built-in rate limiter buckets by real
client IP (`NULLEXPERT_TRUSTED_PROXIES`).

## Prerequisites

- A Linux VM with **2 vCPU, 4 GB RAM**, and enough disk for Postgres, uploaded
  evidence, and backups (start with 40 GB).
- Docker Engine 24 or newer with the Compose v2 plugin, version 2.20 or newer
  (`docker compose version`).
- A DNS **A record** (and AAAA if using IPv6) for your hostname pointing at the
  VM.
- Inbound **80 and 443** open (`443/udp` too, for HTTP/3). Port 80 is required
  for Let's Encrypt validation.
- Recommended: an SMTP account for password reset and daily digests, an OIDC
  identity provider for SSO, and an S3 / Cloudflare R2 bucket if you prefer
  off-host evidence attachment storage.

## Install

All commands run from the repository root. Enable Docker at boot
(`sudo systemctl enable docker`) so `restart: unless-stopped` brings the stack
back after a reboot.

**1. Clone the repository and create `deploy/.env`.**

```bash
git clone https://github.com/0xven/vestra.git vestra
cd vestra
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env
```

**2. Fill in `deploy/.env`.** Set `NULLEXPERT_DOMAIN` and `ACME_EMAIL`, then
generate the three required secrets (compose refuses to start if any is empty):

```bash
openssl rand -hex 32      # POSTGRES_PASSWORD
openssl rand -hex 32      # NULLEXPERT_APP_DB_PASSWORD (distinct from above)
openssl rand -base64 48   # NULLEXPERT_CONNECTOR_SECRET_KEY
```

Use hex for both database passwords because they appear in connection URLs
(`/` and `+` in base64 break URLs). Save `NULLEXPERT_CONNECTOR_SECRET_KEY` in
your password manager immediately; stored connector credentials (including in
backups) cannot be decrypted without it.

**3. Validate config, then build and start.**

```bash
docker compose -f deploy/compose.yaml config --quiet
docker compose -f deploy/compose.yaml up -d --build
```

On startup, `app` provisions or updates the `nullexpert_app` role and applies
pending SQL migrations (`0000` to `0059`) under an advisory lock.

**4. Verify health.**

```bash
docker compose -f deploy/compose.yaml ps
docker compose -f deploy/compose.yaml logs -f app proxy
curl -s https://<your-domain>/api/health
```

**5. Create the first administrator.** `bootstrap` runs once and refuses if an
active admin already exists. Read the password from stdin so it never enters
shell history or container environment variables:

```bash
# bash; in zsh use: read -rs 'ADMIN_PW?Admin password: '
read -rs -p 'Admin password: ' ADMIN_PW; echo
printf '%s' "$ADMIN_PW" | docker compose -f deploy/compose.yaml run --rm -T app \
  bootstrap --org-name "Your Company" --admin-email you@example.com \
  --admin-name "Your Name" --password-stdin
unset ADMIN_PW
```

Sign in at `https://<your-domain>`, add users under Administration, and
configure read-only connectors under Administration > Connectors or
Integrations.

## Operating the server

`deploy/nullexpert-server.sh` (or `./vestra server <command>`) wraps common
production operations:

| Command | What it does |
| --- | --- |
| `status` | Service state and health, `/api/health`, last scheduler and backup results, image tag, latest migration, and volume disk use. |
| `start`, `stop`, `restart [service...]` | Safe lifecycle control (`stop` never runs `down -v`). |
| `logs [service...] [-f]` | Recent service logs, optionally followed. |
| `backup`, `backups`, `restore <stamp\|latest>` | Take a backup now, list backup sets, or restore one (`restore.sh` requires typing `RESTORE`). |
| `update [version]` | Backup, pull/build new code or image, restart, wait for health, and report rollback steps on failure. |
| `check` | Verifies Docker, Compose v2, `deploy/.env` required keys (never prints values), and `config --quiet`. |
| `shell [service]`, `help` | Interactive shell in a service (default `app`), or command summary. |

In the examples below, `dc` is shorthand for
`docker compose -f deploy/compose.yaml`.

## What production mode enforces

With `NULLEXPERT_ENV=production` (set by `deploy/compose.yaml`), startup refuses
to run unless all of these pass (errors name the setting, never the secret):

| Requirement | Why |
| --- | --- |
| `NULLEXPERT_PUBLIC_URL` starts with `https://` | Session cookies, SSO redirects, and emailed links require HTTPS. |
| Both database URLs are explicit and free of dev passwords | Prevents accidental fallback to local development credentials. |
| Runtime role (`nullexpert_app`) is not a superuser and has no `BYPASSRLS` | Enforces PostgreSQL `FORCE ROW LEVEL SECURITY` tenant isolation. |
| `NULLEXPERT_CONNECTOR_SECRET_KEY` is at least 32 characters | Encrypts per-organization connector credentials with `pgcrypto`. |
| S3 config validates cleanly when `NULLEXPERT_STORAGE_BACKEND=s3` | Fails fast instead of surfacing broken evidence uploads at runtime. |

`NULLEXPERT_API_ALLOWED_NETWORKS` restricts `/api` to Caddy's fixed container IP
(plus loopback for health probes). `NULLEXPERT_TRUSTED_PROXIES` defaults to
`172.30.0.10/32` so Caddy's `X-Real-IP` header drives per-client rate limiting
without allowing arbitrary clients to spoof forwarded headers. If you change
`NULLEXPERT_PROXY_IP`, update `NULLEXPERT_TRUSTED_PROXIES` in `deploy/.env` to
match.

## Object storage (S3 / Cloudflare R2 / MinIO)

By default, uploaded evidence and vendor attachments live on the Docker volume
`files` (`NULLEXPERT_STORAGE_BACKEND=local`). To store blobs in AWS S3,
Cloudflare R2, or MinIO via Vestra's built-in SigV4 client, uncomment the
`NULLEXPERT_STORAGE_BACKEND=s3` and `NULLEXPERT_S3_*` variables in `deploy/.env`
(already wired into `deploy/compose.yaml`) and run `dc up -d`.

When using S3/R2, configure bucket versioning, encryption at rest, and bucket
backups on your storage provider; `backup.sh` still backs up PostgreSQL every
night.

## Email and single sign-on

**Email.** Uncomment `NULLEXPERT_SMTP_*` in `deploy/.env`
(`NULLEXPERT_SMTP_SECURITY` is `starttls`, `ssl`, or `none`) and run `dc up -d`.
Without SMTP, production never logs password reset links.

**Single sign-on.** OIDC providers are configured in `deploy/config/config.yaml`
(gitignored, mounted read-only at `/app/config`, mode `644` for UID `10001`):

1. `cp deploy/config/config.example.yaml deploy/config/config.yaml` and set
   provider endpoints, `client_id`, `redirect_uri`
   (`https://<your-domain>/api/v1/auth/sso/<provider id>/callback`), and
   optional `org_id`, `allowed_domains`, `require_verified_email`, and
   `role_mapping`.
2. Add the matching `client_secret_env_var` secret (for example
   `NULLEXPERT_SSO_OKTA_CLIENT_SECRET`) in `deploy/.env`.
3. Run `dc up -d`.

## Scheduled jobs and background worker

- **Daily scheduler (`scheduler` service):** runs `run-daily` at `00:15 UTC`
  (override via `DAILY_RUN_TIME_UTC`) across all orgs: daily readiness snapshots,
  due connector sync schedules, email digests, and expired session/token purge.
  Run ad-hoc with `dc run --rm app run-daily`.
- **Background worker (`run-worker`):** processes queued async jobs (such as
  webhook-triggered syncs) and due hourly/6h/daily connector schedules:
  ```bash
  dc run --rm app run-worker --once
  ```
  For frequent hourly schedules or high webhook volume, run `run-worker
  --interval 15` as a dedicated container or systemd timer alongside `scheduler`.

## Backups and restore

The `backup` service writes a paired set every night at `02:00 UTC` into the
`backups` volume (or a host path set by `BACKUP_DIR`):

- `nullexpert-<stamp>.dump`: custom-format `pg_dump`
- `files-<stamp>.tar.gz`: local evidence attachment archive

Retention defaults to `14` sets (`BACKUP_RETENTION_DAYS`) and prunes only after
a verified backup. Take a manual backup before every upgrade:

```bash
dc run --rm backup --once
```

Copy backups off the VM (rsync, rclone, or object-storage sync) and store a copy
of `deploy/.env` in your password manager. Restore a backup set with:

```bash
deploy/restore.sh list
deploy/restore.sh latest   # or a specific UTC stamp
```

`restore.sh` verifies both archives before stopping services, stages into a
scratch database and directory, preserves the prior database as
`nullexpert_prev`, and restarts the stack. After verifying the restore, reclaim
space with `dc exec db psql -U nullexpert -d postgres -c 'DROP DATABASE nullexpert_prev'`.

## Pulling a prebuilt container image

CI publishes smoke-tested images on pushes to the default branch to
`ghcr.io/<owner>/<repo>` tagged `latest` and `sha-<7-char commit>`. Small VMs
(under 4 GB RAM) should pull instead of building:

1. In `deploy/.env`, set `NULLEXPERT_IMAGE=ghcr.io/0xven/vestra` and pin
   `NULLEXPERT_VERSION=sha-<commit>` (or a release tag).
2. Pull and start:
   ```bash
   dc pull app
   dc up -d --no-build
   ```

On a 1 GB VM, configure at least 2 GB of swap before starting PostgreSQL, the
app, and Caddy.

## Upgrades and rollback

```bash
dc run --rm backup --once                 # 1. back up first
git pull                                  # 2. fetch release
# 3. set NULLEXPERT_VERSION=<release-tag> in deploy/.env
dc up -d --build                          # 4. rebuild and restart
dc logs -f app                            # 5. verify migrations and health
```

- Database migrations apply automatically under an advisory lock and are
  one-way.
- **Rollback without new migrations:** restore the previous `NULLEXPERT_VERSION`
  tag in `deploy/.env` and run `dc up -d`.
- **Rollback after a migration ran:** restore the pre-upgrade backup via
  `deploy/restore.sh <stamp>` and start the prior image tag.

## Container hardening and limits

`deploy/compose.yaml` enforces defense in depth across all services:

- **Resource bounds:** every service defines explicit `mem_limit`, `cpus`, and
  `pids_limit` (`db`: 1 GB / 1 CPU; `app`: 512 MB / 1 CPU; `proxy`: 256 MB / 0.5
  CPU; `scheduler`: 256 MB / 0.5 CPU; `backup` & `restore`: 512 MB / 0.5 CPU).
- **Least privilege:** `app`, `scheduler`, and `backup` run with `cap_drop: [ALL]`,
  `read_only: true`, `tmpfs: /tmp`, and `no-new-privileges:true` (`app` and
  `scheduler` run as non-root UID/GID `10001`). `proxy` uses `read_only: true`,
  `cap_drop: [ALL]`, `cap_add: [NET_BIND_SERVICE]`, and `no-new-privileges:true`.
  `db` is unreachable outside the private Compose network.
- **Logs:** rotated `json-file` (`10m` x 5 files). Caddy omits access logs on
  purpose so URLs carrying one-time tokens or OIDC codes are never written to
  disk.
- **Host:** enforce SSH keys only, firewall allowing `22`, `80`, and `443`,
  unattended security updates, and full-disk encryption.

## Rotating secrets

| Secret | Procedure |
| --- | --- |
| `NULLEXPERT_APP_DB_PASSWORD` | Update in `deploy/.env`, then `dc up -d` (entrypoint resets role password at startup). |
| `POSTGRES_PASSWORD` | Run `\password nullexpert` in `db`, update `deploy/.env`, then `dc up -d`. |
| SMTP / SSO / S3 secrets | Update in `deploy/.env`, then `dc up -d`. |
| `NULLEXPERT_CONNECTOR_SECRET_KEY` | Rotate only if compromised; re-enter stored connector credentials in `/admin/connectors` afterwards. |

## Known limits

- **Single-node PostgreSQL:** no automated HA failover; recovery uses backups.
- **Evidence blob retention:** attachments (local or S3/R2) are never deleted
  automatically.
- **In-memory rate limiter:** per-IP rate-limit counters live in app memory
  (reset on restart). For multi-replica or high-volume public deployments, pair
  with an upstream WAF or CDN.
- **Backups are local until copied off-host.**

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `up` stops with `Set X in deploy/.env` | A required variable is empty in `deploy/.env`. |
| `app` keeps restarting | `dc logs app` for production startup validation errors or DB connectivity. |
| TLS certificate error | Verify DNS A/AAAA record points to the VM and port `80` is reachable (`dc logs proxy`). |
| `502` from proxy | Wait for `app` healthcheck (`dc ps`, `dc logs app`). |
| `403` calling app directly | Expected; access through Caddy at `https://<your-domain>`. |
| Docker subnet overlap | Change `NULLEXPERT_SUBNET`, `NULLEXPERT_PROXY_IP`, and `NULLEXPERT_TRUSTED_PROXIES` together in `deploy/.env`. |
