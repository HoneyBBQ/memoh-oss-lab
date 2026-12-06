# Self-Hosting Guide

This guide covers deploying `memoh-oss` on your own infrastructure with PostgreSQL 18, Redis, and an SMTP relay.

## Deployment Architecture & Ports

`memoh-oss` runs the HTTP/ConnectRPC servers and River background workers inside a single process, exposing three physically separated listeners:

| Port (Default) | Config Section | Exposure | Purpose |
| --- | --- | --- | --- |
| `:18080` | `public_http` | Public (behind reverse proxy / TLS) | Customer & machine ConnectRPC APIs (`memoh.{iam,notifications,site}.v1.*`), OAuth callbacks, RFC 8058 unsubscribe webhook, and `/healthz` / `/readyz` probes |
| `:18081` | `admin_http` | Private / VPN / Zero-Trust only | Isolated staff admin ConnectRPC APIs (`memoh.{iam,notifications}.admin.v1.*`), staff OIDC callback, and Break-Glass login |
| `:19090` | `internal_rpc` | Cluster-internal H2C only | Service-to-service H2C RPCs (`memoh.iam.authz.v1.AuthzService`) authenticated via `X-Memoh-Internal-Token` |

> Never expose `:18081` or `:19090` directly to the public Internet without an authenticated reverse proxy or private network boundary.

## Prerequisites

- **PostgreSQL 18** (with the 6 least-privilege roles initialized — zero `SUPERUSER` or `BYPASSRLS` at runtime)
- **Redis 8** (rate limits, short-lived auth ceremonies, and negative caches)
- **SMTP Server** (mandatory TLS in production; local dev uses Mailpit via Docker Compose)

## Local Docker Compose Stack

The repository includes a ready-to-run local dependency stack at [`deploy/dev/compose.yaml`](../deploy/dev/compose.yaml) with PostgreSQL 18, Redis 8, Mailpit, RustFS S3, Mock OIDC, and an optional Grafana OTEL-LGTM observability profile:

```sh
mise install
mise run up
```

Or start only the container dependencies (`mise run dev`, or `mise run dev:obs` to include Grafana OTEL-LGTM) and inspect all active endpoints with `mise run dev:urls`:

- **PostgreSQL 18**: `127.0.0.1:15432` (6 least-privilege roles pre-initialized)
- **Redis 8**: `127.0.0.1:16379`
- **Mailpit**: SMTP `127.0.0.1:11025`, Web UI `http://127.0.0.1:18025`
- **RustFS S3**: API `http://127.0.0.1:19000`, Console `http://127.0.0.1:19001` (auto-creates `memoh-dev` bucket)
- **Mock OIDC (Dex)**: `http://127.0.0.1:18095/default`
- **Grafana OTEL-LGTM** (`obs` profile): `http://127.0.0.1:13000` (OTLP gRPC `:14317`, HTTP `:14318`)

For parallel Git worktrees, run `mise run worktree:env` to generate deterministic, non-overlapping port overrides in `.worktree.env`.

## PostgreSQL 18 Six-Role Topology

Memoh separates database privileges into 6 dedicated roles (see [`deploy/dev/postgres/init-roles.sql`](../deploy/dev/postgres/init-roles.sql)). Every runtime role is `NOSUPERUSER NOBYPASSRLS`, and tenant tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`:

| Role | Config Block | Purpose |
| --- | --- | --- |
| `role_migrator` | `migrator.dsn` | Schema DDL owner running Goose migrations on startup (or dedicated init Job) |
| `role_app_tenant` | `db.dsn` | Public API pool constrained by transaction-local `app.team_id` and `app.actor_id` RLS |
| `role_worker` | `worker_db.dsn` | Background River workers (`notifications_critical`, `notifications_default`, `domain_events`, `default`, `scheduler`, `maintenance`) |
| `role_admin_rw` | `admin_rw_db.dsn` | Staff admin mutations on `:18081` (never granted to public customer pool) |
| `role_admin_ro` | `admin_db.dsn` | Read-only cross-tenant inspection for `:18081` staff queries |
| `role_system_ro` | *(NOLOGIN, granted `INHERIT FALSE` to `role_worker`)* | Scoped `SET LOCAL ROLE role_system_ro` inside `READ ONLY` transactions for cross-tenant metric polling and background scans |

In production, provision strong random passwords for each login role and enforce `sslmode=verify-full` (or your managed PostgreSQL TLS CA policy).

## Production Configuration Reference

Configuration is loaded in layered priority: **defaults -> YAML config file -> `MEMOH_*` environment variables -> `*_FILE` secret files**.

A minimal production YAML skeleton:

```yaml
env: production
cell_id: "" # optional in standalone self-hosted deployments

telemetry:
  service_name: memoh-oss
  log_level: info
  log_format: json

public_http:
  addr: ":18080"
admin_http:
  addr: ":18081"
internal_rpc:
  http:
    addr: ":19090"
  shared_secret: "" # inject via MEMOH_INTERNAL_RPC__SHARED_SECRET_FILE

edge:
  trusted_origins:
    - "https://app.example.com"
  trusted_proxy_cidrs:
    - "10.0.0.0/8"

db:
  dsn: "postgres://role_app_tenant@db.internal:5432/memoh?sslmode=verify-full"
  max_conns: 40
worker_db:
  dsn: "postgres://role_worker@db.internal:5432/memoh?sslmode=verify-full"
  max_conns: 16
admin_db:
  dsn: "postgres://role_admin_ro@db.internal:5432/memoh?sslmode=verify-full"
  max_conns: 8
admin_rw_db:
  dsn: "postgres://role_admin_rw@db.internal:5432/memoh?sslmode=verify-full"
  max_conns: 8
migrator:
  dsn: "postgres://role_migrator@db.internal:5432/memoh?sslmode=verify-full"

redis:
  addrs:
    - "redis.internal:6379"
  tls_enabled: true
  key_prefix: "memoh:"

i18n:
  default_locale: "en-US"
  supported_locales: ["en-US", "zh-CN"]

iam:
  public_base_url: "https://api.example.com"
  admin_base_url: "https://admin-api.example.com"
  frontend_base_url: "https://app.example.com"
  admin_frontend_base_url: "https://admin.example.com"
  admission_mode: "OPEN" # OPEN | WAITLIST | INVITE_ONLY
  session_cookie_name: "__Host-memoh_sid"
  webauthn:
    rp_id: "example.com"
    rp_display_name: "Memoh"
    rp_origins: ["https://app.example.com"]
  # Inject otp_pepper and totp_encryption_key via *_FILE environment variables.

notifications:
  provider: "smtp"
  public_base_url: "https://api.example.com"
  frontend_base_url: "https://app.example.com"
  app_name: "Memoh"
  smtp:
    host: "smtp.example.com"
    port: 587
    username: "memoh"
    tls_policy: "mandatory"
  # Inject smtp.password, suppression_pepper, unsubscribe_secret, and job_payload_encryption_key via *_FILE.
```

### Secret Injection (`*_FILE`)

Use `MEMOH_*_FILE` environment variables pointing to mounted secret files (e.g., Kubernetes Secrets or Docker Secrets) rather than committing plaintext credentials into YAML:

- `MEMOH_IAM__OTP_PEPPER_FILE`
- `MEMOH_IAM__TOTP_ENCRYPTION_KEY_FILE` (32+ bytes)
- `MEMOH_NOTIFICATIONS__SUPPRESSION_PEPPER_FILE`
- `MEMOH_NOTIFICATIONS__UNSUBSCRIBE_SECRET_FILE`
- `MEMOH_NOTIFICATIONS__JOB_PAYLOAD_ENCRYPTION_KEY_FILE`
- `MEMOH_NOTIFICATIONS__SMTP__PASSWORD_FILE`
- `MEMOH_INTERNAL_RPC__SHARED_SECRET_FILE`

## TLS, Post-Quantum Key Exchange & Fail-Closed Defaults

- **Production Startup Guardrails**: When `env` is not `local`/`dev`/`test`, startup fails closed if any development placeholder secret (`dev-*`) remains configured, if base URLs use plaintext `http://` outside loopback, or if `notifications.smtp.tls_policy` is not `mandatory`.
- **Diagnostic Endpoints Disabled by Default**: `diagnostics.pprof_enabled` (bound to loopback `diagnostics.pprof_addr`) and per-listener `grpc_reflection_enabled` (`public_http`, `admin_http`, `internal_rpc.http`) remain off by default and must only be enabled for controlled local or internal troubleshooting.
- **TLS 1.3 & Hybrid PQC**: Built with Go 1.27, outbound and inbound TLS 1.3 automatically negotiate `X25519MLKEM768` hybrid post-quantum key exchange with compatible peers while preserving interoperability with standard TLS 1.3 reverse proxies (Envoy, Nginx, Caddy).
- **Graceful Shutdown**: On `SIGTERM`, `/readyz` flips immediately to drain reverse proxy traffic, active HTTP requests complete within the shutdown window, River workers finish in-flight jobs, and database/Redis pools close cleanly in reverse order.

## Backup, Point-in-Time Recovery & Failed Migrations

- **Authoritative State**: Back up your PostgreSQL 18 database (`public.*` tables including `iam_*`, `notif_*`, `sys_*`, `river_*`, and `goose_db_version`) and your S3/object storage bucket (if enabled). Redis holds ephemeral rate-limit, negative-cache, and ceremony state; do not restore Redis snapshots after a database rollback—flush Redis instead.
- **Recommended Backup Baseline**: Enable continuous WAL archiving alongside encrypted daily physical snapshots (`pg_basebackup` or managed PostgreSQL snapshots) for point-in-time recovery (PITR). For small single-node instances, pair scheduled `pg_dump --format=custom` dumps with `pg_dumpall --globals-only` (capturing role definitions), and test restores periodically in an isolated environment.
- **Point-in-Time Restore Checklist**:
  1. Restore into a **fresh PostgreSQL 18 instance** rather than overwriting a live primary in place.
  2. Re-verify all 6 `NOSUPERUSER NOBYPASSRLS` roles (`role_migrator`, `role_app_tenant`, `role_worker`, `role_admin_rw`, `role_admin_ro`, and `NOLOGIN` `role_system_ro` granted to `role_worker` `WITH INHERIT FALSE`) and confirm tenant tables still have `ENABLE` + `FORCE ROW LEVEL SECURITY`.
  3. Before starting `memoh-oss`, inspect `public.river_job` for in-flight rows (`state IN ('available', 'running', 'retryable')`) to avoid unexpected re-delivery of historical emails, and flush Redis (`FLUSHALL`) so negative caches, pending OAuth ceremonies, and rate-limit state cannot diverge from restored database state.
- **Failed Migrations (Forward-Only)**: Production schema upgrades are strictly forward-only—never run `goose down`. Standard transactional migrations roll back atomically without leaving dirty version rows; if a `-- +goose NO TRANSACTION` migration (such as `CREATE INDEX CONCURRENTLY`) fails mid-way, query `pg_index WHERE NOT indisvalid`, drop any `INVALID` index as `role_migrator` (`DROP INDEX CONCURRENTLY IF EXISTS ...`), and re-run migrations.

## Next Steps

- Configure sign-in methods, OAuth/OIDC, and staff roles in [Authentication & Access Control](authentication.md).
- Customize email branding, templates, and locales in [Email & Localization Customization](email-customization.md).
