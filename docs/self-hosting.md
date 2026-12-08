# Self-Hosting Guide

This guide covers deploying standalone `memoh-oss`—from a 2-container quickstart needing only **PostgreSQL 18** and two required settings, to a hardened multi-tenant production deployment with 6 least-privilege PostgreSQL roles, Redis 8, and strict TLS.

## Quick Start (2-Container Docker Compose)

Standalone `memoh-oss` runs in **single-tenant mode** with **only `:18080` exposed**, built-in **Argon2id local passwords + first-run Web Setup**, and **in-memory rate limiting** (no Redis, no SMTP server, and no `:18081` staff admin plane required).

The minimal 2-container Compose stack ([`deploy/compose.yaml`](../deploy/compose.yaml)) runs only `memoh-oss` and `postgres:18-alpine` using pure environment-variable boot (zero config file required):

1. Generate strong random credentials for PostgreSQL (`POSTGRES_PASSWORD`, wired into `MEMOH_DB__DSN`) and the master secret (`MEMOH_SECRET_KEY`, wired into `MEMOH_SECURITY__SECRET_KEY`):

   ```sh
   export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
   export MEMOH_SECRET_KEY="$(openssl rand -hex 32)"
   ```

2. Start PostgreSQL 18 and `memoh-oss`:

   ```sh
   docker compose -f deploy/compose.yaml up -d
   ```

3. Open your configured frontend URL (or API `:18080`). On first visit, `SiteService/GetSiteMeta` reports `needs_initial_setup: true` so the first user sets up the initial `OWNER` account and unique default workspace (`Workspace`).

### The Two Required Settings

When booting `memoh-oss` directly without a YAML file, `memoh-oss` overlays `MEMOH_*` environment variables onto its built-in defaults—only two runtime settings are required:

| Setting | Environment Variable | Purpose |
| --- | --- | --- |
| **PostgreSQL DSN** | `MEMOH_DB__DSN` | Connection string to PostgreSQL 18. When `migrator.dsn` is omitted, `memoh-oss` falls back to `db.dsn` automatically so a single DSN is enough for small self-hosted setups. |
| **Master Secret Key** | `MEMOH_SECURITY__SECRET_KEY` | 32+ byte high-entropy secret. Using Go 1.27 `crypto/hkdf` (SHA-256), `memoh-oss` automatically derives domain-separated internal sub-keys (such as `iam.totp_encryption_key`) when individual keys are omitted. |

For private Docker, home-lab, or LAN/NAS deployments, [`deploy/compose.yaml`](../deploy/compose.yaml) sets `MEMOH_ENV=production` and `MEMOH_SECURITY__TRANSPORT_MODE=private_network` by default. An optional commented production YAML template is provided at [`deploy/configs/oss.selfhost.example.yaml`](../deploy/configs/oss.selfhost.example.yaml) (and a local development default config running under real PostgreSQL 18 `FORCE RLS` least-privilege roles at [`deploy/configs/oss.yaml`](../deploy/configs/oss.yaml)).

## Deployment Architecture & Orthogonal Listeners

`memoh-oss` runs HTTP/ConnectRPC servers and River background workers inside a single binary. Runtime listeners are controlled by explicit orthogonal switches:

| Port (Default) | Config Switch | Default in `memoh-oss` | Exposure & Purpose |
| --- | --- | --- | --- |
| `:18080` | `public_http` | **Enabled** | Customer & machine ConnectRPC APIs (`memoh.{iam,notifications,site}.v1.*`), OAuth/OIDC callbacks, and `/healthz` / `/readyz` probes |
| `:18081` | `admin_http.enabled` | **Disabled (`false`)** | Opt-in isolated staff admin ConnectRPC APIs (`memoh.iam.admin.v1.*`), workforce OIDC callback, and Break-Glass login (VPN / Zero-Trust only) |
| `:19090` | `internal_rpc.enabled` | **Disabled (`false`)** | Opt-in cluster-internal H2C service-to-service RPC (`memoh.iam.authz.v1.AuthzService/ResolveAccess`) authenticated via `X-Memoh-Internal-Token` |

- When `admin_http.enabled: false`, `:18081` is not bound and `iam.admin_base_url`, `iam.admin_frontend_base_url`, `iam.staff_auth`, `admin_db`, and `admin_rw_db` are not required.
- **Fail-Fast Waitlist Invariant**: Configuring `iam.admission_mode: WAITLIST` while `admin_http.enabled: false` fails startup immediately because waitlist applicants require the staff admin plane for review.
- When `internal_rpc.enabled: false`, `:19090` is not bound and `internal_rpc.shared_secret` is not required.
- Never expose `:18081` or `:19090` directly to the public Internet without an authenticated reverse proxy or private network boundary.

## Tenancy Mode, Transport Security & Optional Redis

### Single-Tenant Default vs. Multi-Tenant Opt-In

- **Default (`iam.tenancy.mode: single_tenant`)**: `memoh-oss` creates a single shared default workspace (`iam.tenancy.single_tenant.default_team_name: "Workspace"`, `default_team_slug: "workspace"`) recorded in `public.iam_instance_state`. Authenticated customer requests may omit `X-Memoh-Team-ID` (resolved to `default_team_id` while still passing through full PostgreSQL 18 `FORCE ROW LEVEL SECURITY` and membership verification; passing any foreign `team_id` returns `PermissionDenied`). Multi-team mutation RPCs (`CreateTeam`, `ScheduleTeamDeletion`, `RestoreTeam`, `LeaveTeam`) return `iam.single_tenant_mode`.
- **Admission Mode (`iam.admission_mode`)**: Defaults to `INVITE_ONLY` after the first owner initializes the workspace (using copyable `MANUAL_LINK` invitation links when no outbound mailer is wired). Switch to `OPEN` if you want new signups to join the default workspace automatically as `MEMBER`. When `admin_http.enabled: true`, staff operators can also override or reset the runtime admission mode without restarting via `memoh.iam.admin.v1.AuthService/UpdateAdmissionSettings` (persisted in `public.iam_settings`).
- **Opting Into Multi-Tenant (`iam.tenancy.mode: multi_tenant`)**: Set `iam.tenancy.mode: multi_tenant` (or `MEMOH_IAM__TENANCY__MODE=multi_tenant`) at any time with **zero data migration**—`default_team_id` is already a standard `public.iam_teams` row. Note that `max_teams_per_user > 0` is only valid in `multi_tenant` mode.

### Transport Mode (`private_network` vs. `strict_tls`)

`security.transport_mode` decouples transport TLS requirements from environment labeling (`env`):

| Mode | Intended Topology | Behavior Outside Dev (`env: production`) |
| --- | --- | --- |
| `private_network` | Docker Compose, LAN, NAS, home-lab, or private VPC HTTP | Permits `http://` `public_base_url` / `frontend_base_url`, non-TLS internal PostgreSQL/Redis connections, and plain-HTTP cookies strictly on loopback/private/local hosts (public internet FQDNs behind a reverse proxy still keep `Secure` / `__Host-` cookie protection). **Still strictly rejects weak/placeholder (`dev-*`) secrets and keeps public gRPC reflection disabled.** |
| `strict_tls` | Internet-facing production behind HTTPS | Requires `https://` base URLs, PostgreSQL TLS (`sslmode=require` or stronger), Redis TLS, and `Secure` `__Host-memoh_sid` cookies. |

### Optional Zero-Redis Fallback

Redis is optional for single-node self-hosted deployments:

- Leave `redis.addrs` empty to run with zero Redis dependency. `memoh-oss` automatically wires its in-memory rate limiter (`MemoryRateLimiter`) and in-memory OAuth link store and logs `redis_mode=in_memory_fallback` at startup.
- Configure **Redis 8** (`redis.addrs`) when scaling across multiple replicas or when you want shared rate-limit counters and negative credential caches.

## Pure Environment Boot vs. Layered YAML Configuration

Configuration is loaded in layered priority: **built-in defaults -> optional YAML config file -> `MEMOH_*` environment variables (double underscore `__` separates nested keys) -> `MEMOH_*_FILE` mounted secret files**.

- **Zero-file boot**: `-config` defaults to `""`, booting directly from `MEMOH_*` environment variables overlaid onto `memoh-oss` defaults (`env: production`, `security.transport_mode: private_network`, `iam.tenancy.mode: single_tenant`, `iam.admission_mode: INVITE_ONLY`, `iam.local_password.enabled: true`, `admin_http.enabled: false`, `internal_rpc.enabled: false`, in-memory rate-limit fallback). Only `MEMOH_DB__DSN` and `MEMOH_SECURITY__SECRET_KEY` are required.
- **Explicit config path**: Passing `-config /path/to/missing.yaml` fails fast rather than silently ignoring a typo.

Example minimal production YAML (see [`deploy/configs/oss.selfhost.example.yaml`](../deploy/configs/oss.selfhost.example.yaml)):

```yaml
env: production

security:
  # Inject secret_key (>= 32 bytes) via MEMOH_SECURITY__SECRET_KEY or MEMOH_SECURITY__SECRET_KEY_FILE.
  transport_mode: private_network # private_network | strict_tls

db:
  # Inject credentials via MEMOH_DB__DSN or MEMOH_DB__DSN_FILE.
  dsn: "postgres://memoh:replace-with-strong-password@postgres:5432/memoh?sslmode=disable"

iam:
  public_base_url: "http://localhost:18080"
  frontend_base_url: "http://localhost:3000"
  tenancy:
    mode: single_tenant # single_tenant | multi_tenant
  admission_mode: INVITE_ONLY # INVITE_ONLY | OPEN | WAITLIST (requires admin_http.enabled: true)
  local_password:
    enabled: true
```

## Emergency Password Recovery (`memoh-oss reset-password`)

If a local administrator loses their password, an operator with host or container access can reset it directly via the `reset-password` subcommand (`memoh-oss reset-password [-config path] -email <addr> -password-stdin`). Always pass the new password via `-password-stdin` (e.g. from a quiet shell `read -r -s` prompt or mounted secret file)—never as a CLI argument that leaks into `ps aux` or shell history—and all existing sessions for that user are revoked atomically:

```sh
# Prompt quietly on the local terminal and pipe via -password-stdin (uses the same -config / MEMOH_* env):
read -r -s -p "New password: " NEW_PW && printf '\n'
printf '%s\n' "$NEW_PW" | memoh-oss reset-password -email admin@example.com -password-stdin
unset NEW_PW
```

Inside the 2-container Docker Compose stack:

```sh
read -r -s -p "New password: " NEW_PW && printf '\n'
printf '%s\n' "$NEW_PW" | docker compose -f deploy/compose.yaml exec -T memoh-oss \
  memoh-oss reset-password -email admin@example.com -password-stdin
unset NEW_PW
```

## Local Development Docker Compose Stack

For contributor development, the repository includes a full local dependency stack at [`deploy/dev/compose.yaml`](../deploy/dev/compose.yaml) with PostgreSQL 18 (6 least-privilege roles pre-initialized), Redis 8, Mailpit, RustFS S3, Mock OIDC, and an optional Grafana OTEL-LGTM observability profile:

```sh
mise install
mise run up
```

Or start only container dependencies (`mise run dev`, or `mise run dev:obs` to include Grafana OTEL-LGTM) and inspect active endpoints with `mise run dev:urls`:

- **PostgreSQL 18**: `127.0.0.1:15432` (6 least-privilege roles pre-initialized)
- **Redis 8**: `127.0.0.1:16379`
- **Mailpit**: SMTP `127.0.0.1:11025`, Web UI `http://127.0.0.1:18025`
- **RustFS S3**: API `http://127.0.0.1:19000`, Console `http://127.0.0.1:19001` (auto-creates `memoh-dev` bucket)
- **Mock OIDC (Dex)**: `http://127.0.0.1:18095/default`
- **Grafana OTEL-LGTM** (`obs` profile): `http://127.0.0.1:13000` (OTLP gRPC `:14317`, HTTP `:14318`)

For parallel Git worktrees, run `mise run worktree:env` to generate deterministic, non-overlapping port overrides in `.worktree.env`.

## Hardened Production: PostgreSQL 18 Six-Role Topology

For multi-tenant or high-assurance production deployments, separate database privileges into 6 dedicated PostgreSQL 18 roles (see [`deploy/dev/postgres/init-roles.sql`](../deploy/dev/postgres/init-roles.sql)). Every runtime role is `NOSUPERUSER NOBYPASSRLS`, and tenant tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`:

| Role | Config Block | Purpose |
| --- | --- | --- |
| `role_migrator` | `migrator.dsn` | Schema DDL owner running Goose migrations on startup (or dedicated init Job) |
| `role_app_tenant` | `db.dsn` | Public API pool constrained by transaction-local `app.team_id` and `app.actor_id` RLS |
| `role_worker` | `worker_db.dsn` | Background River workers (`domain_events`, `default`, `scheduler`, `maintenance`) |
| `role_admin_rw` | `admin_rw_db.dsn` | Optional `:18081` staff admin mutations (only needed when `admin_http.enabled: true`) |
| `role_admin_ro` | `admin_db.dsn` | Optional `:18081` read-only cross-tenant inspection (column-level restricted—cannot read `public.iam_user_passwords.password_hash`) |
| `role_system_ro` | *(NOLOGIN, granted `INHERIT FALSE` to `role_worker`)* | Scoped `SET LOCAL ROLE role_system_ro` inside `READ ONLY` transactions for cross-tenant metric polling and background scans (excludes `password_hash`) |

Provision strong random passwords for each login role and enforce `sslmode=verify-full` (or your managed PostgreSQL TLS CA policy).

### Full Multi-Tenant Production YAML Reference (Opt-In Planes + Redis + `strict_tls`)

```yaml
env: production
cell_id: "" # optional in standalone self-hosted deployments

security:
  transport_mode: strict_tls

telemetry:
  service_name: memoh-oss
  log_level: info
  log_format: json

public_http:
  addr: ":18080"
admin_http:
  enabled: true
  addr: ":18081"
internal_rpc:
  enabled: true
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
  tenancy:
    mode: multi_tenant
  admission_mode: "OPEN" # OPEN | WAITLIST | INVITE_ONLY
  local_password:
    enabled: false # set false when using OIDC / social OAuth / host-injected OutboundMailer
  session_cookie_name: "__Host-memoh_sid"
  webauthn:
    rp_id: "example.com"
    rp_display_name: "Memoh"
    rp_origins: ["https://app.example.com"]
  # Provision individual keys via *_FILE for independent rotation,
  # or set MEMOH_SECURITY__SECRET_KEY_FILE for HKDF derivation.

notifications:
  default_page_size: 20
  max_page_size: 100
  app_name: "Memoh"
  # Optional runtime overrides for plain-text inbox templates and i18n JSON bundles:
  # templates_override_dir: "/etc/memoh/inbox-overrides"
  # locale_override_dir: "/etc/memoh/locales"
```

### Secret Injection (`*_FILE`)

Use `MEMOH_*_FILE` environment variables pointing to mounted secret files (e.g., Kubernetes Secrets or Docker Secrets) rather than committing plaintext credentials into YAML:

- `MEMOH_SECURITY__SECRET_KEY_FILE` (32+ bytes master secret for HKDF sub-key derivation)
- `MEMOH_DB__DSN_FILE`
- `MEMOH_IAM__TOTP_ENCRYPTION_KEY_FILE` (32+ bytes; optional override when rotating independently of `security.secret_key`)
- `MEMOH_IAM__OTP_PEPPER_FILE` (only required when a host `OutboundMailer` enables Email OTP and rotating independently)
- `MEMOH_INTERNAL_RPC__SHARED_SECRET_FILE` (only required when `internal_rpc.enabled: true`)

## TLS, Post-Quantum Key Exchange & Fail-Closed Defaults

- **Production Startup Guardrails**: When `env` is not `local`/`dev`/`test`, startup fails closed if any development placeholder secret (`dev-*`) remains configured—even in `private_network` mode—or if `strict_tls` is active with plaintext `http://` URLs or non-TLS database/Redis links.
- **Diagnostic Endpoints Disabled by Default**: `diagnostics.pprof_enabled` (bound to loopback `diagnostics.pprof_addr`) and per-listener `grpc_reflection_enabled` (`public_http`, `admin_http`, `internal_rpc.http`) remain off by default and must only be enabled for controlled local or internal troubleshooting.
- **TLS 1.3 & Hybrid PQC**: Built with Go 1.27, outbound and inbound TLS 1.3 automatically negotiate `X25519MLKEM768` hybrid post-quantum key exchange with compatible peers while preserving interoperability with standard TLS 1.3 reverse proxies (Envoy, Nginx, Caddy).
- **Graceful Shutdown**: On `SIGTERM`, `/readyz` flips immediately to drain reverse proxy traffic, active HTTP requests complete within the shutdown window, River workers finish in-flight jobs, and database/Redis pools close cleanly in reverse order.

## Backup, Point-in-Time Recovery & Failed Migrations

- **Authoritative State**: Back up your PostgreSQL 18 database (`public.*` tables including `iam_*`, `notif_*`, `sys_*`, `river_*`, and `goose_db_version`) and your S3/object storage bucket (if enabled). Redis (when enabled) holds ephemeral rate-limit, negative-cache, and ceremony state; do not restore Redis snapshots after a database rollback—flush Redis instead.
- **Recommended Backup Baseline**: Enable continuous WAL archiving alongside encrypted daily physical snapshots (`pg_basebackup` or managed PostgreSQL snapshots) for point-in-time recovery (PITR). For small single-node instances, pair scheduled `pg_dump --format=custom` dumps with `pg_dumpall --globals-only` (capturing role definitions), and test restores periodically in an isolated environment.
- **Point-in-Time Restore Checklist**:
  1. Restore into a **fresh PostgreSQL 18 instance** rather than overwriting a live primary in place.
  2. In 6-role deployments, re-verify all 6 `NOSUPERUSER NOBYPASSRLS` roles (`role_migrator`, `role_app_tenant`, `role_worker`, `role_admin_rw`, `role_admin_ro`, and `NOLOGIN` `role_system_ro` granted to `role_worker` `WITH INHERIT FALSE`), confirm tenant tables still have `ENABLE` + `FORCE ROW LEVEL SECURITY`, and confirm column-level `password_hash` restrictions on `public.iam_user_passwords`.
  3. Before starting `memoh-oss`, inspect `public.river_job` for in-flight rows (`state IN ('available', 'running', 'retryable')`) to avoid replaying stale background events, and flush Redis (`FLUSHALL`) if Redis is enabled so negative caches, pending OAuth ceremonies, and rate-limit state cannot diverge from restored database state.
- **Failed Migrations (Forward-Only)**: Production schema upgrades are strictly forward-only—never run `goose down`. Standard transactional migrations roll back atomically without leaving dirty version rows; if a `-- +goose NO TRANSACTION` migration (such as `CREATE INDEX CONCURRENTLY`) fails mid-way, query `pg_index WHERE NOT indisvalid`, drop any `INVALID` index as `role_migrator` (`DROP INDEX CONCURRENTLY IF EXISTS ...`), and re-run migrations.

## Next Steps

- Configure local passwords, generic customer OIDC, Passkeys, TOTP MFA, and invitations in [Authentication & Access Control](authentication.md).
- Configure personal inbox preferences, plain-text templates, and locales in [Personal Inbox, Preferences & Localization](notifications-and-inbox.md).
