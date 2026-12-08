# Memoh

[Chinese (Simplified)](README_CN.md)

Memoh is a self-hosted open-source platform for identity, team access control, and personal in-app notifications. The single `memoh-oss` binary runs with just **PostgreSQL 18** (Redis is optional), exposes the public customer API (`:18080`) in single-tenant mode by default, and supports opting into multi-tenant teams, an isolated staff admin plane (`:18081`), and an internal workload RPC listener (`:19090`).

## Highlights

- **1-Minute Self-Hosting & Flexible Auth**: Ships with optional built-in Argon2id local passwords + first-run Web Setup (zero SMTP / zero external IdP required) alongside WebAuthn Passkeys, TOTP MFA with recovery codes, Google / GitHub / Apple OAuth, generic customer OIDC (Keycloak, Authelia, Pocket ID, Zitadel), optional host-injected Email OTP (`iam/spi.OutboundMailer`), and `MANUAL_LINK` team invitations.
- **Zero-RLS-Degradation Single-Tenant & Multi-Tenant**: Defaults to a single shared workspace (`public.iam_instance_state`) while preserving full PostgreSQL 18 `FORCE ROW LEVEL SECURITY` and least-privilege roles (zero `BYPASSRLS`), with zero-migration opt-in to multi-tenant teams.
- **Optional Zero-Redis & Zero-File Boot**: Boots directly from `MEMOH_*` environment variables (only `MEMOH_DB__DSN` + `MEMOH_SECURITY__SECRET_KEY` required), derives sub-keys via HKDF, and falls back cleanly to in-memory rate limiting when `redis.addrs` is omitted.
- **Machine Credentials & CLI Auth**: Scoped Personal Access Tokens (`mc_pat_*`), Team API Keys (`mc_tk_*`), configurable rotation grace windows, and RFC 8628 CLI Device Authorization.
- **Personal Inbox & 4NF Preferences**: Actor-scoped `FORCE RLS` personal in-app inbox (`public.notif_inbox_items`), 4NF per-channel preference inheritance (`public.notif_preferences`), plain-text `text/template` + `kernel/i18n` localization, runtime overrides, and open `spi.Extension` hooks.
- **Type-Safe Contracts**: ConnectRPC v2 + Protobuf contracts (`memoh.*`) with deterministic local code generation for Go and TypeScript (`@memoh/api-sdk`).

## Quick Start (Self-Hosting with Docker Compose)

Run Memoh with just two containers (`memoh-oss` + PostgreSQL 18; zero Redis, zero SMTP, zero config file) via [`deploy/compose.yaml`](deploy/compose.yaml):

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export MEMOH_SECRET_KEY="$(openssl rand -hex 32)"
docker compose -f deploy/compose.yaml up -d
```

See the [Self-Hosting Guide](docs/self-hosting.md) for `strict_tls`, custom domains, optional Redis, multi-tenant opt-in, and `memoh-oss reset-password`.

## Quick Start (Local Development)

Prerequisites: **[mise](https://mise.jdx.dev/)** (installs pinned Go 1.27, Node.js 26, pnpm, Buf, sqlc, golangci-lint v2, Air, and govulncheck from [`mise.toml`](mise.toml)) and **Docker with Compose**.

```sh
mise install
mise run up
```

`mise run up` starts PostgreSQL 18 (pre-initialized with 6 least-privilege roles), Redis 8, Mailpit (`http://127.0.0.1:18025`), RustFS S3 (`http://127.0.0.1:19000`, console `:19001`), and Mock OIDC (`http://127.0.0.1:18095/default`), runs migrations and idempotent dev fixtures, and launches `memoh-oss` with Air hot reload (set `OBS=1` to include Grafana OTEL-LGTM, or `WATCH=0` to run without Air).

Useful development commands:

```sh
mise run dev:urls       # print all local endpoints (honors .worktree.env)
mise run seed           # load deterministic development fixtures (PROFILE=rich|minimal, JSON=1)
mise run sim            # run local devsim onboarding & security scenarios
mise run gen            # regenerate Protobuf, Web SDK, sqlc & config schemas
mise run check          # run linters, drift checks, web checks, build & race-enabled tests
mise run worktree:env   # generate isolated ports in .worktree.env for parallel Git worktrees
mise run dev:down       # stop local Docker Compose containers
```

## Documentation

- **[Self-Hosting Guide](docs/self-hosting.md)** — 2-container Docker Compose quickstart, zero-file environment boot, `private_network` vs `strict_tls`, optional Redis, single/multi-tenant toggles, emergency password reset, and PostgreSQL 18 hardening.
- **[Authentication & Access Control](docs/authentication.md)** — `SiteService/GetSiteMeta` capabilities, Argon2id local passwords & Web Setup, generic customer OIDC, Passkeys, TOTP MFA, `MANUAL_LINK` invitations, host-injected Email OTP, opt-in staff roles, and machine credentials.
- **[Personal Inbox, Preferences & Localization](docs/notifications-and-inbox.md)** — Actor-scoped inbox, 4NF per-channel preference inheritance, plain-text templates, runtime overrides, and adding new locales.

## Community, Agents & Security

- **[Contributing Guide](CONTRIBUTING.md)** — Development workflow, testing expectations, and pull request checklist.
- **[Agent Guide](AGENTS.md)** — Concise repository map, architectural invariants, and L0/L1/L2 `mise` verification commands.
- **[Security Policy](SECURITY.md)** — Vulnerability reporting process and security posture.
