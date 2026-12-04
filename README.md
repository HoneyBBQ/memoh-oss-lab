# Memoh

[Chinese (Simplified)](README_CN.md)

Memoh is a self-hosted open-source platform for passwordless identity, multi-tenant team access control, and transactional notifications. The single `memoh-oss` binary serves the public API (`:18080`), isolated staff admin API (`:18081`), internal workload RPC listener (`:19090`), and background job workers on PostgreSQL 18 and Redis.

## Highlights

- **Passwordless-First Identity & MFA**: Email OTP, WebAuthn Passkeys, TOTP authenticator apps with recovery codes, Google / GitHub / Apple OAuth, generic workforce OIDC with declarative custom roles, and offline Break-Glass recovery.
- **Multi-Tenant Isolation**: Team-as-root isolation backed by PostgreSQL 18 `FORCE ROW LEVEL SECURITY` and least-privilege database roles with zero `BYPASSRLS`.
- **Machine Credentials & CLI Auth**: Scoped Personal Access Tokens (`mc_pat_*`), Team API Keys (`mc_tk_*`), configurable rotation grace windows, and RFC 8628 CLI Device Authorization.
- **Transactional Notifications**: Physically isolated critical auth and default delivery queues, built-in SMTP transport, offline-compiled pure-Go email & in-app inbox templates with `kernel/i18n` localization, runtime template overrides, and RFC 8058 one-click unsubscribe.
- **Type-Safe Contracts**: ConnectRPC v2 + Protobuf contracts (`memoh.*`) with deterministic local code generation for Go and TypeScript (`@memoh/api-sdk`).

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
mise run sim            # run local devsim onboarding & email-gallery scenarios
mise run email:audit    # render built-in emails to Mailpit and run caniemail HTML checks
mise run gen            # regenerate Protobuf, Web SDK, sqlc, email templates & config schemas
mise run check          # run linters, drift checks, web checks, build & race-enabled tests
mise run worktree:env   # generate isolated ports in .worktree.env for parallel Git worktrees
mise run dev:down       # stop local Docker Compose containers
```

## Documentation

- **[Self-Hosting Guide](docs/self-hosting.md)** — Production deployment topology, PostgreSQL 18 role setup, configuration reference, diagnostics toggles, and TLS/PQC hardening.
- **[Authentication & Access Control](docs/authentication.md)** — Email OTP, Passkeys, TOTP MFA, OAuth/OIDC, custom staff roles, Break-Glass recovery, PATs, and Team API Keys.
- **[Email & Localization Customization](docs/email-customization.md)** — SMTP configuration, pure-Go template compilation, runtime template overrides (`templates_override_dir`), and adding new locales.

## Community, Agents & Security

- **[Contributing Guide](CONTRIBUTING.md)** — Development workflow, testing expectations, and pull request checklist.
- **[Agent Guide](AGENTS.md)** — Concise repository map, architectural invariants, and L0/L1/L2 `mise` verification commands.
- **[Security Policy](SECURITY.md)** — Vulnerability reporting process and security posture.
