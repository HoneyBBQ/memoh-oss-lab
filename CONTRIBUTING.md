# Contributing to Memoh

Thank you for your interest in contributing to Memoh. This guide describes the local development setup, repository standards, and pull request checklist. See [AGENTS.md](AGENTS.md) for a concise architecture and command quick reference.

## Prerequisites

- **[mise](https://mise.jdx.dev/)** — installs and pins Go 1.27, Node.js 26, pnpm 11, Buf, sqlc, golangci-lint v2, Air, and govulncheck from [`mise.toml`](mise.toml)
- **Docker** with Compose — runs PostgreSQL 18 (6 roles), Redis 8, Mailpit, RustFS S3, Mock OIDC, and optional Grafana OTEL-LGTM

## Local Development Workflow

1. Install pinned tools and verify your environment:

   ```sh
   mise install
   mise run setup
   ```

2. Start local dependencies, seed deterministic dev fixtures, and launch `memoh-oss` with hot reload:

   ```sh
   mise run up
   ```

   Use `OBS=1 mise run up` to include Grafana OTEL-LGTM, `WATCH=0 mise run up` to run without Air, or `mise run worktree:env` to isolate ports for parallel Git worktrees.

3. Inspect local endpoints, run scenarios, or audit email templates:

   ```sh
   mise run dev:urls
   mise run sim
   mise run email:audit
   ```

4. After modifying `.proto` files, SQL queries, email templates, or configuration structs, regenerate derived artifacts offline:

   ```sh
   mise run gen
   ```

5. Run the fast inner loop or full pre-PR verification gate:

   ```sh
   mise run test:fast    # fast -short -race unit & policy tests (no Docker)
   mise run check        # full mod-tidy, lint, proto, sqlc, config-schema, email, web, build & -race tests
   ```

## Repository Standards

### English-Only Source & Documentation Policy

- All source files (`.go`, `.proto`, `.sql`, `.ts`, `.tsx`, `.yaml`, `.yml`, `mise.toml`) and code comments must be written in **English** (excluding localized message/template bundles under `locales/` or `dist/`).
- All documentation files (`*.md`) must be written in **English**, except explicit localized mirrors such as `README_CN.md`.
- Automated checks in `policy/docs_policy_test.go` enforce language hygiene and zero broken relative Markdown links.

### Architecture & Boundary Guardrails

- **Domain Layering**: Keep domain logic pure in `internal/domain/`, repository/external contracts in `internal/ports/`, orchestration in `internal/service/<feature>/`, SQL adapters in `internal/store/`, ConnectRPC/HTTP handlers in `internal/transport/`, background workers in `internal/jobs/`, and optional single-domain integration tests in test-only `internal/integration/`.
- **Database Safety**: Access PostgreSQL only through `kernel/db` opaque helpers (`WithinTeamTx`, `WithinTeamRead`, `WithinGlobalTx`, `WithinSystemRead`). Never add cross-domain foreign keys or joins; every tenant-scoped table must enforce `ENABLE` and `FORCE ROW LEVEL SECURITY`.
- **Zero `if dev` & Zero Build Tags**: Never guard dev logic with build tags or environment-name checks inside production packages. Keep seeding and simulation strictly in `cmd/seed` and `tools/devsim`.
- **Protobuf Contracts**: Declare packages under `memoh.<domain>.v1` or `memoh.<domain>.admin.v1` in `api/proto/` (and cluster-internal S2S protos under `api/proto-internal/memoh/<domain>/<capability>/v1`). Avoid cross-language reserved keywords (`internal`, `private`, `public`, etc.) as package segments and annotate every service/RPC with `memoh.common.v1.service_auth` and `memoh.common.v1.method_auth`.
- **Testing**: Include unit tests for pure domain logic and PostgreSQL-backed integration tests for store, RLS, and service invariants. Always verify with `-race`.

## Pull Request Checklist

- [ ] `mise run gen` produces zero uncommitted diff on generated files.
- [ ] `mise run check` passes locally (linters, migration lint, email drift check, architecture boundary tests, docs policy tests, web checks, binary hygiene, and race-enabled Go tests).
- [ ] New configuration keys include validation in `Validate()` and sensible safe defaults.
- [ ] Documentation under `docs/` is updated if user-facing behavior or configuration changed.
- [ ] Commit messages follow Conventional Commits (`feat(iam): ...`, `fix(notifications): ...`, `docs: ...`).
