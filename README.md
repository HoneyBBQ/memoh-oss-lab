# Memoh 2.0 (`github.com/felinics/memoh/v2`)

Hub-and-Spoke Open-Core modular-monolith foundation for Memoh 2.0 (`Go 1.27`, single primary OLTP `PostgreSQL 18` with Go soft isolation + zero-`BYPASSRLS` `FORCE RLS`, nested `/ee/go.mod` + `go.work`, unified `ConnectRPC v2` + `Protobuf` + `Buf` + `Connect-Web` v2, `kernel/httpkit` encapsulated HTTP edge primitives, `River` transactional jobs, and explicit compile-time constructor DI — with zero `//go:build` tags on business code).

## Open-Core Repository Layout (`Root = Self-Contained OSS` · `/ee/ = Nested Go Module Cloud SaaS Overlay`)

Deleting `ee/`, `go.work`, `go.work.sum`, `.github/workflows/ee-*`, and `copy.bara.sky` leaves a 100% self-contained, runnable, testable Open-Source repository (`github.com/felinics/memoh/v2`):

### Open-Source Core (Root)
- `cmd/memoh-oss/` — Standalone self-hosted OSS single-binary server + River workers (`deploy/dev/configs/oss.yaml`), running unified Pattern A migrations (`goose_db_version` + River) with `quota.UnlimitedGuard()` and `quota.NoopMeter()`
- `cmd/config-schema-export/` & `cmd/seed/` — Pure OSS Draft 2020-12 JSON Schema exporter (`deploy/dev/configs/config.schema.json`) and `devseed` IAM/Audit fixture runner with zero EE fields or imports
- `proto/` & `gen/proto/` — Public OSS Protobuf contracts (`common/`, `iam/`, `audit/`, `template/`) and generated Go/ConnectRPC v2 stubs (`buf.yaml` + `buf.gen.yaml`)
- `db/migrations/` & `sqlc.yaml` — Unified flat primary OLTP `goose` SQL migrations (Pattern A, zero cross-domain SQL foreign keys) tracked in `goose_db_version`
- `kernel/` — Domain-agnostic infrastructure libraries (`config`, `flags`, `apperr`, `typeid`, `authctx`, `db`, `redis`, `storage`, `httpclient`, `events`, `jobs`, `quota`, `httpkit`, `rpckit`, `telemetry`)
- `domains/` — Open-Source business domains (`_template`, `audit`, `iam`) enforcing commercial extension seams exclusively via `kernel/quota`
- `internal/bootstrap/` — Pure OSS explicit constructor wiring (`Assemble` / `AssembleWithExtension`), zero `ee/` imports
- `web/` — Pure OSS `pnpm` workspace (`web/packages/api-sdk/` `@memoh/api-sdk` Connect-Web v2 + Connect-Query v2 SDK) with isolated `web/pnpm-lock.yaml`
- `policy/` & `tools/` — AST boundary rules (`Rule 1–5`, scanning both OSS and `ee/` when present), SQL/RLS/cross-domain-FK `migrationlint`, and domain `scaffold` CLI
- `.github/workflows/oss-ci.yml` — Public OSS `GOWORK=off go mod tidy -diff`, `buf lint`, `migrationlint`, `-race` test suite, and `pnpm --dir web install --frozen-lockfile` workflow

### Proprietary Cloud EE Overlay (`ee/` Nested Module & `ee/web/`)
- `ee/go.mod` & `go.work` — Nested `github.com/felinics/memoh/v2/ee` module requiring root `github.com/felinics/memoh/v2` while keeping root `go.mod` 100% pure OSS
- `ee/cmd/` — Cloud SaaS 5-binary production topology (`api`, `worker`, `llm-relay`, `sandbox-gateway`, `tunnel-gateway`) and Cloud dev/schema tools (`local-allinone`, `config-schema-export`, `seed`)
- `ee/bootstrap/` — Layers `ee/domains/billing` (`quota.Guard` + `BillingService`) and optional `ee/db/migrations/analytics` onto `internal/bootstrap`
- `ee/proto/` & `ee/gen/proto/` — Commercial SaaS Protobuf contracts (`billing/v1/billing.proto`) compiled via `ee/buf.yaml` + `ee/buf.gen.yaml`
- `ee/db/migrations/` & `ee/sqlc.yaml` — Proprietary analytics SQL migrations (`ee/db/migrations/analytics/*.sql`) and `sqlc` queries against `../db/migrations`
- `ee/domains/billing/` — Commercial subscription & plan entitlement vertical slice implementing `BillingServiceHandler`, `AdminBillingServiceHandler`, and `kernel/quota.Guard`
- `ee/web/` — Closed-source SaaS billing and staff-admin UI overlay with isolated `ee/web/package.json` and `ee/web/pnpm-lock.yaml`
- `copy.bara.sky` & `.github/workflows/ee-sync-oss.yml` — Copybara-style incremental fast-forward OSS sync tracking `Origin-RevId: <ee-sha>` trailers (never `git-filter-repo` or `git push --force`)

## Quickstart & Local Verification

```bash
make gen          # Generate OSS + EE Protobuf/ConnectRPC stubs, sqlc, and config JSON schemas
make oss-check    # Verify GOWORK=off go mod tidy/test + standalone stripped OSS temp-dir export & frozen lockfile
make check        # Full CI gate: golangci-lint v2, migrationlint, proto/schema drift, oss-check, and go test -race
make dev          # Boot local PostgreSQL 18 (single primary memoh DB + non-BYPASSRLS roles), Redis 8, and Mailpit
```

### Open-Core Verification Modes

- **Standalone OSS verification (`make oss-check`)**: Runs `GOWORK=off go mod tidy -diff` and `GOWORK=off go test -race -count=1 ./...`, exports a stripped OSS tree into a temporary directory (excluding `ee/`, `go.work*`, `copy.bara.sky`, and `.github/workflows/ee-*`), and verifies `buf lint`, `migrationlint`, `go build ./cmd/...`, `go test ./...`, and `pnpm --dir web install --frozen-lockfile`.
- **Full repository gate (`make check`)**: Runs `golangci-lint` v2 and `migrationlint` across OSS (and `ee/` when present), checks Protobuf and JSON Schema zero-drift (`make proto-check` + `make config-schema-check`), runs `make oss-check`, and executes race-enabled unit, AST boundary policy, and PostgreSQL 18 `FORCE RLS` integration tests.

## Toolchain & Community Contributions

- **Toolchain baseline**: Go `1.27`, PostgreSQL `18`, Buf CLI, and Node.js `22` with `pnpm 11`.
- **Pull request preflight**: Run `buf lint`, `GOWORK=off go test -race -count=1 ./...`, and `pnpm --dir web install --frozen-lockfile` locally before submitting a pull request.
- **SQL migration discipline**: Keep each migration domain-scoped without cross-domain foreign keys, and verify `go run ./tools/migrationlint` passes before opening a pull request.
- **Boundary verification**: Run `GOWORK=off go test ./policy` locally to confirm zero open-core or domain layering violations before submitting a pull request.
