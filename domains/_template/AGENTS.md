# Domain Golden Path (`domains/_template`)

Use `NAME=<domain> mise run domain:new` to scaffold a new domain following this uniform 6-axis orthogonal layout.

## Uniform 6-Axis Orthogonal Directory Layout

Every domain follows the exact same structure (zero small-domain exemptions):

```text
domains/_template/
├── config.go                 # Axis 1: Single source of domain Config + DefaultConfig() + Validate()
├── config_test.go            # Mandatory config validation unit tests
├── module.go                 # Thin assembler: New(cfg Config, deps Dependencies) *Module implementing kernel/app interfaces
├── module_test.go            # Mandatory ValidateAllAnnotated(), plane isolation, auth, pagination, and Close() tests
├── public/                   # Pure Go cross-domain contract (100% GoDoc coverage)
│   ├── ids.go                # Strongly-typed typeid.ID aliases + New/Parse/FromUUID helpers
│   ├── api.go                # Narrow synchronous API interface and immutable DTOs
│   ├── errors.go             # Stable <domain>.* error codes and safe constructors
│   ├── events.go             # Versioned CloudEvents (.v1) constants and thin payload structs
│   └── permissions.go        # authctx.Permission constants and default role sets
└── internal/
    ├── domain/               # Axis 2: Pure aggregates, invariants, and value validation (zero DB/HTTP/OTel/SDK)
    ├── ports/                # Axis 3: Repo interfaces, internal DTOs, and pure JSON JobArgs (zero river/pgx/otel/httpkit)
    ├── metrics/              # Axis 4: OTel counters/gauges and PG advisory-locked state pollers (zero write logic)
    ├── store/                # Axis 5: Exclusive PostgreSQL/sqlc persistence boundary (only package allowed to import kernel/db/raw)
    ├── service/<aggregate>/  # Axis 6: Named use-case orchestration subpackage (zero non-test .go files in internal/service/ root!)
    ├── jobs/                 # Guarded async workers via kernel/jobs facade (ZERO raw github.com/riverqueue/river imports)
    └── transport/            # 1 Service 1 File ConnectRPC handlers (<domain>.go, <domain>_admin.go, rpc.go)
```

## Non-Negotiable Architecture Guardrails (Rules A–G, Enforced by `policy`)

- **Rule A (No Service Root Dumping)**: Never place non-test `.go` files directly in `internal/service/`. Every use-case package lives in a named subpackage (`internal/service/item/`).
- **Rule B (No Config Inversion)**: Never place `config.go` inside `internal/service/**`. The domain root `config.go` is the sole configuration source of truth.
- **Rule C (`internal/ports/` Purity)**: Never import `internal/store`, `internal/transport`, `internal/service`, `internal/jobs`, `internal/metrics`, `pgx/v5`, `river`, `connectrpc`, `protobuf`, `otel/metric`, or `kernel/httpkit`.
- **Rule D (`internal/metrics/` Isolation)**: Never import `internal/store`, `internal/transport`, `internal/service`, `internal/jobs`, `connectrpc`, `protobuf`, `pgx/v5`, `kernel/db/raw`, or `kernel/httpkit`.
- **Rule E (`internal/service/**` Zero Leaks)**: Never import `internal/store`, `internal/transport`, `pgx/v5`, `river`, `connectrpc`, `protobuf`, `kernel/db/raw`, `kernel/httpkit`, `go.opentelemetry.io/otel/metric`, or concrete external vendor packages.
- **Rule F (No Pseudo-Splits or God Objects)**: Inject only the narrow ports each subpackage actually requires; never wrap a giant core struct in pass-through facades.
- **Rule G (Zero Internal Exports at Domain Root)**: Exported types, fields, functions, methods, and constants in `domains/_template/*.go` must never reference any `internal/` package.

## Protobuf Package Naming & 4-Axis Authorization Contract

- Split Protobuf contracts by physical plane using `memoh.*` packages (enforced by `policy.CheckProtoSources` / `rule_proto_package_naming`):
  - Customer plane: `api/proto/memoh/template/v1/template.proto` (`package memoh.template.v1;`, `TemplateService`, `option (memoh.common.v1.service_auth) = {plane: PLANE_CUSTOMER};`)
  - Staff plane: `api/proto/memoh/template/admin/v1/template.proto` (`package memoh.template.admin.v1;`, `TemplateService`, `option (memoh.common.v1.service_auth) = {plane: PLANE_STAFF};`)
  - Cluster-internal S2S plane (when needed): `api/proto-internal/memoh/<domain>/<capability>/v1/` (`package memoh.<domain>.<capability>.v1;`, `PLANE_INTERNAL`)
- Hard package naming rules: NEVER use cross-language reserved keywords (`internal`, `private`, `public`, `protected`, `default`, `class`, `interface`, `enum`, `std`) as Protobuf package segments, and ZERO `buf:lint:ignore RPC_REQUEST_STANDARD_NAME` or `buf:lint:ignore RPC_RESPONSE_STANDARD_NAME` suppressions are permitted.
- Annotate every RPC with 4-axis `(memoh.common.v1.method_auth)` (`auth`, `scope`, `allow_machine`, `permission`) and verify `ValidateAllAnnotated()` on plane-bound `rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER / PLANE_STAFF)`.
- Mirror 1 Service 1 File inside `internal/transport/` (`template.go`, `template_admin.go` with a dedicated `adminHandler` struct, plus shared constructor/mappers in `rpc.go`), reading verified `TeamID`/`ActorID` solely from `authctx.RequireTeam(ctx)`.

## Keyset Pagination & Filtering (`kernel/pagination`)

- All unbounded list RPCs (such as `memoh.template.admin.v1.TemplateService.ListItems`) use opaque keyset cursors (`limit`, `page_token` -> `next_page_token`) and zero `OFFSET`.
- Validate limits with `pagination.ValidateLimit` (rejecting negative values with `pagination.invalid_limit`), escape search queries with `pagination.EscapeLike` alongside SQL `ESCAPE '\'`, decode/encode cursors with `pagination.DecodeTimeUUID` / `pagination.EncodeTimeUUID`, query `limit + 1` rows, and slice with `pagination.TrimPage`.

## Guarded Background Jobs (`kernel/jobs`) & Event Subscribers

- Never import `github.com/riverqueue/river` in domain code. Define pure JSON `JobArgs` in `internal/ports/` without any `TraceParent` fields (`kernel/jobs` propagates W3C trace metadata automatically).
- Register typed queues via `reg.DefineQueue(...)` and workers via `jobs.RegisterTask`, `jobs.RegisterFanoutScanner`, `jobs.RegisterPeriodicCleanup`, or `jobs.RegisterPeriodicTicker`.
- Register async CloudEvents consumers via `Module.RegisterEventSubscribers` (`events.Subscriber`); `kernel/events` owns `sys_event_inbox` idempotency automatically.

## Standard Lifecycle, Logging & Seeding

- Construct every module with `New(cfg Config, deps Dependencies) *Module` using canonical `Dependencies` field names (`Pool`, `AdminReader`, `AdminWriter`, `SystemReader`, `Events`, `Jobs`, `Flags`, `StaffAuditor`, `MeterProvider`, `TracerProvider`, `Logger`, `Now`) and implement the relevant `kernel/app` interfaces (`RegisterPublic`, `RegisterAdmin`, `RegisterWorkers`, `RegisterEventSubscribers`, `RunMetrics`, `Close`, `SiteFeatures`, `RolePermissions`).
- Use typed `slog` attributes (`slog.String`, `slog.Int64`) with static `snake_case` messages; default nil loggers to `slog.New(slog.DiscardHandler)` and never call `slog.Default()`.
- Keep deterministic local development fixtures in the standalone zero-tag `cmd/seed` binary rather than build-tagged domain seed files.
- Document every `Config` field with `json:"..."` and `doc:"..."` tags.
