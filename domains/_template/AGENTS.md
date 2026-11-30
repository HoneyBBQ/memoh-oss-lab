# Domain Golden Path Template (`domains/_template`)

Use `make new-domain NAME=<domain>` to scaffold a new domain from this directory.

## Non-Negotiable Architecture Invariants

1. **`public/` is Pure Go**:
   - Contains narrow interfaces, DTOs, `typeid.ID` resource identifiers, `authctx.Permission` constants, versioned CloudEvents structs (`.v1`), and stable `<domain>.*` error codes.
   - **NEVER** import `pgx`, `river`, `connect`, `gen/proto`, `kernel/db`, or any `internal/` package inside `public/`.
2. **`internal/service/` Owns Transaction Orchestration**:
   - Defines narrow consumer-side ports in `ports.go`.
   - Passes opaque `db.Tx` / `db.ReadTx` tokens via `WithinTeamTx` and `WithinTeamRead`.
   - **NEVER** import `pgx`, `sqlcgen`, `river`, `connect`, `gen/proto`, `store`, or `kernel/db/raw`.
   - Unit test pure business logic with `kernel/db/dbtest`, `kernel/events/eventstest`, and `kernel/jobs/jobstest` (zero database required).
3. **`internal/store/` is the Exclusive Persistence Boundary**:
   - Queries live in `internal/store/queries/*.sql` and **ONLY** touch tables prefixed with `<domain>_` (plus shared `event_inbox`).
   - Centralized DDL migrations live in top-level `db/migrations/*.sql` (Pattern A unified primary OLTP DB, zero cross-domain FKs) with `SET lock_timeout = '2s'; SET statement_timeout = '30s';` and `FORCE ROW LEVEL SECURITY` on every `team_id` table.
   - Unwraps tokens via `kernel/db/raw` and translates `pgx` errors into safe `*apperr.Error` values without leaking SQL text to clients.
4. **`internal/transport/` Enforces Fail-Closed ConnectRPC Auth**:
   - Implements generated `*v1connect.*Handler` interfaces and mounts them via `rpckit.ServiceRegistrar.MountRouter` with mandatory `(common.v1.method_auth)` Protobuf options.
   - Keeps `*pb.Xxx`, `timestamppb`, and `connectrpc.com/connect` strictly confined to `internal/transport/`.
   - Reads verified `TeamID` and `ActorID` exclusively from `authctx.RequireTeam(ctx)`, never from untrusted request fields on customer procedures.
   - **NEVER** import `store` or `kernel/db`.
5. **Workers & Consumers**:
   - Every enqueued River queue and job kind in `service/` must be registered in `RegisterWorkers` with a finite `Timeout()`.
   - Every async CloudEvents handler must deduplicate via `event_inbox` inside the same local transaction.
