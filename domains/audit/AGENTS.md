# Audit Domain (`domains/audit`)

Owns append-only security and compliance audit streams (`audit_*` tables in the primary OLTP DB).

## Core Invariants
- **Append-Only Immutability**: `audit_team_events` grants `SELECT, INSERT` ONLY to `role_app_tenant` and `role_worker`, `SELECT` ONLY to `role_admin_ro` / `role_system_ro`, and enforces a `BEFORE UPDATE OR DELETE` PostgreSQL trigger (`SQLSTATE 55000`).
- **Tenant Isolation**: `audit_team_events` enforces `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` scoped to `app.team_id`. Customer RPC procedures (`audit.v1.AuditService/ListTeamEvents`) derive `TeamID` exclusively from verified `authctx.RequireTeam(ctx)` with `audit:read` permission.
- **Pure Public Contract**: `domains/audit/public` exposes `TeamRecorder` and pure Go domain models with zero `pgx`, `connect`, `gen/proto`, `river`, or `kernel/db` leaks.
