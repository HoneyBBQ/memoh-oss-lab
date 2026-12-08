# IAM Domain (`domains/iam`)

Owns customer identities (`iam_users`), root tenant teams (`iam_teams`), role-based memberships (`iam_team_members`), authentication factors/ceremonies, OAuth/OIDC federation, workforce staff authentication, and machine credentials (PATs and Team API keys) in the primary OLTP DB.

## Orthogonal Package DAG
`domain ← ports ← metrics ← shared ← {team, factor} ← {credential, identity} ← {federation, admin} ← {jobs, transport}`
- `internal/webauthn/` isolates `go-webauthn` behind `ports.WebAuthnProvider`.
- `internal/oauthprov/` implements concrete `spi.IdentityProvider` drivers (`OIDCProvider`, `GitHubProvider`, `AppleProvider`) without vendor branches in core service or transport code.
- `internal/store/` implements aggregate-scoped PostgreSQL repositories and Redis caches (`NegativeCache`, `PendingOAuthLinkStore`).
- `internal/jobs/` registers background team purge (`default` queue) and Type 2 batched operational cleanup (`maintenance` queue) strictly via `kernel/jobs` (zero raw `river` imports).
- `internal/transport/` splits ConnectRPC handlers 1:1 across 9 services — `memoh.iam.v1` (`AuthService`, `AccountService`, `TeamService`, `CredentialService`), `memoh.iam.admin.v1` (`AccountService`, `AuthService`, `StaffService`, `TeamService`), and `memoh.iam.authz.v1` (`AuthzService`) — plus polymorphic SPI-driven OAuth HTTP routes.
- `internal/integration/` hosts single-domain PostgreSQL 18 integration tests (`customer_lifecycle_pg_test.go`).

## Core Invariants
- **Team-as-Root Isolation**: `iam_teams` (`id = app.team_id`) and `iam_team_members` (`team_id = app.team_id`) enforce `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` for `role_app_tenant`, with explicit `SELECT` policies for `role_admin_ro` / `role_system_ro` and admin/staff mutations routed through `AdminWriter` (`role_admin_rw`).
- **Single-Transaction SPI Guards**: `CreateTeam`, invite-free signup provisioning, `TransferOwnership`, and `ScheduleTeamDeletion` acquire `LockTeamOwner` / `LockTeamLifecycle` (`pg_advisory_xact_lock`), pre-fetch owned active team IDs inside the same transaction via `ListOwnedActiveTeamIDsInTx`, and pass the active transaction's `db.ScopedReader` / `db.Reader` directly into `iam/spi` `TeamAdmissionMiddlewares` (zero 2nd PG connection, zero pool deadlock, zero nested transactions).
- **Polymorphic SPI Federation & Open-Set RBAC**: Built-in OSS customer/staff identity providers and extension providers register into `spi.IdentityProviderRegistry`; staff/team roles and account/lifeline permissions resolve via `spi.StaffRoleRegistry` and `spi.TeamRolePolicy`.
- **Scoped GUCs**: IAM store helpers clear private transaction-local GUCs (`app.iam_erasure_email`, `app.api_key_sha256`, `app.invite_token_sha256`) in a `defer` on return, and `db.WithActorScope` saves/restores `app.actor_id` around actor-scoped queries.
- **Unified MFA & Deferred OAuth Auto-Link**: Both TOTP and Passkeys enforce strong-factor MFA uniformly; OAuth auto-linking defers `iam_oauth_identities` insertion until after MFA passes.
- **Zero-PII Events**: `WaitlistApprovedV1` and `SecurityAlertV1` carry opaque IDs only (`EntryID`, `UserID`).
- **Domain-Owned Admission Settings**: Customer signup admission mode (`OPEN` / `INVITE_ONLY` / `WAITLIST`) resolves through `shared.AdmissionResolver` overlaying nullable `public.iam_settings.admission_mode` (writable exclusively by `role_admin_rw` via audited `AuthService/UpdateAdmissionSettings`, cached with 10s TTL + Redis Pub/Sub `iam:settings:invalidate`) above the configured `iam.admission_mode` default with zero startup resurrection.
