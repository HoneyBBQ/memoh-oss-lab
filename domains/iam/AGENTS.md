# IAM Domain (`domains/iam`)

Owns customer identities (`iam_users`), root tenant teams (`iam_teams`), and role-based memberships (`iam_team_members`) in the primary OLTP DB.

## Core Invariants
- **Team-as-Root Isolation**: `iam_teams` (`id = app.team_id`) and `iam_team_members` (`team_id = app.team_id`) enforce `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` for `role_app_tenant`, with explicit `SELECT` policies for `role_admin_ro` and `role_system_ro`.
- **Single-Transaction Onboarding**: `CreateUserAndTeam` provisions `iam_users`, `iam_teams`, `iam_team_members` (`OWNER`), and publishes `iam.team.created.v1` inside one atomic `WithinTeamTx`.
- **Pure Public & Service Boundaries**: `domains/iam/public` and `domains/iam/internal/service` remain 100% pure Go with zero `connect` or `gen/proto` imports; Protobuf translation is strictly confined to `domains/iam/internal/transport`.
- **Zero-Database Unit Testing**: `internal/service/service_test.go` verifies onboarding, feature flag kill-switches, team lookup, and member addition in memory using `dbtest.FakeTeamTransactor` and `eventstest.FakePublisher`.
