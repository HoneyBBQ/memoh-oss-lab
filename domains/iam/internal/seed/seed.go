//go:build devseed

package seed

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
)

// Deterministic UUIDv7 fixture constants for local development seeding.
const (
	DemoOwnerUUID = "01950000-0000-7000-8000-000000000001"
	DemoTeamUUID  = "01950000-0000-7000-8000-000000000010"
	DemoOwnerMail = "founder@dev.memoh.ai"
	DemoTeamSlug  = "memoh-dev"
)

// TeamSeeder is implemented by IAM Service to provision deterministic fixtures idempotently.
type TeamSeeder interface {
	UpsertSeedTeam(ctx context.Context, user public.User, team public.Team) (public.CreateUserAndTeamResult, error)
}

// Run idempotently seeds the canonical local development founder user and team.
func Run(ctx context.Context, seeder TeamSeeder) (public.CreateUserAndTeamResult, error) {
	ownerRaw, err := uuid.Parse(DemoOwnerUUID)
	if err != nil {
		return public.CreateUserAndTeamResult{}, err
	}
	teamRaw, err := uuid.Parse(DemoTeamUUID)
	if err != nil {
		return public.CreateUserAndTeamResult{}, err
	}

	epoch := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	user := public.User{
		ID:          public.UserIDFromUUID(ownerRaw),
		Email:       DemoOwnerMail,
		DisplayName: "Dev Founder",
		CreatedAt:   epoch,
	}
	team := public.Team{
		ID:          public.TeamIDFromUUID(teamRaw),
		Slug:        DemoTeamSlug,
		DisplayName: "Memoh Dev Team",
		CreatedBy:   user.ID,
		CreatedAt:   epoch,
	}
	return seeder.UpsertSeedTeam(ctx, user, team)
}
