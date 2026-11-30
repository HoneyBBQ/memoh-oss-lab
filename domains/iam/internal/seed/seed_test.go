//go:build devseed

package seed_test

import (
	"context"
	"testing"

	"github.com/felinics/memoh/v2/domains/iam/internal/seed"
	"github.com/felinics/memoh/v2/domains/iam/public"
)

type recordingSeeder struct {
	calls int
	last  public.CreateUserAndTeamResult
}

func (r *recordingSeeder) UpsertSeedTeam(_ context.Context, user public.User, team public.Team) (public.CreateUserAndTeamResult, error) {
	r.calls++
	r.last = public.CreateUserAndTeamResult{
		User: user,
		Team: team,
		Membership: public.TeamMember{
			TeamID:   team.ID,
			UserID:   user.ID,
			Role:     public.RoleOwner,
			JoinedAt: team.CreatedAt,
		},
	}
	return r.last, nil
}

func TestRunIsDeterministicAndIdempotent(t *testing.T) {
	t.Parallel()

	seeder := &recordingSeeder{}
	first, err := seed.Run(t.Context(), seeder)
	if err != nil {
		t.Fatalf("first seed.Run failed: %v", err)
	}
	second, err := seed.Run(t.Context(), seeder)
	if err != nil {
		t.Fatalf("second seed.Run failed: %v", err)
	}
	if first.User.ID != second.User.ID || first.Team.ID != second.Team.ID {
		t.Fatalf("expected deterministic IDs across repeated seed runs: %+v vs %+v", first, second)
	}
}
