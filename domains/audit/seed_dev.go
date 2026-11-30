//go:build devseed

package audit

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/audit/public"
)

var devSeedEpoch = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// SeedDemoEvent idempotently ensures a baseline audit_team_events fixture exists for teamID without mutating existing rows.
func (m *Module) SeedDemoEvent(ctx context.Context, teamID, actorID uuid.UUID, slug string) (public.TeamEvent, error) {
	const seedAction = "iam.team.seeded"
	existing, err := m.svc.ListTeamEvents(ctx, teamID, seedAction, 1)
	if err != nil {
		return public.TeamEvent{}, err
	}
	if len(existing) > 0 {
		return existing[0], nil
	}
	return m.svc.RecordTeamEvent(ctx, public.TeamEventInput{
		TeamID:     teamID,
		ActorType:  public.ActorCustomer,
		ActorID:    actorID,
		Action:     seedAction,
		TargetType: "team",
		TargetID:   teamID.String(),
		Metadata:   map[string]any{"slug": slug},
		OccurredAt: devSeedEpoch,
	})
}
