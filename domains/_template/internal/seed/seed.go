//go:build devseed

package seed

import (
	"context"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/public"
)

// Seed populates deterministic development fixtures through the domain's public API.
func Seed(ctx context.Context, api public.API, teamID, actorID uuid.UUID) error {
	_, err := api.CreateItem(ctx, public.CreateItemInput{
		TeamID:  teamID,
		ActorID: actorID,
		Name:    "Default Starter Item",
	})
	return err
}
