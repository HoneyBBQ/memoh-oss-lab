//go:build devseed

package iam

import (
	"context"

	"github.com/felinics/memoh/v2/domains/iam/internal/seed"
	"github.com/felinics/memoh/v2/domains/iam/public"
)

// Seed idempotently provisions deterministic local development IAM fixtures.
func (m *Module) Seed(ctx context.Context) (public.CreateUserAndTeamResult, error) {
	return seed.Run(ctx, m.svc)
}
