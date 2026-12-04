// Package spi defines privileged extension sockets for the IAM domain.
package spi

import (
	"context"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
)

// CreateTeamGuard runs before a team is created.
type CreateTeamGuard func(ctx context.Context, ownerID iampub.UserID) error

// Extension configures host-provided IAM extensions.
type Extension struct {
	CreateTeamGuards []CreateTeamGuard
}
