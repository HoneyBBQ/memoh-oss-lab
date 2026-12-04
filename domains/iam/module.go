// Package iam implements the OSS identity and team domain.
package iam

import (
	"context"

	"github.com/felinics/memoh/v2/domains/iam/internal/secret"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
)

// Module wires the IAM domain.
type Module struct {
	ext iamspi.Extension
}

// New constructs an IAM module with optional SPI extensions.
func New(ext iamspi.Extension) *Module {
	return &Module{ext: ext}
}

// CreateTeam validates guards and returns a normalized team ID.
func (m *Module) CreateTeam(ctx context.Context, ownerID iampub.UserID, slug string) (iampub.TeamID, error) {
	for _, guard := range m.ext.CreateTeamGuards {
		if err := guard(ctx, ownerID); err != nil {
			return "", err
		}
	}
	return iampub.TeamID(secret.NormalizeSlug(slug)), nil
}
