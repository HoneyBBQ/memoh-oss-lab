// Package bootstrap is the official public embedding entrypoint for Memoh OSS.
package bootstrap

import (
	"context"

	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
)

// Extension plugs host-provided overlays into the OSS motherboard.
type Extension struct {
	Edition string
	IAM     iamspi.Extension
}

// App represents an assembled Memoh platform instance.
type App struct {
	Edition string
	IAM     *iam.Module
}

// Assemble wires the OSS core with optional host extensions.
func Assemble(ext Extension) *App {
	edition := ext.Edition
	if edition == "" {
		edition = "oss"
	}
	return &App{
		Edition: edition,
		IAM:     iam.New(ext.IAM),
	}
}

// CreateTeam forwards team creation through the assembled IAM module.
func (a *App) CreateTeam(ctx context.Context, ownerID iampub.UserID, slug string) (iampub.TeamID, error) {
	return a.IAM.CreateTeam(ctx, ownerID, slug)
}
