// Package service orchestrates immutable audit event recording and querying.
package service

import (
	"context"
	"uuid"

	"github.com/felinics/memoh/v2/domains/audit/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// Store defines the narrow persistence port consumed by the audit Service.
type Store interface {
	InsertTeamEvent(ctx context.Context, tx db.Tx, evt public.TeamEvent) (public.TeamEvent, error)
	ListTeamEvents(ctx context.Context, r db.Reader, params public.ListTeamEventsParams) ([]public.TeamEvent, error)
	ListAdminTeamEvents(ctx context.Context, r db.GlobalReader, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error)
}
