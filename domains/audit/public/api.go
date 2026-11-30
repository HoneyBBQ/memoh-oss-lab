package public

import (
	"context"
	"time"
	"uuid"
)

// ActorType classifies the principal that triggered an immutable team audit event.
type ActorType string

// Supported ActorType constants for team-visible audit trails.
const (
	ActorCustomer        ActorType = "customer"
	ActorMachine         ActorType = "machine"
	ActorPlatformSupport ActorType = "platform_support"
)

// TeamEventInput carries validated fields required to append a team audit log entry.
type TeamEventInput struct {
	TeamID     uuid.UUID
	ActorType  ActorType
	ActorID    uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Metadata   map[string]any
	OccurredAt time.Time
}

// TeamEvent is an immutable team-scoped audit record stored in audit_team_events.
type TeamEvent struct {
	ID         EventID
	TeamID     uuid.UUID
	ActorType  ActorType
	ActorID    uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Metadata   map[string]any
	OccurredAt time.Time
}

// ListTeamEventsParams defines filter and pagination parameters for team audit queries.
type ListTeamEventsParams struct {
	TeamID uuid.UUID
	Action string
	Limit  int32
}

// TeamRecorder is the pure Go narrow capability interface injected into peer domains.
type TeamRecorder interface {
	RecordTeamEvent(ctx context.Context, evt TeamEventInput) (TeamEvent, error)
}
