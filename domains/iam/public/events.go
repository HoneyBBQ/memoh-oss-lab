package public

import (
	"time"
	"uuid"
)

// CloudEvents v1.0 source and versioned event type constants published by IAM.
const (
	EventSource            = "memoh.platform.iam"
	EventTeamCreatedV1     = "iam.team.created.v1"
	EventTeamMemberAddedV1 = "iam.team.member.added.v1"
)

// TeamCreatedV1 is the thin CloudEvents payload emitted when a new Team is created.
type TeamCreatedV1 struct {
	TeamID      uuid.UUID `json:"team_id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	OwnerUserID uuid.UUID `json:"owner_user_id"`
	CreatedAt   time.Time `json:"created_at"`
}

// TeamMemberAddedV1 is the thin CloudEvents payload emitted when a member joins a Team.
type TeamMemberAddedV1 struct {
	TeamID   uuid.UUID `json:"team_id"`
	UserID   uuid.UUID `json:"user_id"`
	Role     Role      `json:"role"`
	JoinedAt time.Time `json:"joined_at"`
}
