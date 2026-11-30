package public

import (
	"context"
	"time"
)

// User represents a global customer principal stored in iam_users.
type User struct {
	ID          UserID
	Email       string
	DisplayName string
	CreatedAt   time.Time
}

// Team represents the root tenant boundary stored in iam_teams.
type Team struct {
	ID          TeamID
	Slug        string
	DisplayName string
	CreatedBy   UserID
	CreatedAt   time.Time
}

// TeamMember binds a User to a Team with an explicit Role in iam_team_members.
type TeamMember struct {
	TeamID   TeamID
	UserID   UserID
	Role     Role
	JoinedAt time.Time
}

// CreateUserAndTeamInput carries onboarding fields to atomically create a User and initial Team.
type CreateUserAndTeamInput struct {
	Email           string
	UserDisplayName string
	TeamSlug        string
	TeamDisplayName string
}

// CreateUserAndTeamResult returns the newly created User, Team, and OWNER TeamMember.
type CreateUserAndTeamResult struct {
	User       User
	Team       Team
	Membership TeamMember
}

// AddMemberInput carries fields to grant a User membership in an existing Team.
type AddMemberInput struct {
	TeamID TeamID
	UserID UserID
	Role   Role
}

// TeamDirectory is the narrow read contract exposed to peer domains.
type TeamDirectory interface {
	GetCurrentTeam(ctx context.Context, teamID TeamID) (Team, error)
}
