// Package service implements transport-agnostic IAM business logic and transaction boundaries.
package service

import (
	"context"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// Store defines the narrow persistence port consumed by the IAM Service using opaque db tokens.
type Store interface {
	InsertUser(ctx context.Context, tx db.Tx, user public.User) (public.User, error)
	UpsertUserByEmail(ctx context.Context, tx db.Tx, user public.User) (public.User, error)
	GetUserByID(ctx context.Context, r db.GlobalReader, id public.UserID) (public.User, error)
	ListUsers(ctx context.Context, r db.GlobalReader, limit int32) ([]public.User, error)
	InsertTeam(ctx context.Context, tx db.Tx, team public.Team) (public.Team, error)
	UpsertTeam(ctx context.Context, tx db.Tx, team public.Team) (public.Team, error)
	GetTeamByID(ctx context.Context, r db.Reader, id public.TeamID) (public.Team, error)
	InsertTeamMember(ctx context.Context, tx db.Tx, member public.TeamMember) (public.TeamMember, error)
	UpsertTeamMember(ctx context.Context, tx db.Tx, member public.TeamMember) (public.TeamMember, error)
	ListTeamMembers(ctx context.Context, r db.Reader, teamID public.TeamID) ([]public.TeamMember, error)
}
