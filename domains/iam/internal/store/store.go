// Package store implements PostgreSQL persistence for IAM tables using sqlc and kernel/db/raw.
package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// Store adapts sqlcgen.Queries to pure IAM domain models and safe apperr values.
type Store struct {
	q *sqlcgen.Queries
}

// New constructs an IAM Store.
func New() *Store {
	return &Store{q: sqlcgen.New()}
}

// InsertUser persists a new global customer user in iam_users.
func (s *Store) InsertUser(ctx context.Context, tx db.Tx, user public.User) (public.User, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.InsertUser(ctx, pgxTx, sqlcgen.InsertUserParams{
		ID:          user.ID.UUID(),
		Email:       user.Email,
		DisplayName: user.DisplayName,
		CreatedAt:   user.CreatedAt,
	})
	if err != nil {
		if isPgCode(err, "23505") {
			return public.User{}, apperr.Wrap(err, apperr.KindConflict, public.CodeEmailTaken, "email address is already registered")
		}
		return public.User{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to create user")
	}
	return toDomainUser(row), nil
}

// UpsertUserByEmail idempotently creates or updates a user by email (used by devseed).
func (s *Store) UpsertUserByEmail(ctx context.Context, tx db.Tx, user public.User) (public.User, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.UpsertUserByEmail(ctx, pgxTx, sqlcgen.UpsertUserByEmailParams{
		ID:          user.ID.UUID(),
		Email:       user.Email,
		DisplayName: user.DisplayName,
		CreatedAt:   user.CreatedAt,
	})
	if err != nil {
		return public.User{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to upsert user")
	}
	return toDomainUser(row), nil
}

// GetUserByID fetches a user by UserID from iam_users.
func (s *Store) GetUserByID(ctx context.Context, r db.GlobalReader, id public.UserID) (public.User, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	row, err := s.q.GetUserByID(ctx, dbtx, id.UUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.User{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "user not found")
		}
		return public.User{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query user")
	}
	return toDomainUser(row), nil
}

// ListUsers returns global users ordered by newest first for the staff read-only admin plane.
func (s *Store) ListUsers(ctx context.Context, r db.GlobalReader, limit int32) ([]public.User, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListUsers(ctx, dbtx, limit)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list users")
	}
	out := make([]public.User, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainUser(row))
	}
	return out, nil
}

// InsertTeam persists a new tenant team in iam_teams inside a team-scoped RLS transaction.
func (s *Store) InsertTeam(ctx context.Context, tx db.Tx, team public.Team) (public.Team, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.InsertTeam(ctx, pgxTx, sqlcgen.InsertTeamParams{
		ID:          team.ID.UUID(),
		Slug:        team.Slug,
		DisplayName: team.DisplayName,
		CreatedBy:   team.CreatedBy.UUID(),
		CreatedAt:   team.CreatedAt,
	})
	if err != nil {
		if isPgCode(err, "23505") {
			return public.Team{}, apperr.Wrap(err, apperr.KindConflict, public.CodeTeamSlugTaken, "team slug is already taken")
		}
		if isPgCode(err, "23503") {
			return public.Team{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "creator user not found")
		}
		return public.Team{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to create team")
	}
	return toDomainTeam(row), nil
}

// UpsertTeam idempotently creates or updates a team inside a team-scoped RLS transaction (used by devseed).
func (s *Store) UpsertTeam(ctx context.Context, tx db.Tx, team public.Team) (public.Team, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.UpsertTeam(ctx, pgxTx, sqlcgen.UpsertTeamParams{
		ID:          team.ID.UUID(),
		Slug:        team.Slug,
		DisplayName: team.DisplayName,
		CreatedBy:   team.CreatedBy.UUID(),
		CreatedAt:   team.CreatedAt,
	})
	if err != nil {
		if isPgCode(err, "23505") && strings.Contains(constraintName(err), "slug") {
			return public.Team{}, apperr.Wrap(err, apperr.KindConflict, public.CodeTeamSlugTaken, "team slug is already taken")
		}
		return public.Team{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to upsert team")
	}
	return toDomainTeam(row), nil
}

// GetTeamByID fetches a team inside a team-scoped FORCE RLS read transaction.
func (s *Store) GetTeamByID(ctx context.Context, r db.Reader, id public.TeamID) (public.Team, error) {
	dbtx := raw.UnwrapReader(r)
	row, err := s.q.GetTeamByID(ctx, dbtx, id.UUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.Team{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
		}
		return public.Team{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query team")
	}
	return toDomainTeam(row), nil
}

// InsertTeamMember binds a user to a team inside a team-scoped FORCE RLS transaction.
func (s *Store) InsertTeamMember(ctx context.Context, tx db.Tx, member public.TeamMember) (public.TeamMember, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.InsertTeamMember(ctx, pgxTx, sqlcgen.InsertTeamMemberParams{
		TeamID:   member.TeamID.UUID(),
		UserID:   member.UserID.UUID(),
		Role:     string(member.Role),
		JoinedAt: member.JoinedAt,
	})
	if err != nil {
		if isPgCode(err, "23505") {
			return public.TeamMember{}, apperr.Wrap(err, apperr.KindConflict, public.CodeMemberAlreadyExists, "user is already a member of this team")
		}
		if isPgCode(err, "23503") {
			return public.TeamMember{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "referenced user or team does not exist")
		}
		return public.TeamMember{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to add team member")
	}
	return toDomainMember(row), nil
}

// UpsertTeamMember idempotently binds or updates a member's role inside a team-scoped RLS transaction.
func (s *Store) UpsertTeamMember(ctx context.Context, tx db.Tx, member public.TeamMember) (public.TeamMember, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.UpsertTeamMember(ctx, pgxTx, sqlcgen.UpsertTeamMemberParams{
		TeamID:   member.TeamID.UUID(),
		UserID:   member.UserID.UUID(),
		Role:     string(member.Role),
		JoinedAt: member.JoinedAt,
	})
	if err != nil {
		return public.TeamMember{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to upsert team member")
	}
	return toDomainMember(row), nil
}

// ListTeamMembers returns all members of a team inside a FORCE RLS read transaction.
func (s *Store) ListTeamMembers(ctx context.Context, r db.Reader, teamID public.TeamID) ([]public.TeamMember, error) {
	dbtx := raw.UnwrapReader(r)
	rows, err := s.q.ListTeamMembers(ctx, dbtx, teamID.UUID())
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list team members")
	}
	out := make([]public.TeamMember, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainMember(row))
	}
	return out, nil
}

func toDomainUser(row sqlcgen.IamUser) public.User {
	return public.User{
		ID:          public.UserIDFromUUID(row.ID),
		Email:       row.Email,
		DisplayName: row.DisplayName,
		CreatedAt:   row.CreatedAt,
	}
}

func toDomainTeam(row sqlcgen.IamTeam) public.Team {
	return public.Team{
		ID:          public.TeamIDFromUUID(row.ID),
		Slug:        row.Slug,
		DisplayName: row.DisplayName,
		CreatedBy:   public.UserIDFromUUID(row.CreatedBy),
		CreatedAt:   row.CreatedAt,
	}
}

func toDomainMember(row sqlcgen.IamTeamMember) public.TeamMember {
	return public.TeamMember{
		TeamID:   public.TeamIDFromUUID(row.TeamID),
		UserID:   public.UserIDFromUUID(row.UserID),
		Role:     public.Role(row.Role),
		JoinedAt: row.JoinedAt,
	}
}

func isPgCode(err error, code string) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == code
}

func constraintName(err error) string {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return ""
	}
	return pgErr.ConstraintName
}
