package store

import (
	"context"
	"time"
	"uuid"

	"github.com/jackc/pgerrcode"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// SetActorID enables membership discovery for the specified user on this transaction only.
func (s *Store) SetActorID(ctx context.Context, tx db.GlobalTx, userID public.UserID) error {
	return storeError(s.q.SetActorID(ctx, raw.UnwrapGlobalTx(tx), userID.UUID().String()), "failed to set membership scope")
}

// LockTeamOwner serializes team creation and ownership changes for ownerID within the transaction.
func (s *Store) LockTeamOwner(ctx context.Context, exec db.GlobalExec, ownerID public.UserID) error {
	return storeError(s.q.LockTeamOwner(ctx, raw.UnwrapGlobalExec(exec), ownerID.UUID().String()), "failed to lock team owner")
}

// LockTeamLifecycle serializes team lifecycle mutations for teamID within the transaction.
func (s *Store) LockTeamLifecycle(ctx context.Context, exec db.GlobalExec, teamID public.TeamID) error {
	return storeError(s.q.LockTeamLifecycle(ctx, raw.UnwrapGlobalExec(exec), teamID.UUID().String()), "failed to lock team lifecycle")
}

// ListUserMemberships joins memberships to teams for the user established with SetActorID,
// optionally narrowed by team statuses.
func (s *Store) ListUserMemberships(ctx context.Context, tx db.GlobalTx, userID public.UserID, statuses []string) ([]public.Membership, error) {
	rows, err := s.q.ListUserMemberships(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.ListUserMembershipsParams{
		UserID:   userID.UUID(),
		Statuses: statuses,
	})
	if err != nil {
		return nil, storeError(err, "failed to list user memberships")
	}
	out := make([]public.Membership, 0, len(rows))
	for _, row := range rows {
		member := toDomainHydratedMember(
			row.IamTeamMember.TeamID,
			row.IamTeamMember.UserID,
			row.IamTeamMember.Role,
			row.IamTeamMember.JoinedAt,
			row.UserEmail,
			row.UserDisplayName,
			row.UserStatus,
		)
		out = append(out, public.Membership{Team: toDomainTeam(row.IamTeam), Member: member})
	}
	return out, nil
}

// ListOwnedActiveTeamIDsInTx returns all non-deleted team IDs owned by userID inside an active
// transaction by temporarily scoping app.actor_id to userID and clearing it immediately afterwards.
func (s *Store) ListOwnedActiveTeamIDsInTx(
	ctx context.Context,
	r db.Reader,
	userID public.UserID,
	ownerRoles []string,
) ([]public.TeamID, error) {
	if len(ownerRoles) == 0 {
		return nil, nil
	}
	dbtx := raw.UnwrapReader(r)
	if err := s.q.SetActorID(ctx, dbtx, userID.UUID().String()); err != nil {
		return nil, storeError(err, "failed to set actor scope")
	}
	rows, err := s.q.ListOwnedActiveTeamIDsInTx(ctx, dbtx, sqlcgen.ListOwnedActiveTeamIDsInTxParams{
		UserID:     userID.UUID(),
		OwnerRoles: ownerRoles,
	})
	if err != nil {
		return nil, storeError(err, "failed to list owned active teams")
	}
	if resetErr := s.q.SetActorID(ctx, dbtx, ""); resetErr != nil {
		return nil, storeError(resetErr, "failed to reset actor scope")
	}
	out := make([]public.TeamID, 0, len(rows))
	for _, id := range rows {
		out = append(out, public.TeamIDFromUUID(id))
	}
	return out, nil
}

// ListTeamMembersPaginated returns a keyset-paginated, filtered page of team members inside a FORCE RLS read tx.
func (s *Store) ListTeamMembersPaginated(ctx context.Context, r db.Reader, filter ports.ListTeamMembersFilter) ([]public.TeamMember, error) {
	rows, err := s.q.ListTeamMembersPaginated(ctx, raw.UnwrapReader(r), sqlcgen.ListTeamMembersPaginatedParams{
		TeamID:       filter.TeamID.UUID(),
		Roles:        filter.Roles,
		QueryLike:    filter.QueryLike,
		CursorTs:     filter.CursorTs,
		CursorUserID: filter.CursorUserID,
		PageLimit:    filter.Limit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list team members")
	}
	out := make([]public.TeamMember, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainHydratedMember(row.TeamID, row.UserID, row.Role, row.JoinedAt, row.Email, row.DisplayName, row.UserStatus))
	}
	return out, nil
}

// GetTeamForUpdate locks the specified team before checking team-level mutation invariants.
func (s *Store) GetTeamForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID) (public.Team, error) {
	row, err := s.q.GetTeamForUpdate(ctx, raw.UnwrapTx(tx), teamID.UUID())
	return toDomainTeam(row), notFoundOrStoreError(err, public.CodeTeamNotFound, "team not found", "failed to lock team")
}

// UpdateTeamStatus sets a team's lifecycle state and optional scheduled deletion time.
func (s *Store) UpdateTeamStatus(ctx context.Context, tx db.Tx, teamID public.TeamID, status public.TeamStatus, deleteAfter *time.Time, at time.Time) (public.Team, error) {
	row, err := s.q.UpdateTeamStatus(ctx, raw.UnwrapTx(tx), sqlcgen.UpdateTeamStatusParams{
		ID: teamID.UUID(), Status: string(status), DeleteAfter: deleteAfter, UpdatedAt: at,
	})
	return toDomainTeam(row), notFoundOrStoreError(err, public.CodeTeamNotFound, "team not found", "failed to update team status")
}

// UpdateTeamProfile updates a team's display_name and slug inside a team-scoped RLS transaction.
func (s *Store) UpdateTeamProfile(ctx context.Context, tx db.Tx, teamID public.TeamID, displayName, slug string, at time.Time) (public.Team, error) {
	row, err := s.q.UpdateTeamProfile(ctx, raw.UnwrapTx(tx), sqlcgen.UpdateTeamProfileParams{
		ID:          teamID.UUID(),
		DisplayName: displayName,
		Slug:        slug,
		UpdatedAt:   at,
	})
	if err != nil {
		if isPgCode(err, pgerrcode.UniqueViolation) {
			return public.Team{}, apperr.Wrap(err, apperr.KindConflict, public.CodeTeamSlugTaken, "team slug is already taken")
		}
		return public.Team{}, notFoundOrStoreError(err, public.CodeTeamNotFound, "team not found", "failed to update team profile")
	}
	return toDomainTeam(row), nil
}

// GetTeamMember finds one membership in the selected team.
func (s *Store) GetTeamMember(ctx context.Context, r db.Reader, teamID public.TeamID, userID public.UserID) (public.TeamMember, error) {
	row, err := s.q.GetTeamMember(ctx, raw.UnwrapReader(r), sqlcgen.GetTeamMemberParams{TeamID: teamID.UUID(), UserID: userID.UUID()})
	return toDomainHydratedMember(row.TeamID, row.UserID, row.Role, row.JoinedAt, row.Email, row.DisplayName, row.UserStatus), memberError(err, "failed to query team member")
}

// CountTeamMembersByRole counts members of a role, e.g. owners before transfer or removal.
func (s *Store) CountTeamMembersByRole(ctx context.Context, r db.Reader, teamID public.TeamID, role public.Role) (int64, error) {
	n, err := s.q.CountTeamMembersByRole(ctx, raw.UnwrapReader(r), sqlcgen.CountTeamMembersByRoleParams{
		TeamID: teamID.UUID(), Role: string(role),
	})
	return n, storeError(err, "failed to count team members")
}

// UpdateTeamMemberRole changes only the role on the specified team/user membership.
func (s *Store) UpdateTeamMemberRole(ctx context.Context, tx db.Tx, teamID public.TeamID, userID public.UserID, role public.Role) (public.TeamMember, error) {
	row, err := s.q.UpdateTeamMemberRole(ctx, raw.UnwrapTx(tx), sqlcgen.UpdateTeamMemberRoleParams{
		TeamID: teamID.UUID(), UserID: userID.UUID(), Role: string(role),
	})
	return toDomainHydratedMember(row.TeamID, row.UserID, row.Role, row.JoinedAt, row.Email, row.DisplayName, row.UserStatus), memberError(err, "failed to update team member role")
}

// DeleteTeamMember removes only the specified team/user membership.
func (s *Store) DeleteTeamMember(ctx context.Context, tx db.Tx, teamID public.TeamID, userID public.UserID) (public.TeamMember, error) {
	row, err := s.q.DeleteTeamMember(ctx, raw.UnwrapTx(tx), sqlcgen.DeleteTeamMemberParams{TeamID: teamID.UUID(), UserID: userID.UUID()})
	return toDomainMember(row), memberError(err, "failed to delete team member")
}

// ListExpiredPendingDeletionTeams scans keyset-paginated PENDING_DELETION teams whose delete_after deadline has elapsed.
func (s *Store) ListExpiredPendingDeletionTeams(
	ctx context.Context,
	r db.GlobalReader,
	now time.Time,
	cursor *ports.TeamPurgeCursor,
	limit int32,
) ([]ports.ExpiredPendingDeletionTeam, error) {
	var (
		cursorDeleteAfter *time.Time
		cursorTeamID      *uuid.UUID
	)
	if cursor != nil && !cursor.DeleteAfter.IsZero() && cursor.TeamID != uuid.Nil() {
		ts := cursor.DeleteAfter.UTC()
		id := cursor.TeamID
		cursorDeleteAfter = &ts
		cursorTeamID = &id
	}
	rows, err := s.q.ListExpiredPendingDeletionTeams(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ListExpiredPendingDeletionTeamsParams{
		NowAt:             now.UTC(),
		CursorDeleteAfter: cursorDeleteAfter,
		CursorTeamID:      cursorTeamID,
		PageLimit:         limit,
	})
	if err != nil {
		return nil, storeError(err, "failed to scan expired pending-deletion teams")
	}
	out := make([]ports.ExpiredPendingDeletionTeam, 0, len(rows))
	for _, row := range rows {
		if row.DeleteAfter == nil {
			continue
		}
		out = append(out, ports.ExpiredPendingDeletionTeam{
			TeamID:      public.TeamIDFromUUID(row.ID),
			DeleteAfter: row.DeleteAfter.UTC(),
		})
	}
	return out, nil
}

func memberError(err error, operation string) error {
	return notFoundOrStoreError(err, public.CodeMemberNotFound, "team member not found", operation)
}
