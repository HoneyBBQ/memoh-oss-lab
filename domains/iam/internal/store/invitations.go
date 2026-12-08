package store

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// SetInviteTokenSHA256 enables digest-scoped invitation discovery on this transaction only.
func (s *Store) SetInviteTokenSHA256(ctx context.Context, tx db.GlobalTx, digest []byte) error {
	return storeError(s.q.SetInviteTokenSHA256(ctx, raw.UnwrapGlobalTx(tx), digest), "failed to set invitation scope")
}

// DiscoverTeamInvitationByHash sets the digest scope, resolves the invitation, and clears the private GUC before returning.
func (s *Store) DiscoverTeamInvitationByHash(ctx context.Context, tx db.GlobalTx, digest []byte) (public.TeamInvitation, error) {
	conn := raw.UnwrapGlobalTx(tx)
	if err := s.SetInviteTokenSHA256(ctx, tx, digest); err != nil {
		return public.TeamInvitation{}, err
	}
	row, err := s.q.DiscoverTeamInvitationByHash(ctx, conn, digest)
	outErr := clearPrivateGUC(ctx, invitationError(err, "failed to discover team invitation"), func(clearCtx context.Context) error {
		return s.q.SetInviteTokenSHA256(clearCtx, conn, []byte{})
	}, "failed to clear invitation scope")
	return toDomainInvitation(sqlcgen.InsertTeamInvitationRow(row)), outErr
}

// HasActivePendingTeamInvitation reports whether an unexpired PENDING invitation already exists for (teamID, normalizedEmail).
func (s *Store) HasActivePendingTeamInvitation(ctx context.Context, r db.Reader, teamID public.TeamID, normalizedEmail string, now time.Time) (bool, error) {
	exists, err := s.q.HasActivePendingTeamInvitation(ctx, raw.UnwrapReader(r), sqlcgen.HasActivePendingTeamInvitationParams{
		TeamID:          teamID.UUID(),
		EmailNormalized: normalizedEmail,
		Now:             now,
	})
	return exists, storeError(err, "failed to check pending team invitations")
}

// InsertTeamInvitation creates a pending invitation inside its own team's transaction.
func (s *Store) InsertTeamInvitation(ctx context.Context, tx db.Tx, invite public.TeamInvitation, digest []byte) (public.TeamInvitation, error) {
	row, err := s.q.InsertTeamInvitation(ctx, raw.UnwrapTx(tx), sqlcgen.InsertTeamInvitationParams{
		ID: invite.ID, TeamID: invite.TeamID.UUID(), EmailNormalized: invite.EmailNormalized, Role: string(invite.Role),
		TokenSha256: digest, InvitedByUserID: invite.InvitedByUserID.UUID(), ExpiresAt: invite.ExpiresAt, CreatedAt: invite.CreatedAt,
	})
	return toDomainInvitation(row), storeError(err, "failed to insert team invitation")
}

// GetTeamInvitationForUpdate locks the invitation in its own team's transaction.
func (s *Store) GetTeamInvitationForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID, digest []byte) (public.TeamInvitation, error) {
	row, err := s.q.GetTeamInvitationForUpdate(ctx, raw.UnwrapTx(tx), sqlcgen.GetTeamInvitationForUpdateParams{
		TeamID: teamID.UUID(), TokenSha256: digest,
	})
	return toDomainInvitation(sqlcgen.InsertTeamInvitationRow(row)), invitationError(err, "failed to lock team invitation")
}

// GetTeamInvitationByIDForUpdate locks an invitation by ID inside its owning team's transaction.
func (s *Store) GetTeamInvitationByIDForUpdate(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error) {
	row, err := s.q.GetTeamInvitationByIDForUpdate(ctx, raw.UnwrapTx(tx), sqlcgen.GetTeamInvitationByIDForUpdateParams{
		TeamID: teamID.UUID(), ID: id,
	})
	return toDomainInvitation(sqlcgen.InsertTeamInvitationRow(row)), invitationError(err, "failed to lock team invitation")
}

// RotatePendingTeamInvitation replaces the token digest and expiry of a locked PENDING invitation
// via DELETE + INSERT so it remains compatible with role_app_tenant's narrow column-level UPDATE grant.
func (s *Store) RotatePendingTeamInvitation(
	ctx context.Context,
	tx db.Tx,
	teamID public.TeamID,
	id uuid.UUID,
	newDigest []byte,
	newExpiresAt time.Time,
) (public.TeamInvitation, error) {
	conn := raw.UnwrapTx(tx)
	deleted, err := s.q.DeletePendingTeamInvitation(ctx, conn, sqlcgen.DeletePendingTeamInvitationParams{
		ID:     id,
		TeamID: teamID.UUID(),
	})
	if err != nil {
		return public.TeamInvitation{}, invitationError(err, "failed to rotate team invitation")
	}
	inserted, err := s.q.InsertTeamInvitation(ctx, conn, sqlcgen.InsertTeamInvitationParams{
		ID:              deleted.ID,
		TeamID:          deleted.TeamID,
		EmailNormalized: deleted.EmailNormalized,
		Role:            deleted.Role,
		TokenSha256:     newDigest,
		InvitedByUserID: deleted.InvitedByUserID,
		ExpiresAt:       newExpiresAt,
		CreatedAt:       deleted.CreatedAt,
	})
	return toDomainInvitation(inserted), storeError(err, "failed to persist rotated team invitation")
}

// RespondTeamInvitation accepts or declines a pending invitation for its targeted active user.
func (s *Store) RespondTeamInvitation(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID, userID public.UserID, at time.Time, accept bool) (public.TeamInvitation, error) {
	row, err := s.q.RespondTeamInvitation(ctx, raw.UnwrapTx(tx), sqlcgen.RespondTeamInvitationParams{
		TeamID: teamID.UUID(), ID: id, UserID: userID.UUID(), At: at, Accept: accept,
	})
	return toDomainInvitation(sqlcgen.InsertTeamInvitationRow(row)), invitationError(err, "failed to respond to team invitation")
}

// RevokeTeamInvitation cancels a pending invitation in the selected team.
func (s *Store) RevokeTeamInvitation(ctx context.Context, tx db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error) {
	row, err := s.q.RevokeTeamInvitation(ctx, raw.UnwrapTx(tx), sqlcgen.RevokeTeamInvitationParams{TeamID: teamID.UUID(), ID: id})
	return toDomainInvitation(sqlcgen.InsertTeamInvitationRow(row)), invitationError(err, "failed to revoke team invitation")
}

// ListTeamInvitations returns filtered, keyset-paginated invitations for the selected team, newest first.
func (s *Store) ListTeamInvitations(ctx context.Context, r db.Reader, filter ports.ListTeamInvitationsFilter) ([]public.TeamInvitation, error) {
	rows, err := s.q.ListTeamInvitations(ctx, raw.UnwrapReader(r), sqlcgen.ListTeamInvitationsParams{
		TeamID:    filter.TeamID.UUID(),
		Statuses:  filter.Statuses,
		Now:       filter.Now,
		QueryLike: filter.QueryLike,
		CursorTs:  filter.CursorTs,
		CursorID:  filter.CursorID,
		PageLimit: filter.Limit,
	})
	if err != nil {
		return nil, storeError(err, "failed to list team invitations")
	}
	out := make([]public.TeamInvitation, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainInvitation(sqlcgen.InsertTeamInvitationRow(row)))
	}
	return out, nil
}

func toDomainInvitation(row sqlcgen.InsertTeamInvitationRow) public.TeamInvitation {
	var acceptedBy *public.UserID
	if row.AcceptedByUserID != nil {
		id := public.UserIDFromUUID(*row.AcceptedByUserID)
		acceptedBy = &id
	}
	return public.TeamInvitation{
		ID: row.ID, TeamID: public.TeamIDFromUUID(row.TeamID), EmailNormalized: row.EmailNormalized, Role: public.Role(row.Role),
		InvitedByUserID: public.UserIDFromUUID(row.InvitedByUserID), Status: public.InvitationStatus(row.Status),
		ExpiresAt: row.ExpiresAt, AcceptedByUserID: acceptedBy, AcceptedAt: row.AcceptedAt, CreatedAt: row.CreatedAt,
	}
}

func invitationError(err error, operation string) error {
	return notFoundOrStoreError(err, public.CodeInviteNotFound, "team invitation not found or no longer eligible", operation)
}
