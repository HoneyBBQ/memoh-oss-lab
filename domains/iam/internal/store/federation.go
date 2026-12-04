package store

import (
	"context"
	"time"
	"uuid"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

const (
	constraintOAuthProviderSubject = "iam_oauth_identities_provider_provider_subject_key"
	constraintStaffEmail           = "iam_staff_users_email_normalized_key"
	constraintStaffOIDCSubject     = "iam_staff_users_oidc_issuer_oidc_subject_key"
	constraintDeviceUserCode       = "iam_device_authorizations_user_code_normalized_key"
)

// CreateOAuthState writes the browser-bound authorization attempt.
func (s *Store) CreateOAuthState(ctx context.Context, tx db.GlobalTx, v ports.OAuthState) error {
	return storeError(s.q.CreateOAuthState(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.CreateOAuthStateParams{
		ID: v.ID, Plane: v.Plane, Provider: v.Provider, Intent: v.Intent, StateSha256: v.StateSHA256,
		BrowserBindingSha256: v.BrowserBindingSHA256, PkceVerifier: v.Verifier, Nonce: v.Nonce,
		InitiatorUserID: v.InitiatorUserID, InitiatorSessionID: v.InitiatorSessionID, InviteToken: v.InviteToken, ReturnTo: v.ReturnTo, Locale: v.Locale, ExpiresAt: v.ExpiresAt,
	}), "failed to create federation state")
}

// LockOAuthState retrieves a fresh, unused ceremony for the specified plane and provider.
func (s *Store) LockOAuthState(ctx context.Context, tx db.GlobalTx, hash []byte, plane, provider string, now time.Time) (ports.OAuthState, error) {
	v, err := s.q.LockOAuthState(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.LockOAuthStateParams{
		StateSha256: hash,
		Plane:       plane,
		Provider:    provider,
		Now:         now,
	})
	return ports.OAuthState{
		ID: v.ID, Plane: v.Plane, Provider: v.Provider, Intent: v.Intent, BrowserBindingSHA256: v.BrowserBindingSha256,
		Verifier: v.PkceVerifier, Nonce: v.Nonce, InitiatorUserID: v.InitiatorUserID, InitiatorSessionID: v.InitiatorSessionID,
		InviteToken: v.InviteToken, ReturnTo: v.ReturnTo, Locale: v.Locale, ExpiresAt: v.ExpiresAt,
	}, notFoundOrStoreError(err, public.CodeOAuthInvalidState, "invalid or expired authorization state", "failed to lock federation state")
}

// ConsumeOAuthState requires the attempt to be locked in the same transaction.
func (s *Store) ConsumeOAuthState(ctx context.Context, tx db.GlobalTx, id uuid.UUID, now time.Time) error {
	return storeError(s.q.ConsumeOAuthState(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.ConsumeOAuthStateParams{
		Now: now,
		ID:  id,
	}), "failed to consume federation state")
}

// LockOAuthSubject serializes first use and explicit linking of a provider subject.
func (s *Store) LockOAuthSubject(ctx context.Context, tx db.GlobalExec, provider, subject string) error {
	return storeError(s.q.LockOAuthSubject(ctx, raw.UnwrapGlobalExec(tx), provider+":"+subject), "failed to lock federated subject")
}

// FindOAuthIdentity looks up the owner of a particular provider subject.
func (s *Store) FindOAuthIdentity(ctx context.Context, tx db.GlobalReader, provider, subject string) (ports.OAuthIdentity, error) {
	v, err := s.q.FindOAuthIdentity(ctx, raw.UnwrapGlobalReader(tx), sqlcgen.FindOAuthIdentityParams{Provider: provider, ProviderSubject: subject})
	return ports.OAuthIdentity{OAuthIdentity: oauthMetadata(v), UserID: public.UserIDFromUUID(v.UserID), Subject: v.ProviderSubject, EmailVerified: v.EmailVerified}, oauthIdentityError(err)
}

func oauthMetadata(v sqlcgen.IamOauthIdentity) public.OAuthIdentity {
	return public.OAuthIdentity{ID: v.ID, Provider: v.Provider, ProviderEmail: v.ProviderEmail, CreatedAt: v.CreatedAt, LastUsedAt: v.LastUsedAt}
}

func oauthIdentityError(err error) error {
	return notFoundOrStoreError(err, public.CodeOAuthIdentityNotFound, "linked identity not found", "failed to read or change linked identity")
}

// CreateOAuthIdentity inserts a globally unique provider link.
func (s *Store) CreateOAuthIdentity(ctx context.Context, tx db.GlobalExec, v ports.OAuthIdentity) error {
	err := s.q.CreateOAuthIdentity(ctx, raw.UnwrapGlobalExec(tx), sqlcgen.CreateOAuthIdentityParams{
		ID: v.ID, UserID: v.UserID.UUID(), Provider: v.Provider, ProviderSubject: v.Subject, ProviderEmail: v.ProviderEmail, EmailVerified: v.EmailVerified,
	})
	if isPgCode(err, pgerrcode.UniqueViolation) && constraintName(err) == constraintOAuthProviderSubject {
		return apperr.New(apperr.KindConflict, public.CodeOAuthAlreadyLinked, "identity is already linked")
	}
	return storeError(err, "failed to insert linked identity")
}

// ListOAuthIdentities returns display metadata for the customer's linked identities.
func (s *Store) ListOAuthIdentities(ctx context.Context, tx db.GlobalTx, user public.UserID) ([]public.OAuthIdentity, error) {
	rows, err := s.q.ListOAuthIdentities(ctx, raw.UnwrapGlobalTx(tx), user.UUID())
	if err != nil {
		return nil, storeError(err, "failed to list linked identities")
	}
	out := make([]public.OAuthIdentity, 0, len(rows))
	for _, row := range rows {
		out = append(out, oauthMetadata(row))
	}
	return out, nil
}

// RecordOAuthUse updates last use and fails if the link was removed.
func (s *Store) RecordOAuthUse(ctx context.Context, tx db.GlobalExec, id uuid.UUID, user public.UserID, now time.Time) error {
	n, err := s.q.RecordOAuthUse(ctx, raw.UnwrapGlobalExec(tx), sqlcgen.RecordOAuthUseParams{
		Now:    now,
		ID:     id,
		UserID: user.UUID(),
	})
	if err == nil && n == 0 {
		err = pgx.ErrNoRows
	}
	return oauthIdentityError(err)
}

// DeleteOAuthIdentities removes the customer's links for the selected provider.
func (s *Store) DeleteOAuthIdentities(ctx context.Context, tx db.GlobalTx, user public.UserID, provider string) ([]uuid.UUID, error) {
	ids, err := s.q.DeleteOAuthIdentities(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.DeleteOAuthIdentitiesParams{UserID: user.UUID(), Provider: provider})
	if err == nil && len(ids) == 0 {
		err = pgx.ErrNoRows
	}
	return ids, oauthIdentityError(err)
}

// UpsertStaffUser syncs a staff profile by issuer and subject, without transferring email ownership.
func (s *Store) UpsertStaffUser(ctx context.Context, tx db.GlobalTx, user public.StaffUser, issuer, subject string, now time.Time) (public.StaffUser, error) {
	v, err := s.q.UpsertStaffUser(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.UpsertStaffUserParams{
		ID: user.ID, OidcIssuer: issuer, OidcSubject: subject, EmailNormalized: user.Email,
		DisplayName: user.DisplayName, StaffRole: user.Role, IsBreakGlass: user.IsBreakGlass, Now: now,
	})
	if isPgCode(err, pgerrcode.UniqueViolation) && constraintName(err) == constraintStaffEmail {
		return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff email is reserved by another identity")
	}
	return public.StaffUser{
		ID: v.ID, Email: v.EmailNormalized, DisplayName: v.DisplayName, Role: v.StaffRole,
		Status: v.Status, IsBreakGlass: v.IsBreakGlass, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}, storeError(err, "failed to sync staff identity")
}

// InsertStaffUser provisions a new workforce staff account inside a locked governance transaction.
func (s *Store) InsertStaffUser(ctx context.Context, tx db.GlobalTx, user public.StaffUser, issuer, subject string) (public.StaffUser, error) {
	row, err := s.q.InsertStaffUser(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.InsertStaffUserParams{
		ID:              user.ID,
		OidcIssuer:      issuer,
		OidcSubject:     subject,
		EmailNormalized: user.Email,
		DisplayName:     user.DisplayName,
		StaffRole:       user.Role,
		IsBreakGlass:    user.IsBreakGlass,
		Status:          user.Status,
		CreatedAt:       user.CreatedAt,
		UpdatedAt:       user.UpdatedAt,
	})
	if isPgCode(err, pgerrcode.UniqueViolation) {
		switch constraintName(err) {
		case constraintStaffEmail:
			return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff email is already in use")
		case constraintStaffOIDCSubject:
			return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff OIDC identity is already in use")
		default:
			return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff identity already exists")
		}
	}
	return toDomainStaffUser(row), storeError(err, "failed to create staff user")
}

// LockStaffGovernance serializes workforce staff governance mutations across concurrent transactions.
func (s *Store) LockStaffGovernance(ctx context.Context, tx db.GlobalTx) error {
	return storeError(s.q.LockStaffGovernance(ctx, raw.UnwrapGlobalTx(tx)), "failed to lock staff governance")
}

// LockStaffUserByID locks a workforce staff account row before checking governance invariants.
func (s *Store) LockStaffUserByID(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID) (public.StaffUser, error) {
	row, err := s.q.LockStaffUserByID(ctx, raw.UnwrapGlobalTx(tx), staffID)
	if err != nil {
		return public.StaffUser{}, notFoundOrStoreError(err, public.CodeUserNotFound, "staff user not found", "failed to lock staff user")
	}
	return toDomainStaffUser(row), nil
}

// CountActiveStaffByRole counts active workforce staff accounts holding role.
func (s *Store) CountActiveStaffByRole(ctx context.Context, tx db.GlobalTx, role string) (int64, error) {
	n, err := s.q.CountActiveStaffByRole(ctx, raw.UnwrapGlobalTx(tx), role)
	return n, storeError(err, "failed to count active staff users by role")
}

// CreateStaffSession persists an opaque staff credential digest.
func (s *Store) CreateStaffSession(ctx context.Context, tx db.GlobalTx, v ports.StaffSession, digest []byte) error {
	return storeError(s.q.CreateStaffSession(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.CreateStaffSessionParams{
		ID: v.ID, StaffUserID: v.StaffID, TokenSha256: digest, IsBreakGlass: v.IsBreakGlass, IpMasked: v.IPMasked, UserAgentSummary: v.UserAgent, ExpiresAt: v.ExpiresAt,
	}), "failed to issue staff session")
}

func staffSessionError(err error) error {
	return notFoundOrStoreError(err, public.CodeInvalidStaffSession, "invalid or expired staff session", "failed to read staff session")
}

// ResolveStaffSession looks up a live session and the current staff role.
func (s *Store) ResolveStaffSession(ctx context.Context, r db.GlobalReader, hash []byte, now time.Time) (uuid.UUID, uuid.UUID, string, error) {
	v, err := s.q.ResolveStaffSession(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ResolveStaffSessionParams{
		TokenSha256: hash,
		Now:         now,
	})
	return v.StaffID, v.SessionID, v.StaffRole, staffSessionError(err)
}

// GetLiveStaffUser returns the profile for the active staff session.
func (s *Store) GetLiveStaffUser(ctx context.Context, r db.GlobalReader, staff, session uuid.UUID, now time.Time) (public.StaffUser, error) {
	v, err := s.q.GetLiveStaffUser(ctx, raw.UnwrapGlobalReader(r), sqlcgen.GetLiveStaffUserParams{
		StaffID:   staff,
		SessionID: session,
		Now:       now,
	})
	return public.StaffUser{
		ID: v.ID, Email: v.EmailNormalized, DisplayName: v.DisplayName, Role: v.StaffRole,
		Status: v.Status, IsBreakGlass: v.IsBreakGlass, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}, staffSessionError(err)
}

// GetStaffUserByID returns a staff user profile by ID from iam_staff_users.
func (s *Store) GetStaffUserByID(ctx context.Context, r db.GlobalReader, staffID uuid.UUID) (public.StaffUser, error) {
	v, err := s.q.GetStaffUserByID(ctx, raw.UnwrapGlobalReader(r), staffID)
	if err != nil {
		return public.StaffUser{}, notFoundOrStoreError(err, public.CodeUserNotFound, "staff user not found", "failed to query staff user")
	}
	return public.StaffUser{
		ID: v.ID, Email: v.EmailNormalized, DisplayName: v.DisplayName, Role: v.StaffRole,
		Status: v.Status, IsBreakGlass: v.IsBreakGlass, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}, nil
}

// ListStaffUsersByIDs batch-fetches staff user profiles by ID from iam_staff_users.
func (s *Store) ListStaffUsersByIDs(ctx context.Context, r db.GlobalReader, staffIDs []uuid.UUID) ([]public.StaffUser, error) {
	if len(staffIDs) == 0 {
		return nil, nil
	}
	rows, err := s.q.ListStaffUsersByIDs(ctx, raw.UnwrapGlobalReader(r), staffIDs)
	if err != nil {
		return nil, storeError(err, "failed to list staff users by id")
	}
	out := make([]public.StaffUser, 0, len(rows))
	for _, v := range rows {
		out = append(out, public.StaffUser{
			ID: v.ID, Email: v.EmailNormalized, DisplayName: v.DisplayName, Role: v.StaffRole,
			Status: v.Status, IsBreakGlass: v.IsBreakGlass, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
		})
	}
	return out, nil
}

// RevokeStaffSession invalidates the specified session for its owner.
func (s *Store) RevokeStaffSession(ctx context.Context, tx db.GlobalTx, staff, session uuid.UUID, now time.Time) error {
	return storeError(s.q.RevokeStaffSession(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.RevokeStaffSessionParams{
		Now:         now,
		ID:          session,
		StaffUserID: staff,
	}), "failed to revoke staff session")
}

// ListStaffUsers lists filtered, keyset-paginated workforce staff accounts on the isolated admin read handle.
func (s *Store) ListStaffUsers(ctx context.Context, r db.GlobalReader, filter ports.ListStaffUsersFilter) ([]public.StaffUser, error) {
	rows, err := s.q.ListStaffUsers(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ListStaffUsersParams{
		Statuses:  filter.Statuses,
		Roles:     filter.Roles,
		QueryLike: filter.QueryLike,
		QueryID:   filter.QueryID,
		CursorTs:  filter.CursorTs,
		CursorID:  filter.CursorID,
		PageLimit: filter.Limit,
	})
	if err != nil {
		return nil, storeError(err, "failed to list staff users")
	}
	out := make([]public.StaffUser, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainStaffUser(row))
	}
	return out, nil
}

// UpdateStaffUserStatus activates or disables a workforce staff account inside a global transaction.
func (s *Store) UpdateStaffUserStatus(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID, status string, at time.Time) (public.StaffUser, error) {
	row, err := s.q.UpdateStaffUserStatus(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.UpdateStaffUserStatusParams{
		ID:        staffID,
		Status:    status,
		UpdatedAt: at,
	})
	if err != nil {
		return public.StaffUser{}, notFoundOrStoreError(err, public.CodeUserNotFound, "staff user not found", "failed to update staff user status")
	}
	return toDomainStaffUser(row), nil
}

// UpdateStaffUserRole updates a workforce staff account's role inside a global transaction.
func (s *Store) UpdateStaffUserRole(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID, role string, at time.Time) (public.StaffUser, error) {
	row, err := s.q.UpdateStaffUserRole(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.UpdateStaffUserRoleParams{
		ID:        staffID,
		StaffRole: role,
		UpdatedAt: at,
	})
	if err != nil {
		return public.StaffUser{}, notFoundOrStoreError(err, public.CodeUserNotFound, "staff user not found", "failed to update staff user role")
	}
	return toDomainStaffUser(row), nil
}

// RevokeAllStaffSessions revokes every live session for staffID and returns their token digests for cache eviction.
func (s *Store) RevokeAllStaffSessions(ctx context.Context, tx db.GlobalTx, staffID uuid.UUID, at time.Time) ([][]byte, error) {
	digests, err := s.q.RevokeAllStaffSessions(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.RevokeAllStaffSessionsParams{
		StaffUserID: staffID,
		At:          at,
	})
	return digests, storeError(err, "failed to revoke staff sessions")
}

func toDomainStaffUser(v sqlcgen.IamStaffUser) public.StaffUser {
	return public.StaffUser{
		ID:           v.ID,
		Email:        v.EmailNormalized,
		DisplayName:  v.DisplayName,
		Role:         v.StaffRole,
		Status:       v.Status,
		IsBreakGlass: v.IsBreakGlass,
		CreatedAt:    v.CreatedAt,
		UpdatedAt:    v.UpdatedAt,
	}
}

// CreateDeviceAuthorization stores a pending grant without the device code in plaintext.
func (s *Store) CreateDeviceAuthorization(ctx context.Context, tx db.GlobalTx, v domain.DeviceAuthorizationRecord) error {
	err := s.q.CreateDeviceAuthorization(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.CreateDeviceAuthorizationParams{
		ID: v.ID, DeviceCodeSha256: v.DeviceCodeSHA256, UserCodeNormalized: v.UserCode, ClientName: v.ClientName, RequestedScopes: v.Scopes,
		ScopedTeamID: optionalTeamUUID(v.ScopedTeamID), PollIntervalSeconds: v.Interval, ExpiresAt: v.ExpiresAt,
	})
	if isPgCode(err, pgerrcode.UniqueViolation) && constraintName(err) == constraintDeviceUserCode {
		return apperr.New(apperr.KindConflict, public.CodeDeviceCodeConflict, "device user code already exists")
	}
	return storeError(err, "failed to start device authorization")
}

// GetPendingDeviceAuthorization looks up a live pending grant, optionally locking it for a decision.
func (s *Store) GetPendingDeviceAuthorization(ctx context.Context, tx db.GlobalTx, code string, lock bool, now time.Time) (domain.DeviceAuthorizationRecord, error) {
	conn := raw.UnwrapGlobalTx(tx)
	var (
		v   sqlcgen.IamDeviceAuthorization
		err error
	)
	if lock {
		v, err = s.q.LockPendingDeviceAuthorization(ctx, conn, sqlcgen.LockPendingDeviceAuthorizationParams{
			UserCodeNormalized: code,
			Now:                now,
		})
	} else {
		v, err = s.q.GetPendingDeviceAuthorization(ctx, conn, sqlcgen.GetPendingDeviceAuthorizationParams{
			UserCodeNormalized: code,
			Now:                now,
		})
	}
	return toDeviceAuthorization(v), notFoundOrStoreError(err, public.CodeDeviceNotPending, "device authorization is not pending", "failed to read pending device authorization")
}

// LockDeviceAuthorization serializes polling and redemption of a device code.
func (s *Store) LockDeviceAuthorization(ctx context.Context, tx db.GlobalTx, hash []byte) (domain.DeviceAuthorizationRecord, error) {
	v, err := s.q.LockDeviceAuthorizationByHash(ctx, raw.UnwrapGlobalTx(tx), hash)
	return toDeviceAuthorization(v), notFoundOrStoreError(err, public.CodeDeviceExpiredToken, "invalid or expired device code", "failed to lock device authorization")
}

func optionalTeamUUID(id *public.TeamID) *uuid.UUID {
	if id == nil {
		return nil
	}
	return new(id.UUID())
}

func toDeviceAuthorization(v sqlcgen.IamDeviceAuthorization) domain.DeviceAuthorizationRecord {
	out := domain.DeviceAuthorizationRecord{
		ID: v.ID, ClientName: v.ClientName, Status: v.Status, Scopes: v.RequestedScopes,
		ApprovedBy: v.ApprovedByUserID, Interval: v.PollIntervalSeconds, LastPolledAt: v.LastPolledAt, ExpiresAt: v.ExpiresAt,
	}
	if v.ScopedTeamID != nil {
		out.ScopedTeamID = new(public.TeamIDFromUUID(*v.ScopedTeamID))
	}
	return out
}

// ApproveDeviceAuthorization requires the grant to be locked in the same transaction.
func (s *Store) ApproveDeviceAuthorization(ctx context.Context, tx db.GlobalTx, id uuid.UUID, user public.UserID, team *public.TeamID, now time.Time) error {
	return storeError(s.q.ApproveDeviceAuthorization(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.ApproveDeviceAuthorizationParams{
		ID: id, ApprovedByUserID: new(user.UUID()), ScopedTeamID: optionalTeamUUID(team), Now: now,
	}), "failed to approve device authorization")
}

// DenyDeviceAuthorization records a refusal on a locked pending grant.
func (s *Store) DenyDeviceAuthorization(ctx context.Context, tx db.GlobalTx, id uuid.UUID) error {
	return storeError(s.q.DenyDeviceAuthorization(ctx, raw.UnwrapGlobalTx(tx), id), "failed to deny device authorization")
}

// RecordDevicePoll persists the polling timestamp and optional slow-down interval increment.
func (s *Store) RecordDevicePoll(ctx context.Context, tx db.GlobalTx, id uuid.UUID, now time.Time, intervalDelta int32) error {
	return storeError(s.q.RecordDevicePoll(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.RecordDevicePollParams{
		ID:            id,
		LastPolledAt:  &now,
		IntervalDelta: intervalDelta,
	}), "failed to record device polling")
}

// ConsumeDeviceAuthorization marks the locked grant as redeemed in the PAT transaction.
func (s *Store) ConsumeDeviceAuthorization(ctx context.Context, tx db.GlobalTx, id uuid.UUID, now time.Time) error {
	return storeError(s.q.ConsumeDeviceAuthorization(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.ConsumeDeviceAuthorizationParams{ID: id, ConsumedAt: &now}), "failed to consume device authorization")
}
