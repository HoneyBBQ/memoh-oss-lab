package store

import (
	"context"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// GetUserByNormalizedEmail finds an identity by its normalized email address.
func (s *Store) GetUserByNormalizedEmail(ctx context.Context, r db.GlobalReader, normalizedEmail string) (public.User, error) {
	row, err := s.q.GetUserByNormalizedEmail(ctx, raw.UnwrapGlobalReader(r), normalizedEmail)
	return toDomainUser(row), notFoundOrStoreError(err, public.CodeUserNotFound, "user not found", "failed to query user")
}

// LockAdmissionEmail serializes waitlist submission and provisioning for the same email.
func (s *Store) LockAdmissionEmail(ctx context.Context, tx db.WriteTx, email string) error {
	return storeError(s.q.LockAdmissionEmail(ctx, raw.UnwrapWriteTx(tx), email), "failed to lock admission email")
}

// CreateOTPChallenge stores a challenge and its verification HMAC.
func (s *Store) CreateOTPChallenge(ctx context.Context, exec db.GlobalExec, challenge domain.OTPChallengeRecord) error {
	err := s.q.CreateOTPChallenge(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.CreateOTPChallengeParams{
		ID: challenge.ID, EmailNormalized: challenge.EmailNormalized, Purpose: challenge.Purpose, CodeHmac: challenge.CodeHMAC,
		MaxAttempts: challenge.MaxAttempts, ExpiresAt: challenge.ExpiresAt, RequesterIpMasked: challenge.RequesterIPMasked,
		Locale: challenge.Locale, CreatedAt: challenge.CreatedAt,
	})
	return storeError(err, "failed to create OTP challenge")
}

// GetOTPChallengeForUpdate locks a challenge before service-side HMAC verification.
func (s *Store) GetOTPChallengeForUpdate(ctx context.Context, tx db.WriteTx, id uuid.UUID) (domain.OTPChallengeRecord, error) {
	row, err := s.q.GetOTPChallengeForUpdate(ctx, raw.UnwrapWriteTx(tx), id)
	if err != nil {
		return domain.OTPChallengeRecord{}, notFoundOrStoreError(err, public.CodeOTPChallengeNotFound, "challenge not found", "failed to lock OTP challenge")
	}
	return toOTPChallenge(row), nil
}

func toOTPChallenge(row sqlcgen.IamOtpChallenge) domain.OTPChallengeRecord {
	return domain.OTPChallengeRecord{
		ID: row.ID, EmailNormalized: row.EmailNormalized, Purpose: row.Purpose, CodeHMAC: row.CodeHmac,
		Attempts: row.Attempts, MaxAttempts: row.MaxAttempts, ExpiresAt: row.ExpiresAt, ConsumedAt: row.ConsumedAt,
		RequesterIPMasked: row.RequesterIpMasked, Locale: row.Locale, CreatedAt: row.CreatedAt,
	}
}

// AttemptOrConsumeOTPChallenge records a failed attempt or consumes a verified challenge in the same transaction as the lock.
func (s *Store) AttemptOrConsumeOTPChallenge(ctx context.Context, tx db.WriteTx, id uuid.UUID, at time.Time, consume bool) (bool, error) {
	n, err := s.q.AttemptOrConsumeOTPChallenge(ctx, raw.UnwrapWriteTx(tx), sqlcgen.AttemptOrConsumeOTPChallengeParams{
		ID: id, At: at, Consume: consume,
	})
	return n != 0, storeError(err, "failed to update OTP challenge")
}

// GetWaitlistEntryByID reads a waitlist entry by ID on a global/system read handle.
func (s *Store) GetWaitlistEntryByID(ctx context.Context, r db.GlobalReader, id uuid.UUID) (public.WaitlistEntry, error) {
	const q = `
SELECT id, email_normalized, display_name, use_case_note, locale, status, cooldown_until, permanent_block, decided_by_staff_id, decision_reason, created_at, updated_at
FROM iam_waitlist_entries
WHERE id = $1`
	var row sqlcgen.IamWaitlistEntry
	err := raw.UnwrapGlobalReader(r).QueryRow(ctx, q, id).Scan(
		&row.ID,
		&row.EmailNormalized,
		&row.DisplayName,
		&row.UseCaseNote,
		&row.Locale,
		&row.Status,
		&row.CooldownUntil,
		&row.PermanentBlock,
		&row.DecidedByStaffID,
		&row.DecisionReason,
		&row.CreatedAt,
		&row.UpdatedAt,
	)
	return toDomainWaitlistEntry(row), waitlistError(err, "failed to query waitlist entry")
}

// GetWaitlistEntryByEmail reads a waitlist entry without changing it.
func (s *Store) GetWaitlistEntryByEmail(ctx context.Context, r db.GlobalReader, normalizedEmail string) (public.WaitlistEntry, error) {
	row, err := s.q.GetWaitlistEntryByEmail(ctx, raw.UnwrapGlobalReader(r), normalizedEmail)
	return toDomainWaitlistEntry(row), waitlistError(err, "failed to query waitlist entry")
}

// GetWaitlistEntryByEmailForUpdate locks an admission row in a global transaction.
func (s *Store) GetWaitlistEntryByEmailForUpdate(ctx context.Context, tx db.GlobalTx, normalizedEmail string) (public.WaitlistEntry, error) {
	return s.lockWaitlistEntry(ctx, raw.UnwrapGlobalTx(tx), normalizedEmail)
}

// GetWaitlistEntryByEmailForUpdateInTeam locks an admission row during team onboarding.
func (s *Store) GetWaitlistEntryByEmailForUpdateInTeam(ctx context.Context, tx db.Tx, normalizedEmail string) (public.WaitlistEntry, error) {
	return s.lockWaitlistEntry(ctx, raw.UnwrapTx(tx), normalizedEmail)
}

func (s *Store) lockWaitlistEntry(ctx context.Context, dbtx sqlcgen.DBTX, normalizedEmail string) (public.WaitlistEntry, error) {
	row, err := s.q.GetWaitlistEntryByEmailForUpdate(ctx, dbtx, normalizedEmail)
	return toDomainWaitlistEntry(row), waitlistError(err, "failed to lock waitlist entry")
}

// UpsertWaitlistEntry submits a candidate without overwriting approvals, conversions or ongoing cooldowns.
func (s *Store) UpsertWaitlistEntry(ctx context.Context, exec db.GlobalExec, entry public.WaitlistEntry, at time.Time) (bool, error) {
	n, err := s.q.UpsertWaitlistEntry(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.UpsertWaitlistEntryParams{
		ID: entry.ID, EmailNormalized: entry.EmailNormalized, DisplayName: entry.DisplayName, UseCaseNote: entry.UseCaseNote, Locale: entry.Locale, At: at,
	})
	return n != 0, storeError(err, "failed to submit waitlist entry")
}

// DecideWaitlistEntry applies a staff decision and records the reason atomically.
func (s *Store) DecideWaitlistEntry(ctx context.Context, tx db.GlobalTx, in ports.WaitlistDecision) (public.WaitlistEntry, error) {
	status, cooldown, permanent := public.WaitlistRejected, in.CooldownUntil, in.PermanentBlock
	if in.Approved {
		status, cooldown, permanent = public.WaitlistApproved, nil, false
	}
	if permanent {
		cooldown = nil
	}
	row, err := s.q.DecideWaitlistEntry(ctx, raw.UnwrapGlobalTx(tx), sqlcgen.DecideWaitlistEntryParams{
		ID: in.EntryID, Status: string(status), StaffID: in.StaffID, CooldownUntil: cooldown, PermanentBlock: permanent, Reason: in.Reason, At: in.At,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return public.WaitlistEntry{}, apperr.Wrap(err, apperr.KindPrecondition, public.CodeWaitlistNotDecidable, "waitlist entry cannot receive this decision")
	}
	return toDomainWaitlistEntry(row), storeError(err, "failed to decide waitlist entry")
}

// ListWaitlistEntries reads a filtered, keyset-paginated staff page of waitlist entries.
func (s *Store) ListWaitlistEntries(ctx context.Context, r db.GlobalReader, filter ports.ListWaitlistFilter) ([]public.WaitlistEntry, error) {
	rows, err := s.q.ListWaitlistEntries(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ListWaitlistEntriesParams{
		Statuses:    filter.Statuses,
		QueryLike:   filter.QueryLike,
		CreatedFrom: filter.CreatedFrom,
		CreatedTo:   filter.CreatedTo,
		CursorTs:    filter.CursorTs,
		CursorID:    filter.CursorID,
		PageLimit:   filter.Limit,
	})
	if err != nil {
		return nil, storeError(err, "failed to list waitlist entries")
	}
	out := make([]public.WaitlistEntry, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainWaitlistEntry(row))
	}
	return out, nil
}

// ConvertWaitlistEntry records signup inside the caller's global or team onboarding transaction.
func (s *Store) ConvertWaitlistEntry(ctx context.Context, exec db.GlobalExec, normalizedEmail string, at time.Time) (bool, error) {
	n, err := s.q.ConvertWaitlistEntry(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.ConvertWaitlistEntryParams{
		EmailNormalized: normalizedEmail, At: at,
	})
	return n != 0, storeError(err, "failed to convert waitlist entry")
}

// CreateSession persists a session's digest and returns only its metadata.
func (s *Store) CreateSession(ctx context.Context, exec db.GlobalExec, session public.Session, digest []byte) (public.Session, error) {
	row, err := s.q.CreateSession(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.CreateSessionParams{
		ID: session.ID, UserID: session.UserID.UUID(), TokenSha256: digest, UserAgentSummary: session.UserAgentSummary,
		IpMasked: session.IPMasked, CreatedAt: session.CreatedAt, ExpiresAt: session.ExpiresAt,
		Aal: session.AAL, StepUpVerifiedAt: session.StepUpVerifiedAt,
	})
	return toDomainSession(row), storeError(err, "failed to create session")
}

// ResolveSession resolves a session's digest joined with its owner's status.
func (s *Store) ResolveSession(ctx context.Context, r db.GlobalReader, digest []byte) (ports.ResolvedUserCredential, error) {
	row, err := s.q.ResolveSession(ctx, raw.UnwrapGlobalReader(r), digest)
	if err != nil {
		return ports.ResolvedUserCredential{}, sessionError(err, "failed to query session")
	}
	return ports.ResolvedUserCredential{
		ID:         row.ID,
		UserID:     public.UserIDFromUUID(row.UserID),
		UserStatus: public.UserStatus(row.UserStatus),
		ExpiresAt:  row.ExpiresAt,
		LastUsedAt: &row.LastSeenAt,
		RevokedAt:  row.RevokedAt,
	}, nil
}

// ResolveSessionWithTeam resolves a session's digest joined with user status, team status, and membership role in a single team-scoped read.
func (s *Store) ResolveSessionWithTeam(ctx context.Context, r db.Reader, teamID public.TeamID, digest []byte) (ports.ResolvedUserCredential, error) {
	row, err := s.q.ResolveSessionWithTeam(ctx, raw.UnwrapReader(r), sqlcgen.ResolveSessionWithTeamParams{
		TeamID:      teamID.UUID(),
		TokenSha256: digest,
	})
	if err != nil {
		return ports.ResolvedUserCredential{}, sessionError(err, "failed to query session")
	}
	return ports.ResolvedUserCredential{
		ID:         row.ID,
		UserID:     public.UserIDFromUUID(row.UserID),
		UserStatus: public.UserStatus(row.UserStatus),
		ExpiresAt:  row.ExpiresAt,
		LastUsedAt: &row.LastSeenAt,
		RevokedAt:  row.RevokedAt,
		TeamStatus: public.TeamStatus(row.TeamStatus),
		TeamRole:   public.Role(row.TeamRole),
	}, nil
}

// GetSessionByID reads a single session owned by userID on a global reader.
func (s *Store) GetSessionByID(ctx context.Context, r db.GlobalReader, userID public.UserID, id uuid.UUID) (public.Session, error) {
	row, err := s.q.GetSessionByID(ctx, raw.UnwrapGlobalReader(r), sqlcgen.GetSessionByIDParams{
		ID:     id,
		UserID: userID.UUID(),
	})
	if err != nil {
		return public.Session{}, sessionError(err, "failed to query session")
	}
	return toDomainSession(sqlcgen.CreateSessionRow(row)), nil
}

// ListSessions lists the specified user's active sessions.
func (s *Store) ListSessions(ctx context.Context, r db.GlobalReader, userID public.UserID, at time.Time) ([]public.Session, error) {
	rows, err := s.q.ListSessions(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ListSessionsParams{UserID: userID.UUID(), At: at})
	if err != nil {
		return nil, storeError(err, "failed to list sessions")
	}
	out := make([]public.Session, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainSession(sqlcgen.CreateSessionRow(row)))
	}
	return out, nil
}

// RevokeSession revokes an owned session and returns its digest for cache invalidation only.
func (s *Store) RevokeSession(ctx context.Context, exec db.GlobalExec, userID public.UserID, id uuid.UUID, at time.Time) ([]byte, error) {
	digest, err := s.q.RevokeSession(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.RevokeSessionParams{ID: id, UserID: userID.UUID(), At: at})
	return digest, sessionError(err, "failed to revoke session")
}

// RevokeOtherSessions revokes this user's sessions except keepID, returning digests for cache invalidation only.
func (s *Store) RevokeOtherSessions(ctx context.Context, exec db.GlobalExec, userID public.UserID, keepID uuid.UUID, at time.Time) ([][]byte, error) {
	digests, err := s.q.RevokeOtherSessions(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.RevokeOtherSessionsParams{
		UserID: userID.UUID(), KeepID: keepID, At: at,
	})
	return digests, storeError(err, "failed to revoke sessions")
}

// TouchSession advances last_seen_at only for an owned, live session whose previous timestamp is at or before cutoff.
func (s *Store) TouchSession(ctx context.Context, exec db.GlobalExec, userID public.UserID, id uuid.UUID, at, cutoff time.Time) (bool, error) {
	n, err := s.q.TouchSession(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.TouchSessionParams{
		UserID: userID.UUID(), ID: id, At: at, Cutoff: cutoff,
	})
	return n != 0, storeError(err, "failed to touch session")
}

// UpdateUserStatus updates a customer account status under a staff lifecycle transition.
func (s *Store) UpdateUserStatus(ctx context.Context, exec db.GlobalExec, id public.UserID, status public.UserStatus, at time.Time) (public.User, error) {
	row, err := s.q.UpdateUserStatus(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.UpdateUserStatusParams{
		ID: id.UUID(), Status: string(status), UpdatedAt: at,
	})
	return toDomainUser(row), notFoundOrStoreError(err, public.CodeUserNotFound, "user not found", "failed to update user status")
}

// InsertAuthSecurityEvent appends an event to the IAM security log.
func (s *Store) InsertAuthSecurityEvent(ctx context.Context, exec db.GlobalExec, event ports.AuthSecurityEvent) error {
	err := s.q.InsertAuthSecurityEvent(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.InsertAuthSecurityEventParams{
		ID: event.ID, OccurredAt: event.OccurredAt, ActorType: event.ActorType, ActorID: event.ActorID,
		ImpersonatorStaffID: event.ImpersonatorStaffID, ContextTeamID: event.ContextTeamID, Action: event.Action,
		TargetType: event.TargetType, TargetID: event.TargetID, Outcome: event.Outcome, IpMasked: event.IPMasked,
		UserAgentSummary: event.UserAgentSummary, Reason: event.Reason,
		RequestID: event.RequestID, TraceID: event.TraceID, Metadata: event.Metadata,
	})
	return storeError(err, "failed to record authentication security event")
}

// ListAuthSecurityEvents lists filtered, keyset-paginated authentication security events on the isolated admin reader.
func (s *Store) ListAuthSecurityEvents(ctx context.Context, r db.GlobalReader, filter ports.ListAuthSecurityEventsFilter) ([]ports.AuthSecurityEvent, error) {
	rows, err := s.q.ListAuthSecurityEvents(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ListAuthSecurityEventsParams{
		ActorType:     filter.ActorType,
		ActorID:       filter.ActorID,
		ContextTeamID: filter.ContextTeamID,
		Actions:       filter.Actions,
		Outcomes:      filter.Outcomes,
		TargetType:    filter.TargetType,
		TargetIds:     filter.TargetIDs,
		RequestID:     filter.RequestID,
		TraceID:       filter.TraceID,
		OccurredFrom:  filter.OccurredFrom,
		OccurredTo:    filter.OccurredTo,
		CursorTs:      filter.CursorTs,
		CursorID:      filter.CursorID,
		PageLimit:     filter.Limit,
	})
	if err != nil {
		return nil, storeError(err, "failed to list authentication security events")
	}
	out := make([]ports.AuthSecurityEvent, 0, len(rows))
	for _, row := range rows {
		out = append(out, ports.AuthSecurityEvent{
			ID:                  row.ID,
			OccurredAt:          row.OccurredAt,
			ActorType:           row.ActorType,
			ActorID:             row.ActorID,
			ImpersonatorStaffID: row.ImpersonatorStaffID,
			ContextTeamID:       row.ContextTeamID,
			Action:              row.Action,
			TargetType:          row.TargetType,
			TargetID:            row.TargetID,
			Outcome:             row.Outcome,
			IPMasked:            row.IpMasked,
			UserAgentSummary:    row.UserAgentSummary,
			Reason:              row.Reason,
			RequestID:           row.RequestID,
			TraceID:             row.TraceID,
			Metadata:            row.Metadata,
		})
	}
	return out, nil
}

func toDomainWaitlistEntry(row sqlcgen.IamWaitlistEntry) public.WaitlistEntry {
	return public.WaitlistEntry{
		ID: row.ID, EmailNormalized: row.EmailNormalized, DisplayName: row.DisplayName, UseCaseNote: row.UseCaseNote,
		Locale: row.Locale, Status: public.WaitlistStatus(row.Status), CooldownUntil: row.CooldownUntil, PermanentBlock: row.PermanentBlock,
		DecidedByStaffID: row.DecidedByStaffID, DecisionReason: row.DecisionReason, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
}

func toDomainSession(row sqlcgen.CreateSessionRow) public.Session {
	return public.Session{
		ID: row.ID, UserID: public.UserIDFromUUID(row.UserID), UserAgentSummary: row.UserAgentSummary, IPMasked: row.IpMasked,
		CreatedAt: row.CreatedAt, LastSeenAt: row.LastSeenAt, ExpiresAt: row.ExpiresAt, RevokedAt: row.RevokedAt,
		AAL: row.Aal, StepUpVerifiedAt: row.StepUpVerifiedAt,
	}
}

func waitlistError(err error, operation string) error {
	return notFoundOrStoreError(err, public.CodeWaitlistNotFound, "waitlist entry not found", operation)
}

func sessionError(err error, operation string) error {
	return notFoundOrStoreError(err, public.CodeSessionNotFound, "session not found", operation)
}

func notFoundOrStoreError(err error, code, missing, operation string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return apperr.Wrap(err, apperr.KindNotFound, code, missing)
	}
	return storeError(err, operation)
}

func storeError(err error, operation string) error {
	if err == nil {
		return nil
	}
	return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, operation)
}
