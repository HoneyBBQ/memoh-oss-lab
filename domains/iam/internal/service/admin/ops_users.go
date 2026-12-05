package admin

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
)

// ListUsers returns a filtered, keyset-paginated page of customer users on the isolated staff plane.
func (s *Service) ListUsers(ctx context.Context, in ports.AdminListUsersInput) (ports.AdminListUsersResult, error) {
	if s.users == nil {
		return ports.AdminListUsersResult{}, shared.NotConfigured("user repository")
	}
	items, next, err := runAuditedSearchList(ctx, s, auditedSearchListSpec[public.User]{
		rawStatuses:       in.Statuses,
		normalizeStatuses: normalizeUserStatuses,
		rawQuery:          in.Query,
		parseQueryID:      public.ParseUserUUID,
		createdFrom:       in.CreatedFrom,
		createdTo:         in.CreatedTo,
		cursor:            in.Cursor,
		limit:             in.Limit,
		action:            shared.AuditStaffUsersList,
		targetType:        shared.AuditTargetUpperUser,
		reason:            in.Reason,
		fetch:             s.fetchAdminUsers,
		cursorOf:          userCreatedCursor,
	})
	return ports.AdminListUsersResult{Users: items, NextCursor: next}, err
}

// GetUser fetches a single customer user by mutually exclusive user_id or email.
func (s *Service) GetUser(ctx context.Context, in ports.AdminGetUserInput) (public.User, error) {
	if err := s.requireAdminRead(); err != nil {
		return public.User{}, err
	}
	if s.users == nil {
		return public.User{}, shared.NotConfigured("user repository")
	}
	hasID := in.UserID != nil && !in.UserID.IsZero()
	rawEmail := strings.TrimSpace(in.Email)
	if hasID == (rawEmail != "") {
		return public.User{}, domain.Invalid("exactly one of user_id or email is required")
	}
	var (
		email    string
		targetID string
	)
	if hasID {
		targetID = in.UserID.String()
	} else {
		var normErr error
		email, normErr = domain.NormalizeIdentityEmail(rawEmail)
		if normErr != nil {
			return public.User{}, normErr
		}
		targetID = domain.MaskEmail(email)
	}

	var user public.User
	err := shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserGet,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   targetID,
		Reason:     in.Reason,
	}, func(auditCtx context.Context) error {
		var getErr error
		if hasID {
			user, getErr = s.users.GetUserByID(auditCtx, s.adminReader, *in.UserID)
		} else {
			user, getErr = s.users.GetUserByNormalizedEmail(auditCtx, s.adminReader, email)
		}
		return getErr
	})
	return user, err
}

// SuspendUser suspends an active customer account and revokes all active browser sessions on AdminWriter.
func (s *Service) SuspendUser(ctx context.Context, userID public.UserID, reason string) (public.User, int32, error) {
	if s.users == nil || s.sessionRepo == nil {
		return public.User{}, 0, shared.NotConfigured("user and session repositories")
	}
	if userID.IsZero() {
		return public.User{}, 0, domain.Invalid("user_id is required")
	}
	ac, _ := authctx.FromContext(ctx)
	var (
		updated public.User
		revoked int32
	)
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserSuspend,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   userID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		user, err := s.users.LockCustomer(txCtx, tx, userID)
		if err != nil {
			return err
		}
		agg := domain.RehydrateUser(user, domain.EnrolledFactors{})
		if suspErr := agg.Suspend(now); suspErr != nil {
			return suspErr
		}
		updated, err = s.users.UpdateUserStatus(txCtx, tx, userID, agg.Record.Status, now)
		if err != nil {
			return err
		}
		digests, err := s.sessionRepo.RevokeOtherSessions(txCtx, tx, userID, uuid.Nil(), now)
		if err != nil {
			return err
		}
		revoked = clampCountInt32(len(digests))
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    optionalActorUUID(ac.ActorID),
			Action:     shared.AuditStaffUserSuspend,
			TargetType: shared.AuditTargetUser,
			TargetID:   userID.String(),
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     strings.TrimSpace(reason),
		})
	})
	return updated, revoked, err
}

// UnsuspendUser restores a suspended customer account back to ACTIVE on AdminWriter.
func (s *Service) UnsuspendUser(ctx context.Context, userID public.UserID, reason string) (public.User, error) {
	if s.users == nil {
		return public.User{}, shared.NotConfigured("user repository")
	}
	if userID.IsZero() {
		return public.User{}, domain.Invalid("user_id is required")
	}
	ac, _ := authctx.FromContext(ctx)
	var updated public.User
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserUnsuspend,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   userID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		user, err := s.users.LockCustomer(txCtx, tx, userID)
		if err != nil {
			return err
		}
		agg := domain.RehydrateUser(user, domain.EnrolledFactors{})
		if unsuspErr := agg.Unsuspend(now); unsuspErr != nil {
			return unsuspErr
		}
		updated, err = s.users.UpdateUserStatus(txCtx, tx, userID, agg.Record.Status, now)
		if err != nil {
			return err
		}
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    optionalActorUUID(ac.ActorID),
			Action:     shared.AuditStaffUserUnsuspend,
			TargetType: shared.AuditTargetUser,
			TargetID:   userID.String(),
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     strings.TrimSpace(reason),
		})
	})
	return updated, err
}

// RevokeUserSessions revokes every live browser session for userID on AdminWriter.
func (s *Service) RevokeUserSessions(ctx context.Context, userID public.UserID, reason string) (int32, error) {
	if s.users == nil || s.sessionRepo == nil {
		return 0, shared.NotConfigured("user and session repositories")
	}
	if userID.IsZero() {
		return 0, domain.Invalid("user_id is required")
	}
	ac, _ := authctx.FromContext(ctx)
	var revoked int32
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserRevokeSessions,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   userID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		if _, err := s.users.LockCustomer(txCtx, tx, userID); err != nil {
			return err
		}
		digests, err := s.sessionRepo.RevokeOtherSessions(txCtx, tx, userID, uuid.Nil(), now)
		if err != nil {
			return err
		}
		revoked = clampCountInt32(len(digests))
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    optionalActorUUID(ac.ActorID),
			Action:     shared.AuditStaffUserRevokeSessions,
			TargetType: shared.AuditTargetUser,
			TargetID:   userID.String(),
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     strings.TrimSpace(reason),
		})
	})
	return revoked, err
}

func (s *Service) fetchAdminUsers(ctx context.Context, f adminSearchFilter) ([]public.User, error) {
	return s.users.ListUsers(ctx, s.adminReader, ports.ListUsersFilter{
		Statuses:    f.statuses,
		QueryLike:   f.queryLike,
		QueryID:     f.queryID,
		CreatedFrom: f.createdFrom,
		CreatedTo:   f.createdTo,
		CursorTs:    f.cursorTs,
		CursorID:    f.cursorID,
		Limit:       f.limit,
	})
}

func normalizeUserStatuses(raw []string) ([]string, error) {
	return normalizeFilterList(raw, func(s string) (string, error) {
		v := strings.ToUpper(strings.TrimSpace(s))
		if v == "DELETED" {
			v = string(public.UserDeletedTombstone)
		}
		switch public.UserStatus(v) {
		case public.UserActive, public.UserSuspended, public.UserDeletedTombstone:
			return v, nil
		default:
			return "", domain.Invalid("invalid user status filter")
		}
	})
}

func userCreatedCursor(u public.User) (time.Time, uuid.UUID) {
	return u.CreatedAt, u.ID.UUID()
}
