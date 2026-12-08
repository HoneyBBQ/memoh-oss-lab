package identity

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

// ListSessions shows only live sessions owned by the authenticated customer.
func (s *Service) ListSessions(ctx context.Context, userID public.UserID, currentID uuid.UUID) ([]public.SessionView, error) {
	v := apperr.NewValidator(public.CodeInvalidInput, "user and current session are required")
	if userID.IsZero() {
		v.Add("user_id", apperr.ViolationRequired, "user_id is required")
	}
	if currentID == uuid.Nil() {
		v.Add("session_id", apperr.ViolationRequired, "session_id is required")
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	if s.sessionRepo == nil {
		return nil, shared.NotConfigured("session repository")
	}
	var out []public.SessionView
	err := s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		sessions, err := s.sessionRepo.ListSessions(txCtx, tx, userID, s.clock.Now())
		if err != nil {
			return err
		}
		out = make([]public.SessionView, 0, len(sessions))
		for _, session := range sessions {
			out = append(out, public.SessionView{Session: session, Current: session.ID == currentID})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeSession revokes exactly one session owned by the authenticated customer.
func (s *Service) RevokeSession(ctx context.Context, userID public.UserID, id uuid.UUID) error {
	return s.revokeSessions(ctx, userID, id, false, false)
}

// RevokeOtherSessions revokes every session owned by the customer except the authenticated session.
func (s *Service) RevokeOtherSessions(ctx context.Context, userID public.UserID, currentID uuid.UUID) error {
	return s.revokeSessions(ctx, userID, currentID, true, false)
}

// Logout revokes the current session and succeeds if it is already gone.
func (s *Service) Logout(ctx context.Context, userID public.UserID, currentID uuid.UUID) error {
	return s.revokeSessions(ctx, userID, currentID, false, true)
}

func (s *Service) revokeSessions(ctx context.Context, userID public.UserID, id uuid.UUID, others, logout bool) error {
	v := apperr.NewValidator(public.CodeInvalidInput, "user and session are required")
	if userID.IsZero() {
		v.Add("user_id", apperr.ViolationRequired, "user_id is required")
	}
	if id == uuid.Nil() {
		v.Add("session_id", apperr.ViolationRequired, "session_id is required")
	}
	if err := v.Err(); err != nil {
		return err
	}
	if s.sessionRepo == nil {
		return shared.NotConfigured("session repository")
	}
	return s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		at := s.clock.Now()
		action, skipAudit, revErr := s.revokeSessionScope(txCtx, tx, userID, id, others, logout, at)
		if revErr != nil || skipAudit {
			return revErr
		}
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID: uuid.NewV7(), OccurredAt: at, ActorType: shared.SecurityActorCustomer, ActorID: new(userID.UUID()),
			Action: action, TargetType: shared.AuditTargetSession, TargetID: id.String(), Outcome: shared.SecurityOutcomeSuccess,
		})
	})
}

func (s *Service) revokeSessionScope(
	ctx context.Context,
	tx db.GlobalTx,
	userID public.UserID,
	id uuid.UUID,
	others, logout bool,
	at time.Time,
) (string, bool, error) {
	if others {
		_, err := s.sessionRepo.RevokeOtherSessions(ctx, tx, userID, id, at)
		return shared.AuditSessionRevokeOthers, false, err
	}
	_, err := s.sessionRepo.RevokeSession(ctx, tx, userID, id, at)
	if logout && shared.HasCode(err, public.CodeSessionNotFound) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	action := shared.AuditSessionRevoke
	if logout {
		action = shared.AuditSessionLogout
	}
	return action, false, nil
}
