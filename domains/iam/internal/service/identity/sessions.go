package identity

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// ListSessions shows only live sessions owned by the authenticated customer.
func (s *Service) ListSessions(ctx context.Context, userID public.UserID, currentID uuid.UUID) ([]public.SessionView, error) {
	if userID.IsZero() || currentID == uuid.Nil() {
		return nil, domain.Invalid("user and current session are required")
	}
	if s.credentials == nil {
		return nil, shared.NotConfigured("credential repository")
	}
	var out []public.SessionView
	err := s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		sessions, err := s.credentials.ListSessions(txCtx, tx, userID, s.clock.Now())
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
	if userID.IsZero() || id == uuid.Nil() {
		return domain.Invalid("user and session are required")
	}
	if s.credentials == nil || s.users == nil {
		return shared.NotConfigured("customer database ports")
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
		_, err := s.credentials.RevokeOtherSessions(ctx, tx, userID, id, at)
		return shared.AuditSessionRevokeOthers, false, err
	}
	_, err := s.credentials.RevokeSession(ctx, tx, userID, id, at)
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
