package identity

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
)

const (
	emailChangeCancelPrefix    = "mc_ecc"
	rateLimitEmailChangeBegin  = "iam:email_change.begin:user_ip"
	rateLimitEmailChangeCancel = "iam:email_change.cancel:ip"
	emailChangeCodeDigits      = 6
	emailChangeCancelRandomLen = 32
	emailChangeSideNew         = "new"
	emailChangeSideOld         = "old"
	emailChangeSideChanged     = "changed"
	emailChangeDedupPrefix     = "iam.email_change:"
	emailChangeAlertTTL        = 24 * time.Hour
)

// BeginEmailChange starts a strong or double-confirmation mailbox change after fresh step-up.
// Rate-limiting happens BEFORE opening any PG FOR UPDATE transaction (P1-12).
func (s *Service) BeginEmailChange(ctx context.Context, actor public.SessionActor, rawEmail, clientIP string) (public.EmailChange, error) {
	if s.emailChanges == nil || s.settings.OTPPepper.IsEmpty() || !s.mailer.Configured() || s.globalEvents == nil {
		return public.EmailChange{}, shared.NotConfigured("email change")
	}
	email, err := domain.NormalizeIdentityEmail(rawEmail)
	if err != nil {
		return public.EmailChange{}, err
	}
	// Charge rate limiter outside PG transaction (P1-12).
	if rateErr := s.rates.AllowBucket(ctx, rateLimitEmailChangeBegin, actor.UserID.String()+"\x00"+domain.RateIPKey(clientIP), s.rates.PublicEmailLimit()); rateErr != nil {
		return public.EmailChange{}, rateErr
	}
	var out public.EmailChange
	var deferred []notif.CriticalMessage
	err = s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		deferred = nil
		var txErr error
		out, txErr = s.beginEmailChangeTx(txCtx, tx, user, session, email, &deferred)
		return txErr
	})
	if err != nil {
		return public.EmailChange{}, err
	}
	if err := s.mailer.FlushDeferred(ctx, deferred); err != nil {
		return public.EmailChange{}, err
	}
	return out, nil
}

func (s *Service) beginEmailChangeTx(
	txCtx context.Context,
	tx db.GlobalTx,
	user public.User,
	session public.Session,
	email string,
	deferred *[]notif.CriticalMessage,
) (public.EmailChange, error) {
	now := s.clock.Now()
	if err := domain.CheckStepUp(session.StepUpVerifiedAt, s.settings.StepUpWindow, now); err != nil {
		return public.EmailChange{}, err
	}
	ttl := s.settings.EmailChangeTTLOrDefault()
	changeAgg, err := domain.NewEmailChange(uuid.NewV4(), user.ID, user.EmailNormalized, email, session.AAL != shared.AAL2, ttl, now)
	if err != nil {
		return public.EmailChange{}, err
	}
	out := changeAgg.Record.EmailChange
	found, owner, err := s.sessions.FindUser(txCtx, tx, email)
	if err != nil {
		return public.EmailChange{}, err
	}
	if found {
		// Zero-PII SecurityAlertV1 (P1-09): recipient resolved by UserID downstream.
		return out, s.globalEvents.PublishGlobalTx(txCtx, tx, events.Envelope{
			ID: uuid.NewV7(), Source: public.EventSource, Type: public.EventSecurityAlertV1,
			Subject: owner.ID.UUID().String(), Time: now,
			Data: public.SecurityAlertV1{
				AlertID:    out.RequestID,
				UserID:     owner.ID.UUID(),
				Locale:     s.locale.Normalize(owner.Locale),
				AlertKind:  public.SecurityAlertEmailChangeCollision,
				EmailOnly:  true,
				OccurredAt: now,
			},
		})
	}
	pendingMsgs, err := s.stageEmailChange(txCtx, tx, user, changeAgg, ttl, now)
	if err != nil {
		return public.EmailChange{}, err
	}
	for _, msg := range pendingMsgs {
		if err := s.mailer.EnqueueInTx(txCtx, tx, msg, deferred); err != nil {
			return public.EmailChange{}, err
		}
	}
	return out, nil
}

func (s *Service) stageEmailChange(ctx context.Context, tx db.GlobalTx, user public.User, changeAgg *domain.EmailChange, ttl time.Duration, now time.Time) ([]notif.CriticalMessage, error) {
	newCode, err := crypto.RandomDigits(emailChangeCodeDigits)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate email change code")
	}
	token, _, digest, err := crypto.GenerateStructuredToken(emailChangeCancelPrefix, emailChangeCancelRandomLen)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate email change cancel token")
	}
	change := changeAgg.Record
	change.NewCodeHMAC = s.emailChangeHMAC(change.RequestID, emailChangeSideNew, change.NewEmail, newCode)
	change.CancelDigest = digest[:]

	masked := domain.MaskEmail(change.NewEmail)
	validMinutes := max(1, int(ttl/time.Minute))
	cancelURL := s.settings.PublicBaseURL + s.settings.EmailChangeCancelPathOrDefault() + "#" + token
	var oldPayload notif.CriticalPayload = notif.SecurityAlertPayload{
		AlertKind: notif.SecurityAlertEmailChangeRequested, NewEmailMasked: masked, OccurredAtUTC: now.Format(time.RFC3339), CancelURL: crypto.NewBearer(cancelURL),
	}
	if change.RequiresOldEmailConfirmation {
		oldCode, oldErr := crypto.RandomDigits(emailChangeCodeDigits)
		if oldErr != nil {
			return nil, apperr.Wrap(oldErr, apperr.KindInternal, public.CodeStoreFailed, "failed to generate email change code")
		}
		change.OldCodeHMAC = s.emailChangeHMAC(change.RequestID, emailChangeSideOld, user.EmailNormalized, oldCode)
		oldPayload = notif.EmailChangeConfirmPayload{VerifyCode: crypto.NewBearer(oldCode), NewEmailMasked: masked, ValidMinutes: validMinutes, CancelURL: crypto.NewBearer(cancelURL)}
	}
	if err := s.emailChanges.InsertEmailChange(ctx, tx, change); err != nil {
		return nil, err
	}
	return []notif.CriticalMessage{
		s.emailChangeMessage(change.EmailChange, emailChangeSideNew, change.NewEmail, user.Locale, notif.EmailChangeConfirmPayload{
			VerifyCode: crypto.NewBearer(newCode), NewEmailMasked: masked, ValidMinutes: validMinutes,
		}),
		s.emailChangeMessage(change.EmailChange, emailChangeSideOld, user.Email, user.Locale, oldPayload),
	}, nil
}

func (s *Service) emailChangeMessage(out public.EmailChange, side, email, locale string, payload notif.CriticalPayload) notif.CriticalMessage {
	return notif.CriticalMessage{
		DedupKey:  emailChangeDedupPrefix + out.RequestID.String() + ":" + side,
		ToEmail:   email,
		Locale:    s.locale.Normalize(locale),
		ExpiresAt: out.ExpiresAt,
		Payload:   payload,
	}
}

// GetPendingEmailChange returns the authenticated customer's active, unexpired email change request.
func (s *Service) GetPendingEmailChange(ctx context.Context, userID public.UserID) (public.PendingEmailChange, bool, error) {
	if userID.IsZero() {
		return public.PendingEmailChange{}, false, domain.Invalid("user_id is required")
	}
	if s.emailChanges == nil {
		return public.PendingEmailChange{}, false, shared.NotConfigured("email change")
	}
	var (
		pending public.PendingEmailChange
		found   bool
	)
	err := s.readGlobal(ctx, func(txCtx context.Context, r db.GlobalReader) error {
		var readErr error
		pending, found, readErr = s.emailChanges.GetPendingEmailChangeByUser(txCtx, r, userID, s.clock.Now())
		return readErr
	})
	if err != nil {
		return public.PendingEmailChange{}, false, err
	}
	return pending, found, nil
}

// ConfirmEmailChange verifies both required proofs and atomically cuts over email and sessions.
func (s *Service) ConfirmEmailChange(ctx context.Context, actor public.SessionActor, proof public.EmailChangeProof) (public.RotatedSession, error) {
	if s.emailChanges == nil || s.sessionRepo == nil || s.settings.OTPPepper.IsEmpty() || !s.mailer.Configured() {
		return public.RotatedSession{}, shared.NotConfigured("email change")
	}
	var (
		out      public.RotatedSession
		deferred []notif.CriticalMessage
		denied   bool
	)
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		deferred = nil
		denied = false
		row, lockErr := s.emailChanges.LockEmailChange(txCtx, tx, user.ID, proof.RequestID)
		if shared.HasCode(lockErr, public.CodeEmailChangeInvalid) {
			return domain.EmailChangeInvalid()
		}
		if lockErr != nil {
			return lockErr
		}
		now := s.clock.Now()
		changeAgg := domain.RehydrateEmailChange(row)
		if confirmErr := changeAgg.CanConfirm(user.EmailNormalized, now); confirmErr != nil {
			return confirmErr
		}
		oldOK := !row.RequiresOldEmailConfirmation || crypto.ConstantTimeEqual(row.OldCodeHMAC, s.emailChangeHMAC(row.RequestID, emailChangeSideOld, row.OldEmail, proof.OldCode))
		newOK := crypto.ConstantTimeEqual(row.NewCodeHMAC, s.emailChangeHMAC(row.RequestID, emailChangeSideNew, row.NewEmail, proof.NewCode))
		if completeErr := changeAgg.Complete(user.EmailNormalized, oldOK, newOK, now); completeErr != nil {
			denied = true
			return s.emailChanges.IncrementEmailChangeAttempts(txCtx, tx, row.RequestID)
		}
		var cutErr error
		out, cutErr = s.cutOverEmailChange(txCtx, tx, user, session, changeAgg.Record, now, &deferred)
		return cutErr
	})
	if err != nil {
		return public.RotatedSession{}, err
	}
	if denied {
		return public.RotatedSession{}, domain.EmailChangeInvalid()
	}
	if flushErr := s.mailer.FlushDeferred(ctx, deferred); flushErr != nil {
		return public.RotatedSession{}, flushErr
	}
	return out, nil
}

func (s *Service) cutOverEmailChange(
	ctx context.Context,
	tx db.GlobalTx,
	user public.User,
	session public.Session,
	change domain.EmailChangeRecord,
	now time.Time,
	deferred *[]notif.CriticalMessage,
) (public.RotatedSession, error) {
	if err := s.emailChanges.CompleteEmailChange(ctx, tx, change, now); err != nil {
		return public.RotatedSession{}, err
	}
	if _, err := s.sessionRepo.RevokeOtherSessions(ctx, tx, user.ID, session.ID, now); err != nil {
		return public.RotatedSession{}, err
	}
	token, err := crypto.RandomBase62(public.SessionTokenLength)
	if err != nil {
		return public.RotatedSession{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate session token")
	}
	digest := crypto.SHA256Sum(token)
	if _, err := s.sessionRepo.RotateSessionDigest(ctx, tx, session.ID, digest[:]); err != nil {
		return public.RotatedSession{}, err
	}
	maskedNew := domain.MaskEmail(change.NewEmail)
	// Deliver the email-changed security alert directly to the superseded old mailbox because
	// CompleteEmailChange has already overwritten iam_users.email with change.NewEmail.
	oldAlert := notif.CriticalMessage{
		DedupKey:  emailChangeDedupPrefix + change.RequestID.String() + ":" + emailChangeSideChanged,
		ToEmail:   user.Email,
		Locale:    s.locale.Normalize(user.Locale),
		ExpiresAt: now.Add(emailChangeAlertTTL),
		Payload: notif.SecurityAlertPayload{
			AlertKind:      notif.SecurityAlertEmailChanged,
			NewEmailMasked: maskedNew,
			OccurredAtUTC:  now.UTC().Format(time.RFC3339),
		},
	}
	if err := s.mailer.EnqueueInTx(ctx, tx, oldAlert, deferred); err != nil {
		return public.RotatedSession{}, err
	}
	if err := s.security.EmitInboxFactorAlert(ctx, tx, user, shared.AuditUserEmailChanged, shared.AuditTargetEmailChange, change.RequestID,
		public.SecurityAlertEmailChanged, "", maskedNew, now); err != nil {
		return public.RotatedSession{}, err
	}
	return public.RotatedSession{Token: token, ExpiresAt: session.ExpiresAt}, nil
}

// AbortPendingEmailChange cancels the authenticated customer's own pending email change requests
// without requiring the emailed cancel token and without revoking any active sessions.
func (s *Service) AbortPendingEmailChange(ctx context.Context, actor public.SessionActor) error {
	if s.emailChanges == nil {
		return shared.NotConfigured("email change")
	}
	return s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, _ public.Session) error {
		abortedIDs, err := s.emailChanges.AbortPendingEmailChanges(txCtx, tx, user.ID)
		if err != nil {
			return err
		}
		now := s.clock.Now()
		for _, id := range abortedIDs {
			if err := s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
				ID: uuid.NewV7(), OccurredAt: now, ActorType: shared.SecurityActorCustomer,
				ActorID: new(user.ID.UUID()), Action: shared.AuditUserEmailChangeAborted,
				TargetType: shared.AuditTargetEmailChange, TargetID: id.String(),
				Outcome: shared.SecurityOutcomeSuccess,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// CancelEmailChange redeems the old mailbox's short-lived emergency cancel capability under IP rate limiting (P1-12).
func (s *Service) CancelEmailChange(ctx context.Context, token, clientIP string) error {
	if err := s.rates.AllowBucket(ctx, rateLimitEmailChangeCancel, domain.RateIPKey(clientIP), s.rates.PublicIPLimit()); err != nil {
		return err
	}
	if !public.IsEmailChangeCancelTokenShape(token) {
		return domain.Invalid("invalid email change cancel token")
	}
	if s.emailChanges == nil || s.users == nil {
		return shared.NotConfigured("email change")
	}
	digest := crypto.SHA256Sum(token)
	return s.sessions.WithinFactors(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		id, user, findErr := s.emailChanges.FindEmailChangeByCancelDigest(txCtx, tx, digest[:])
		if shared.HasCode(findErr, public.CodeEmailChangeInvalid) {
			return nil
		}
		if findErr != nil {
			return findErr
		}
		if _, lockErr := s.users.LockCustomer(txCtx, tx, user); lockErr != nil {
			return lockErr
		}
		row, err := s.emailChanges.LockEmailChange(txCtx, tx, user, id)
		if shared.HasCode(err, public.CodeEmailChangeInvalid) {
			return nil
		}
		if err != nil {
			return err
		}
		now := s.clock.Now()
		changeAgg := domain.RehydrateEmailChange(row)
		canceled, err := changeAgg.Cancel(now)
		if err != nil || !canceled {
			return err
		}
		if _, err := s.emailChanges.CancelEmailChange(txCtx, tx, row, now); err != nil {
			return err
		}
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID: uuid.NewV7(), OccurredAt: now, ActorType: shared.SecurityActorAnonymous,
			Action: shared.AuditUserEmailChangeCanceled, TargetType: shared.AuditTargetUser,
			TargetID: user.UUID().String(), Outcome: shared.SecurityOutcomeSuccess,
		})
	})
}

func (s *Service) emailChangeHMAC(id uuid.UUID, side, email, code string) []byte {
	return crypto.HMACSHA256([]byte(s.settings.OTPPepper.ExposeSecret()), id.String()+"\x00"+side+"\x00"+email+"\x00"+code)
}
