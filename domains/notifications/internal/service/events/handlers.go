package events

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	kernelevents "github.com/felinics/memoh/v2/kernel/events"
)

const (
	defaultLoginActionPath    = "/login"
	waitlistApprovedDedupPref = "iam.waitlist.approved:"
	waitlistApprovedCooldown  = 15 * time.Minute
	securityAlertDedupPrefix  = "iam.security.alert:"
)

// HandleUserDeletedTx sets actor RLS scope and idempotently erases personal inbox items and preferences on iam.user.deleted.v1.
func (s *Service) HandleUserDeletedTx(ctx context.Context, tx db.GlobalTx, evt kernelevents.StoredEvent) error {
	var payload iampub.UserDeletedV1
	if len(evt.Payload) > 0 {
		if err := json.Unmarshal(evt.Payload, &payload); err != nil {
			return apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid iam.user.deleted.v1 payload")
		}
	}
	userID := resolveUserID(payload.UserID, evt.Subject)
	if userID == uuid.Nil() {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_deleted event missing user_id")
	}
	if s.store == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	if err := s.store.SetActorID(ctx, tx, userID); err != nil {
		return err
	}
	return s.store.EraseUserNotifications(ctx, tx, userID)
}

// HandleUserCreated resolves the verified user via DirectoryReader outside any DB tx (avoiding nested WithinSystemRead)
// and idempotently clears any stale UNSUBSCRIBE suppression (preserving HARD_BOUNCE/SPAM_COMPLAINT).
func (s *Service) HandleUserCreated(ctx context.Context, evt kernelevents.StoredEvent) error {
	var payload iampub.UserCreatedV1
	if len(evt.Payload) > 0 {
		if err := json.Unmarshal(evt.Payload, &payload); err != nil {
			return apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid iam.user.created.v1 payload")
		}
	}
	userID := resolveUserID(payload.UserID, evt.Subject)
	if userID == uuid.Nil() || s.users == nil || s.email == nil {
		return nil
	}
	user, err := s.users.GetUserByIDGlobal(ctx, iampub.UserIDFromUUID(userID))
	if err != nil {
		if isNotFoundError(err) {
			return nil
		}
		return err
	}
	return s.withGlobalTx(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.email.ClearUnsubscribeSuppressionTx(txCtx, tx, resolveUserEmail(user))
	})
}

// HandleWaitlistApproved resolves the waitlist applicant via WaitlistReader outside any DB tx (zero PII in events)
// and enqueues the deduplicated waitlist approval email inside a short notifications transaction.
func (s *Service) HandleWaitlistApproved(ctx context.Context, evt kernelevents.StoredEvent) error {
	var payload iampub.WaitlistApprovedV1
	if err := json.Unmarshal(evt.Payload, &payload); err != nil {
		return apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid iam.waitlist.approved.v1 payload")
	}
	if payload.EntryID == uuid.Nil() {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "waitlist_approved event missing entry_id")
	}
	if s.waitlist == nil || s.email == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "waitlist reader or email service is not configured")
	}

	entry, err := s.waitlist.GetWaitlistEntryByIDGlobal(ctx, payload.EntryID)
	if err != nil {
		if isNotFoundError(err) {
			return nil
		}
		return err
	}
	normEmail := domain.NormalizeEmail(entry.EmailNormalized)
	if normEmail == "" {
		return nil
	}

	approvedAt := payload.ApprovedAt
	if approvedAt.IsZero() {
		approvedAt = evt.OccurredAt
	}
	actionPath := strings.TrimSpace(payload.ActionPath)
	if actionPath == "" {
		actionPath = defaultLoginActionPath
	}
	locale := s.resolvePreferredLocale(payload.Locale, entry.Locale)
	msg := public.DefaultEmailMessage{
		DedupKey:    waitlistApprovedDedupPref + payload.EntryID.String() + ":" + approvedAt.UTC().Format(time.RFC3339Nano),
		ToEmail:     normEmail,
		Category:    public.CategoryOperational,
		Locale:      locale,
		CooldownKey: waitlistApprovedDedupPref + crypto.SHA256Hex(normEmail),
		CooldownTTL: waitlistApprovedCooldown,
		Payload:     public.WaitlistApprovedPayload{ActionPath: actionPath},
	}
	return s.withGlobalTx(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.email.EnqueueDefaultInGlobalTx(txCtx, tx, msg)
	})
}

// HandleSecurityAlert resolves recipient email via DirectoryReader outside any DB tx (zero PII in events),
// then atomically dispatches critical email and/or idempotent localized personal inbox security alerts.
func (s *Service) HandleSecurityAlert(ctx context.Context, evt kernelevents.StoredEvent) error {
	var payload iampub.SecurityAlertV1
	if err := json.Unmarshal(evt.Payload, &payload); err != nil {
		return apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid iam.security.alert.v1 payload")
	}
	if payload.UserID == uuid.Nil() {
		return nil
	}

	user, found, err := s.lookupAlertRecipient(ctx, payload.UserID)
	if err != nil {
		return err
	}

	occurredAt := resolveAlertTimestamp(payload.OccurredAt, evt.OccurredAt, s.now)
	alertID := resolveAlertID(payload.AlertID, evt.ID)
	loc := s.resolvePreferredLocale(payload.Locale, user.Locale)
	kind := public.SecurityAlertKind(payload.AlertKind)
	occurredUTC := occurredAt.UTC().Format(time.RFC3339)
	dedupKey := securityAlertDedupPrefix + alertID.String()
	emailAddr := ""
	if !payload.InboxOnly && found && s.email != nil {
		emailAddr = domain.NormalizeEmail(resolveUserEmail(user))
	}
	writeInbox := !payload.EmailOnly && s.inbox != nil
	if emailAddr == "" && !writeInbox {
		return nil
	}
	return s.withGlobalTx(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.persistSecurityAlertTx(txCtx, tx, emailAddr, writeInbox, dedupKey, loc, kind, occurredUTC, payload)
	})
}

func (s *Service) persistSecurityAlertTx(
	ctx context.Context,
	tx db.GlobalTx,
	emailAddr string,
	writeInbox bool,
	dedupKey, loc string,
	kind public.SecurityAlertKind,
	occurredUTC string,
	payload iampub.SecurityAlertV1,
) error {
	if emailAddr != "" {
		if err := s.enqueueSecurityAlertEmail(ctx, tx, dedupKey, emailAddr, loc, kind, occurredUTC, payload); err != nil {
			return err
		}
	}
	if !writeInbox {
		return nil
	}
	if s.store == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	if err := s.store.SetActorID(ctx, tx, payload.UserID); err != nil {
		return err
	}
	_, err := s.inbox.CreateTemplatedInboxItemInTx(ctx, tx, public.CreateTemplatedInboxItemInput{
		RecipientUserID: payload.UserID,
		Category:        public.CategorySecurity,
		Severity:        public.SeverityWarning,
		Locale:          loc,
		Mandatory:       true,
		DedupKey:        dedupKey,
		Payload: public.SecurityAlertInboxPayload{
			AlertKind:      kind,
			Provider:       payload.Provider,
			NewEmailMasked: payload.NewEmailMasked,
			OccurredAtUTC:  occurredUTC,
		},
	})
	return err
}

func (s *Service) withGlobalTx(ctx context.Context, fn func(context.Context, db.GlobalTx) error) error {
	if s.globalTx == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification transaction runner is not configured")
	}
	return s.globalTx.WithinGlobalTx(ctx, nil, fn)
}

func (s *Service) lookupAlertRecipient(ctx context.Context, userID uuid.UUID) (iampub.User, bool, error) {
	if s.users == nil {
		return iampub.User{}, false, nil
	}
	user, err := s.users.GetUserByIDGlobal(ctx, iampub.UserIDFromUUID(userID))
	if err != nil {
		if isNotFoundError(err) {
			return iampub.User{}, false, nil
		}
		return iampub.User{}, false, err
	}
	return user, true, nil
}

func (s *Service) enqueueSecurityAlertEmail(
	ctx context.Context,
	tx db.GlobalTx,
	dedupKey, toEmail, locale string,
	kind public.SecurityAlertKind,
	occurredUTC string,
	payload iampub.SecurityAlertV1,
) error {
	return s.email.EnqueueCriticalInGlobalTx(ctx, tx, public.CriticalMessage{
		DedupKey:  dedupKey,
		ToEmail:   toEmail,
		Locale:    locale,
		ExpiresAt: s.now().Add(s.opts.SecurityAlertTTL),
		Payload: public.SecurityAlertPayload{
			AlertKind:      kind,
			Provider:       payload.Provider,
			NewEmailMasked: payload.NewEmailMasked,
			OccurredAtUTC:  occurredUTC,
			CancelURL:      crypto.NewBearer(payload.CancelURL),
		},
	})
}

func (s *Service) resolvePreferredLocale(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return s.localeMatcher.Normalize(primary)
	}
	return s.localeMatcher.Normalize(fallback)
}

func resolveUserID(payloadID uuid.UUID, subject string) uuid.UUID {
	if payloadID != uuid.Nil() {
		return payloadID
	}
	if strings.TrimSpace(subject) != "" {
		if parsed, err := iampub.ParseUserUUID(subject); err == nil {
			return parsed
		}
	}
	return uuid.Nil()
}

func resolveUserEmail(user iampub.User) string {
	if strings.TrimSpace(user.EmailNormalized) != "" {
		return user.EmailNormalized
	}
	return user.Email
}

func resolveAlertTimestamp(payloadAt, evtAt time.Time, nowFn func() time.Time) time.Time {
	if !payloadAt.IsZero() {
		return payloadAt
	}
	if !evtAt.IsZero() {
		return evtAt
	}
	return nowFn()
}

func resolveAlertID(payloadID, evtID uuid.UUID) uuid.UUID {
	if payloadID != uuid.Nil() {
		return payloadID
	}
	if evtID != uuid.Nil() {
		return evtID
	}
	return uuid.NewV7()
}

func isNotFoundError(err error) bool {
	ae, ok := errors.AsType[*apperr.Error](err)
	return ok && ae.Kind == apperr.KindNotFound
}
