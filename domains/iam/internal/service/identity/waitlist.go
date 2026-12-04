package identity

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
)

const rateLimitWaitlist = "waitlist"

// SubmitWaitlist records an admission request when registration mode is WAITLIST.
// Rejects submissions when admission mode is INVITE_ONLY or OPEN (P1-13) and emits zero-PII events (P1-09).
func (s *Service) SubmitWaitlist(ctx context.Context, in public.SubmitWaitlistInput, acceptLang string) error {
	email, err := domain.NormalizeIdentityEmail(in.Email)
	if err != nil {
		return err
	}
	if limitErr := s.rates.LimitPublicRequest(ctx, rateLimitWaitlist, in.ClientIP, email); limitErr != nil {
		return limitErr
	}
	switch shared.ResolveAdmissionMode(ctx, s.flags, s.settings.AdmissionMode) {
	case public.AdmissionInviteOnly:
		return domain.AdmissionDenied()
	case public.AdmissionOpen:
		return apperr.New(apperr.KindPrecondition, public.CodeAdmissionDenied, "waitlist is not active when registration is open")
	case public.AdmissionWaitlist:
	}
	if s.waitlist == nil {
		return shared.NotConfigured("waitlist repository")
	}
	locale := s.locale.ResolveForAnonymousRequest(ctx, in.Locale, acceptLang)
	now := s.clock.Now()
	entryAgg, _, err := domain.SubmitWaitlist(nil, uuid.NewV7(), email, in.DisplayName, in.UseCaseNote, locale, now)
	if err != nil {
		return err
	}
	return s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.submitWaitlistTx(txCtx, tx, email, entryAgg.Record, now)
	})
}

func (s *Service) submitWaitlistTx(txCtx context.Context, tx db.GlobalTx, email string, record public.WaitlistEntry, now time.Time) error {
	if err := s.waitlist.LockAdmissionEmail(txCtx, tx, email); err != nil {
		return err
	}
	known, _, err := s.sessions.FindUser(txCtx, tx, email)
	if err != nil || known {
		return err
	}
	existing, getErr := s.waitlist.GetWaitlistEntryByEmail(txCtx, tx, email)
	if getErr != nil && !shared.HasCode(getErr, public.CodeWaitlistNotFound) {
		return getErr
	}
	if getErr == nil && existing.Status == public.WaitlistApproved {
		return s.republishWaitlistApproved(txCtx, tx, existing, now)
	}
	_, err = s.waitlist.UpsertWaitlistEntry(txCtx, tx, record, now)
	return err
}

func (s *Service) republishWaitlistApproved(ctx context.Context, tx db.GlobalTx, existing public.WaitlistEntry, now time.Time) error {
	if s.globalEvents == nil {
		return nil
	}
	return s.globalEvents.PublishGlobalTx(ctx, tx, events.Envelope{
		ID: uuid.NewV7(), Source: public.EventSource, Type: public.EventWaitlistApprovedV1,
		Subject: existing.ID.String(), Time: now,
		Data: public.WaitlistApprovedV1{
			EntryID:    existing.ID,
			Locale:     s.locale.Normalize(existing.Locale),
			ActionPath: s.settings.LoginPathOrDefault(),
			ApprovedAt: now,
		},
	})
}

// GetWaitlistEntryByIDGlobal reads a single waitlist entry by ID on role_system_ro (or admin/global reader fallback)
// so downstream domains (Notifications) can hydrate recipient email from WaitlistApprovedV1.EntryID (P1-09).
func (s *Service) GetWaitlistEntryByIDGlobal(ctx context.Context, entryID uuid.UUID) (public.WaitlistEntry, error) {
	if entryID == uuid.Nil() {
		return public.WaitlistEntry{}, domain.Invalid("entry_id is required")
	}
	if s.waitlist == nil {
		return public.WaitlistEntry{}, shared.NotConfigured("waitlist repository")
	}
	if s.systemReader != nil {
		var out public.WaitlistEntry
		err := s.systemReader.WithinSystemRead(ctx, func(txCtx context.Context, r db.GlobalReader) error {
			var readErr error
			out, readErr = s.waitlist.GetWaitlistEntryByID(txCtx, r, entryID)
			return readErr
		})
		return out, err
	}
	if s.adminReader != nil {
		return s.waitlist.GetWaitlistEntryByID(ctx, s.adminReader, entryID)
	}
	var out public.WaitlistEntry
	err := s.readGlobal(ctx, func(txCtx context.Context, r db.GlobalReader) error {
		var readErr error
		out, readErr = s.waitlist.GetWaitlistEntryByID(txCtx, r, entryID)
		return readErr
	})
	return out, err
}
