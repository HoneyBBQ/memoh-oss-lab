package email

import (
	"context"
	"encoding/json/v2"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

const (
	criticalEmailPriority  = 1
	mandatoryEmailPriority = 1
	standardEmailPriority  = 2
)

// PrepareCritical validates msg and builds a transactional jobs.BatchItem targeting notifications_critical.
func (s *Service) PrepareCritical(_ context.Context, msg public.CriticalMessage) (jobs.BatchItem, error) {
	args, err := s.buildCriticalJobArgs(msg)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	return jobs.BatchItem{
		Args: args,
		Opts: &jobs.InsertOpts{
			Queue:       public.CriticalQueue,
			Priority:    criticalEmailPriority,
			MaxAttempts: ports.CriticalEmailMaxAttempts,
		},
	}, nil
}

// EnqueueCritical validates msg and atomically enqueues a high-priority job onto notifications_critical.
func (s *Service) EnqueueCritical(ctx context.Context, msg public.CriticalMessage) error {
	item, err := s.PrepareCritical(ctx, msg)
	if err != nil {
		return err
	}
	if s.globalTx == nil || s.enqueuer == nil {
		return apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "notification job enqueuer is not configured")
	}
	return s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.insertPreparedJobTx(txCtx, tx, item, "failed to enqueue critical notification")
	})
}

// EnqueueCriticalInGlobalTx enqueues a validated critical email job inside the caller's global transaction.
func (s *Service) EnqueueCriticalInGlobalTx(ctx context.Context, tx db.GlobalTx, msg public.CriticalMessage) error {
	item, err := s.PrepareCritical(ctx, msg)
	if err != nil {
		return err
	}
	return s.insertPreparedJobTx(ctx, tx, item, "failed to enqueue critical notification")
}

// PrepareDefault validates msg and builds a transactional jobs.BatchItem targeting notifications_default.
func (s *Service) PrepareDefault(_ context.Context, msg public.DefaultEmailMessage) (jobs.BatchItem, error) {
	args, err := s.buildDefaultJobArgs(msg)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	priority := standardEmailPriority
	if args.Mandatory {
		priority = mandatoryEmailPriority
	}
	return jobs.BatchItem{
		Args: args,
		Opts: &jobs.InsertOpts{
			Queue:       public.DefaultQueue,
			Priority:    priority,
			MaxAttempts: ports.DefaultEmailMaxAttempts,
		},
	}, nil
}

// EnqueueDefault validates msg and atomically enqueues a notification job onto notifications_default.
func (s *Service) EnqueueDefault(ctx context.Context, msg public.DefaultEmailMessage) error {
	item, err := s.PrepareDefault(ctx, msg)
	if err != nil {
		return err
	}
	if s.globalTx == nil || s.enqueuer == nil {
		return apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "notification job enqueuer is not configured")
	}
	return s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.insertPreparedJobTx(txCtx, tx, item, "failed to enqueue notification")
	})
}

// EnqueueDefaultBatch validates every message and atomically enqueues the batch onto notifications_default.
func (s *Service) EnqueueDefaultBatch(ctx context.Context, msgs []public.DefaultEmailMessage) error {
	if len(msgs) == 0 {
		return nil
	}
	items := make([]jobs.BatchItem, 0, len(msgs))
	for _, msg := range msgs {
		item, err := s.PrepareDefault(ctx, msg)
		if err != nil {
			return err
		}
		items = append(items, item)
	}
	if s.globalTx == nil || s.enqueuer == nil {
		return apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "notification job enqueuer is not configured")
	}
	return s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.EnqueuePreparedDefaultBatchTx(txCtx, tx, items)
	})
}

// EnqueuePreparedDefaultBatchTx inserts pre-validated default email jobs inside the caller's write transaction.
func (s *Service) EnqueuePreparedDefaultBatchTx(ctx context.Context, tx db.WriteTx, items []jobs.BatchItem) error {
	if len(items) == 0 {
		return nil
	}
	if s.enqueuer == nil {
		return apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "notification job enqueuer is not configured")
	}
	if err := s.enqueuer.InsertManyTx(ctx, tx, items); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeDeliveryFailed, "failed to enqueue notification batch")
	}
	return nil
}

// EnqueueDefaultInGlobalTx enqueues a validated default email job inside the caller's global transaction.
func (s *Service) EnqueueDefaultInGlobalTx(ctx context.Context, tx db.GlobalTx, msg public.DefaultEmailMessage) error {
	item, err := s.PrepareDefault(ctx, msg)
	if err != nil {
		return err
	}
	return s.insertPreparedJobTx(ctx, tx, item, "failed to enqueue notification")
}

func (s *Service) insertPreparedJobTx(ctx context.Context, tx db.WriteTx, item jobs.BatchItem, errMsg string) error {
	if s.enqueuer == nil {
		return apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "notification job enqueuer is not configured")
	}
	if err := s.enqueuer.InsertTx(ctx, tx, item.Args, item.Opts); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeDeliveryFailed, errMsg)
	}
	return nil
}

func (s *Service) buildCriticalJobArgs(msg public.CriticalMessage) (ports.CriticalEmailJobArgs, error) {
	dedupKey := strings.TrimSpace(msg.DedupKey)
	if dedupKey == "" {
		return ports.CriticalEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "critical notification dedup_key is required")
	}
	normEmail := domain.NormalizeEmail(msg.ToEmail)
	if normEmail == "" {
		return ports.CriticalEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "valid recipient email is required")
	}
	if msg.ExpiresAt.IsZero() {
		return ports.CriticalEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "critical notification expires_at is required")
	}
	if msg.Payload == nil || s.templates == nil {
		return ports.CriticalEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "critical notification payload is required")
	}
	if _, err := s.templates.RenderEmail(msg.Locale, msg.Payload.TemplateID(), msg.Payload, s.frontendBaseURL(), ""); err != nil {
		return ports.CriticalEmailJobArgs{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid critical notification template payload")
	}
	payloadBytes, err := json.Marshal(msg.Payload, json.WithMarshalers(kcrypto.RevealBearerMarshaler()))
	if err != nil {
		return ports.CriticalEmailJobArgs{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "failed to serialize critical notification payload")
	}
	templateID := msg.Payload.TemplateID()
	env, err := jobs.Seal(s.keyring, ports.SealedEmailPayload{
		ToEmail:     normEmail,
		PayloadJSON: payloadBytes,
	}, sealAAD(templateID, dedupKey))
	if err != nil {
		return ports.CriticalEmailJobArgs{}, apperr.Wrap(err, apperr.KindInternal, public.CodeDeliveryFailed, "failed to seal critical notification payload")
	}
	return ports.CriticalEmailJobArgs{
		DedupKey:   dedupKey,
		Locale:     s.localeMatcher.Normalize(msg.Locale),
		ExpiresAt:  msg.ExpiresAt.UTC(),
		TemplateID: templateID,
		Envelope:   env,
		EnqueuedAt: s.now(),
	}, nil
}

func (s *Service) buildDefaultJobArgs(msg public.DefaultEmailMessage) (ports.DefaultEmailJobArgs, error) {
	dedupKey := strings.TrimSpace(msg.DedupKey)
	if dedupKey == "" {
		return ports.DefaultEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "notification dedup_key is required")
	}
	normEmail := domain.NormalizeEmail(msg.ToEmail)
	if normEmail == "" {
		return ports.DefaultEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "valid recipient email is required")
	}
	spec, ok := s.categories.Lookup(msg.Category)
	if !ok {
		return ports.DefaultEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unsupported notification category")
	}
	if msg.Payload == nil || s.templates == nil {
		return ports.DefaultEmailJobArgs{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "notification payload is required")
	}
	if _, err := s.templates.RenderEmail(msg.Locale, msg.Payload.TemplateID(), msg.Payload, s.frontendBaseURL(), ""); err != nil {
		return ports.DefaultEmailJobArgs{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid notification template payload")
	}
	payloadBytes, err := json.Marshal(msg.Payload, json.WithMarshalers(kcrypto.RevealBearerMarshaler()))
	if err != nil {
		return ports.DefaultEmailJobArgs{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "failed to serialize notification payload")
	}
	templateID := msg.Payload.TemplateID()
	env, err := jobs.Seal(s.keyring, ports.SealedEmailPayload{
		ToEmail:     normEmail,
		PayloadJSON: payloadBytes,
	}, sealAAD(templateID, dedupKey))
	if err != nil {
		return ports.DefaultEmailJobArgs{}, apperr.Wrap(err, apperr.KindInternal, public.CodeDeliveryFailed, "failed to seal notification payload")
	}
	return ports.DefaultEmailJobArgs{
		DedupKey:           dedupKey,
		RecipientUserID:    msg.RecipientUserID,
		ScopeTeamID:        msg.ScopeTeamID,
		Locale:             s.localeMatcher.Normalize(msg.Locale),
		Category:           spec.Category,
		Mandatory:          msg.Mandatory || spec.Mandatory,
		CooldownKey:        strings.TrimSpace(msg.CooldownKey),
		CooldownTTLSeconds: max(int64(msg.CooldownTTL/time.Second), 0),
		TemplateID:         templateID,
		Envelope:           env,
		EnqueuedAt:         s.now(),
	}, nil
}

func sealAAD(templateID, dedupKey string) string {
	return strings.TrimSpace(templateID) + "\x00" + strings.TrimSpace(dedupKey)
}
