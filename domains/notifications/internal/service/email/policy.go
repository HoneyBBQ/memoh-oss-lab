package email

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

const (
	codeRateLimited        = "notifications.rate_limited"
	rateLimitBucketUnsubIP = "notif_unsub_ip:"
	rateLimitBucketUnsubTk = "notif_unsub_tok:"
	tokenDigestPrefixBytes = 16
)

// TryAcquireCooldown atomically claims cooldownKey for ttl, returning true for exactly one winner per window.
func (s *Service) TryAcquireCooldown(ctx context.Context, cooldownKey string, ttl time.Duration) (bool, error) {
	trimmed := strings.TrimSpace(cooldownKey)
	if trimmed == "" || ttl <= 0 {
		return false, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "cooldown_key and positive ttl are required")
	}
	if s.store == nil || s.globalExec == nil {
		return false, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	now := s.now()
	return s.store.AcquireCooldown(ctx, s.globalExec, trimmed, now.Add(ttl), now)
}

// RecordSuppression records a zero-PII email suppression reason (HARD_BOUNCE, SPAM_COMPLAINT, UNSUBSCRIBE).
func (s *Service) RecordSuppression(ctx context.Context, rawEmail string, reason public.SuppressionReason) error {
	var policy domain.SuppressionPolicy
	rec, err := policy.NewSuppressionRecord(rawEmail, reason, s.RecipientHMAC, s.now())
	if err != nil {
		return err
	}
	if s.store == nil || s.globalExec == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	if err := s.store.UpsertSuppression(ctx, s.globalExec, rec); err != nil {
		return err
	}
	s.metrics.RecordSuppression(ctx, ports.SuppressionActionCreated, string(reason))
	return nil
}

// ClearUnsubscribeSuppressionTx removes an UNSUBSCRIBE suppression row (preserving HARD_BOUNCE and SPAM_COMPLAINT)
// when an address registers/verifies or explicitly re-enables email delivery.
func (s *Service) ClearUnsubscribeSuppressionTx(ctx context.Context, exec db.GlobalExec, rawEmail string) error {
	norm := domain.NormalizeEmail(rawEmail)
	if norm == "" || s.store == nil || exec == nil {
		return nil
	}
	deleted, err := s.store.DeleteUnsubscribeSuppression(ctx, exec, s.RecipientHMAC(norm))
	if err != nil {
		return err
	}
	if deleted {
		s.metrics.RecordSuppression(ctx, ports.SuppressionActionDeleted, string(public.SuppressionUnsubscribe))
	}
	return nil
}

// CheckUnsubscribeRateLimit enforces per-IP and per-token-digest rate limits for RFC 8058 one-click unsubscribe requests.
func (s *Service) CheckUnsubscribeRateLimit(ctx context.Context, rawToken, clientIP string) error {
	if s.limiter == nil {
		return nil
	}
	if ip := strings.TrimSpace(clientIP); ip != "" {
		res, err := s.limiter.Allow(ctx, rateLimitBucketUnsubIP+ip, s.opts.UnsubscribeRateLimitPerIP, s.opts.UnsubscribeRateLimitWindow)
		if err != nil {
			return apperr.Wrap(err, apperr.KindDependency, codeRateLimited, "rate limiter unavailable")
		}
		if !res.Allowed {
			return apperr.New(apperr.KindRateLimited, codeRateLimited, "too many unsubscribe requests").WithRetryAfter(res.RetryAfter)
		}
	}
	if tok := strings.TrimSpace(rawToken); tok != "" {
		sum := sha256.Sum256([]byte(tok))
		tokKey := rateLimitBucketUnsubTk + hex.EncodeToString(sum[:tokenDigestPrefixBytes])
		res, err := s.limiter.Allow(ctx, tokKey, s.opts.UnsubscribeRateLimitPerToken, s.opts.UnsubscribeRateLimitWindow)
		if err != nil {
			return apperr.Wrap(err, apperr.KindDependency, codeRateLimited, "rate limiter unavailable")
		}
		if !res.Allowed {
			return apperr.New(apperr.KindRateLimited, codeRateLimited, "too many unsubscribe requests").WithRetryAfter(res.RetryAfter)
		}
	}
	return nil
}

// VerifyUnsubscribeToken cryptographically verifies an RFC 8058 HMAC-SHA256 unsubscribe token and returns its claims.
func (s *Service) VerifyUnsubscribeToken(rawToken string) (domain.UnsubscribeClaims, error) {
	return domain.VerifyUnsubscribeToken(s.opts.UnsubscribeSecret, s.categories, s.now(), rawToken)
}

// ApplyVerifiedUnsubscribe persists the opt-out for pre-verified RFC 8058 claims without re-verifying the token.
// Account holders only disable email in notif_preferences for (user_id, scope_team_id, category);
// non-account recipients are recorded in notif_suppressions.
func (s *Service) ApplyVerifiedUnsubscribe(ctx context.Context, claims domain.UnsubscribeClaims) error {
	if s.store == nil || s.globalTx == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}

	now := s.now()
	return s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		if claims.UserID != "" {
			return s.applyAccountUnsubscribeTx(txCtx, tx, claims, now)
		}
		if err := s.store.UpsertSuppression(txCtx, tx, public.SuppressionRecord{
			RecipientHMAC: s.RecipientHMAC(claims.Email),
			Reason:        public.SuppressionUnsubscribe,
			CreatedAt:     now,
		}); err != nil {
			return err
		}
		s.metrics.RecordSuppression(ctx, ports.SuppressionActionCreated, string(public.SuppressionUnsubscribe))
		return nil
	})
}

// HandleOneClickUnsubscribe enforces IP/token rate limits, verifies an RFC 8058 HMAC token, and persists opt-out.
// Account holders only disable email in notif_preferences for (user_id, scope_team_id, category);
// non-account recipients are recorded in notif_suppressions.
func (s *Service) HandleOneClickUnsubscribe(ctx context.Context, rawToken, clientIP string) error {
	if err := s.CheckUnsubscribeRateLimit(ctx, rawToken, clientIP); err != nil {
		return err
	}
	claims, err := s.VerifyUnsubscribeToken(rawToken)
	if err != nil {
		return err
	}
	return s.ApplyVerifiedUnsubscribe(ctx, claims)
}

func (s *Service) applyAccountUnsubscribeTx(ctx context.Context, tx db.GlobalTx, claims domain.UnsubscribeClaims, now time.Time) error {
	uid, parseErr := uuid.Parse(claims.UserID)
	if parseErr != nil || uid == uuid.Nil() {
		return apperr.New(apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "invalid unsubscribe token user")
	}
	return db.WithActorScope(ctx, tx, uid, func(aCtx context.Context) error {
		scopeTeamID := domain.ScopeTeamUUID(claims.ScopeTeamID)

		channels := map[string]bool{
			public.ChannelEmail: true,
			public.ChannelInApp: true,
		}
		if spec, ok := s.categories.Lookup(claims.Category); ok {
			channels = domain.DefaultChannelsForSpec(spec)
		}
		existing, found, prefErr := s.store.GetPreference(aCtx, tx, uid, scopeTeamID, claims.Category)
		if prefErr != nil {
			return prefErr
		}
		if found && len(existing.Channels) > 0 {
			maps.Copy(channels, existing.Channels)
		}
		channels[public.ChannelEmail] = false

		_, err := s.store.UpsertPreference(aCtx, tx, uid, scopeTeamID, claims.Category, channels, now)
		return err
	})
}
