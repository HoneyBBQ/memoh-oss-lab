// Package email implements outbound critical and default email enqueueing, delivery execution,
// suppression/cooldown/preference policy enforcement, one-click unsubscribe handling, and state cleanup.
package email

import (
	"log/slog"
	"maps"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
)

const (
	defaultAuthFromEmail          = "auth@localhost"
	defaultTransactionalFromEmail = "noreply@localhost"
	defaultOperationalFromEmail   = "updates@localhost"

	defaultDedupLeaseTTL              = 2 * time.Minute
	defaultDedupRetention             = 7 * 24 * time.Hour
	defaultDeliveryRetention          = 90 * 24 * time.Hour
	defaultHardBounceProbeEligibility = 14 * 24 * time.Hour
	defaultHardBounceProbeInterval    = 24 * time.Hour
	defaultUnsubscribeTokenTTL        = 90 * 24 * time.Hour

	defaultUnsubRateLimitPerIP    = 30
	defaultUnsubRateLimitPerToken = 10
	defaultUnsubRateLimitWindow   = time.Minute

	rollbackTimeout = 5 * time.Second
)

// Options configures sender addresses, URLs, secrets, retention, and rate limits for email delivery.
type Options struct {
	StreamSenders                map[string]string
	PublicBaseURL                string
	FrontendBaseURL              string
	SuppressionPepper            []byte
	UnsubscribeSecret            []byte
	UnsubscribeTokenTTL          time.Duration
	DedupLeaseTTL                time.Duration
	DedupRetention               time.Duration
	DeliveryRetention            time.Duration
	HardBounceProbeEligibility   time.Duration
	HardBounceProbeInterval      time.Duration
	UnsubscribeRateLimitPerIP    int64
	UnsubscribeRateLimitPerToken int64
	UnsubscribeRateLimitWindow   time.Duration
	ProviderName                 string
}

// Dependencies holds the narrow ports required by the email service.
type Dependencies struct {
	AdminWriter       db.GlobalTransactor
	GlobalTx          db.GlobalTransactor
	ActorRead         db.ActorReadRunner
	GlobalExec        db.GlobalExec
	GlobalRead        db.GlobalReader
	Store             ports.EmailStore
	Enqueuer          jobs.Enqueuer
	Provider          notifspi.EmailProvider
	Templates         ports.TemplateEngine
	Categories        *notifspi.CategoryRegistry
	Metrics           ports.MetricsRecorder
	Limiter           redis.RateLimiter
	LocaleMatcher     *i18n.Matcher
	JobPayloadKeyring *kcrypto.Keyring
	Logger            *slog.Logger
	Now               func() time.Time
}

// Service owns outbound email validation, enqueueing, worker execution, unsubscribe handling, and cleanup.
type Service struct {
	opts          Options
	streamSenders map[string]string
	adminWriter   db.GlobalTransactor
	globalTx      db.GlobalTransactor
	actorRead     db.ActorReadRunner
	globalExec    db.GlobalExec
	globalRead    db.GlobalReader
	store         ports.EmailStore
	enqueuer      jobs.Enqueuer
	provider      notifspi.EmailProvider
	templates     ports.TemplateEngine
	categories    *notifspi.CategoryRegistry
	metrics       ports.MetricsRecorder
	limiter       redis.RateLimiter
	localeMatcher *i18n.Matcher
	keyring       *kcrypto.Keyring
	logger        *slog.Logger
	now           func() time.Time
}

// New constructs an email Service with deterministic defaults for omitted optional dependencies.
func New(opts Options, deps Dependencies) *Service {
	normalizedOpts := applyOptionDefaults(opts)

	categories := deps.Categories
	if categories == nil {
		categories = domain.MustDefaultCategoryRegistry()
	}
	metricsRec := deps.Metrics
	if metricsRec == nil {
		metricsRec = ports.NopMetricsRecorder{}
	}
	matcher := deps.LocaleMatcher
	if matcher == nil {
		matcher = i18n.DefaultMatcher()
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	actorRead := deps.ActorRead
	if actorRead == nil {
		actorRead, _ = deps.GlobalTx.(db.ActorReadRunner)
	}
	return &Service{
		opts:          normalizedOpts,
		streamSenders: buildStreamSenders(normalizedOpts.StreamSenders),
		adminWriter:   deps.AdminWriter,
		globalTx:      deps.GlobalTx,
		actorRead:     actorRead,
		globalExec:    deps.GlobalExec,
		globalRead:    deps.GlobalRead,
		store:         deps.Store,
		enqueuer:      deps.Enqueuer,
		provider:      deps.Provider,
		templates:     deps.Templates,
		categories:    categories,
		metrics:       metricsRec,
		limiter:       deps.Limiter,
		localeMatcher: matcher,
		keyring:       deps.JobPayloadKeyring,
		logger:        logger,
		now:           nowFn,
	}
}

// RecipientHMAC computes the irreversible zero-PII digest HMAC-SHA256(pepper, "email:" + normalizedEmail).
func (s *Service) RecipientHMAC(rawEmail string) []byte {
	return domain.RecipientHMAC(s.opts.SuppressionPepper, rawEmail)
}

// MintUnsubscribeToken creates an RFC 8058 HMAC-SHA256 one-click unsubscribe token for configurable categories.
func (s *Service) MintUnsubscribeToken(userID, scopeTeamID *uuid.UUID, category public.Category, rawEmail string) (string, error) {
	return domain.MintUnsubscribeToken(
		s.opts.UnsubscribeSecret,
		s.categories,
		s.opts.UnsubscribeTokenTTL,
		s.now(),
		userID,
		scopeTeamID,
		category,
		rawEmail,
	)
}

func (s *Service) streamSender(stream public.Stream) string {
	if addr := strings.TrimSpace(s.streamSenders[string(stream)]); addr != "" {
		return addr
	}
	if addr := strings.TrimSpace(s.streamSenders[string(public.StreamTransactional)]); addr != "" {
		return addr
	}
	return defaultTransactionalFromEmail
}

func (s *Service) providerLabel() string {
	if s.opts.ProviderName != "" {
		return s.opts.ProviderName
	}
	if s.provider != nil {
		return "custom"
	}
	return "unknown"
}

func (s *Service) frontendBaseURL() string {
	if base := strings.TrimRight(strings.TrimSpace(s.opts.FrontendBaseURL), "/"); base != "" {
		return base
	}
	return strings.TrimRight(strings.TrimSpace(s.opts.PublicBaseURL), "/")
}

func applyOptionDefaults(opts Options) Options {
	if opts.DedupLeaseTTL <= 0 {
		opts.DedupLeaseTTL = defaultDedupLeaseTTL
	}
	if opts.DedupRetention <= 0 {
		opts.DedupRetention = defaultDedupRetention
	}
	if opts.DeliveryRetention <= 0 {
		opts.DeliveryRetention = defaultDeliveryRetention
	}
	if opts.HardBounceProbeEligibility <= 0 {
		opts.HardBounceProbeEligibility = defaultHardBounceProbeEligibility
	}
	if opts.HardBounceProbeInterval <= 0 {
		opts.HardBounceProbeInterval = defaultHardBounceProbeInterval
	}
	if opts.UnsubscribeTokenTTL <= 0 {
		opts.UnsubscribeTokenTTL = defaultUnsubscribeTokenTTL
	}
	if opts.UnsubscribeRateLimitPerIP <= 0 {
		opts.UnsubscribeRateLimitPerIP = defaultUnsubRateLimitPerIP
	}
	if opts.UnsubscribeRateLimitPerToken <= 0 {
		opts.UnsubscribeRateLimitPerToken = defaultUnsubRateLimitPerToken
	}
	if opts.UnsubscribeRateLimitWindow <= 0 {
		opts.UnsubscribeRateLimitWindow = defaultUnsubRateLimitWindow
	}
	opts.ProviderName = strings.ToLower(strings.TrimSpace(opts.ProviderName))
	return opts
}

func buildStreamSenders(custom map[string]string) map[string]string {
	out := map[string]string{
		string(public.StreamCriticalAuth):      defaultAuthFromEmail,
		string(public.StreamTransactional):     defaultTransactionalFromEmail,
		string(public.StreamOperationalDigest): defaultOperationalFromEmail,
	}
	maps.Copy(out, custom)
	return out
}
