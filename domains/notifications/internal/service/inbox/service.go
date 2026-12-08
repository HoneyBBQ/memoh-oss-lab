// Package inbox implements personal in-app notification inbox delivery/queries
// and 4NF per-channel user notification preferences.
package inbox

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

var (
	_ public.InAppWriter             = (*Service)(nil)
	_ public.PreferenceReader        = (*Service)(nil)
	_ public.ChannelPreferenceWriter = (*Service)(nil)
)

// Options configures pagination bounds for personal inbox operations.
type Options struct {
	DefaultPageSize int32
	MaxPageSize     int32
}

// Dependencies holds the narrow ports required by the personal inbox and 4NF preferences service.
type Dependencies struct {
	GlobalTx      db.GlobalTransactor
	ActorRead     db.ActorReadRunner
	Store         ports.InboxStore
	Templates     ports.InboxTemplateEngine
	Categories    *notifspi.CategoryRegistry
	Channels      *notifspi.ChannelRegistry
	Metrics       ports.MetricsRecorder
	LocaleMatcher *i18n.Matcher
	Users         iampub.DirectoryReader
	Teams         iampub.TeamReader
	Logger        *slog.Logger
	Now           func() time.Time
}

// Service owns personal inbox items and 4NF per-channel notification preferences.
type Service struct {
	opts          Options
	globalTx      db.GlobalTransactor
	actorRead     db.ActorReadRunner
	store         ports.InboxStore
	templates     ports.InboxTemplateEngine
	categories    *notifspi.CategoryRegistry
	channels      *notifspi.ChannelRegistry
	metrics       ports.MetricsRecorder
	localeMatcher *i18n.Matcher
	users         iampub.DirectoryReader
	teams         iampub.TeamReader
	logger        *slog.Logger
	now           func() time.Time

	hookMu     sync.RWMutex
	extraHooks map[public.Channel][]notifspi.PreferenceHook
}

// New constructs an inbox Service with fail-safe defaults.
func New(opts Options, deps Dependencies) *Service {
	if opts.DefaultPageSize <= 0 {
		opts.DefaultPageSize = pagination.DefaultLimit
	}
	if opts.MaxPageSize <= 0 {
		opts.MaxPageSize = pagination.MaxLimit
	}

	categories := deps.Categories
	if categories == nil {
		categories = domain.MustDefaultCategoryRegistry()
	}
	channels := deps.Channels
	if channels == nil {
		channels = domain.MustDefaultChannelRegistry()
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
		opts:          opts,
		globalTx:      deps.GlobalTx,
		actorRead:     actorRead,
		store:         deps.Store,
		templates:     deps.Templates,
		categories:    categories,
		channels:      channels,
		metrics:       metricsRec,
		localeMatcher: matcher,
		users:         deps.Users,
		teams:         deps.Teams,
		logger:        logger,
		now:           nowFn,
		extraHooks:    make(map[public.Channel][]notifspi.PreferenceHook),
	}
}

// RegisterPreferenceHook appends a post-commit PreferenceHook to a registered delivery channel.
func (s *Service) RegisterPreferenceHook(channel public.Channel, hook notifspi.PreferenceHook) error {
	if hook == nil {
		return apperr.FieldError(
			public.CodeInvalidInput,
			"preference hook must not be nil",
			"hook",
			apperr.ViolationRequired,
			"preference hook must not be nil",
		)
	}
	normCh := public.Channel(strings.ToLower(strings.TrimSpace(string(channel))))
	if normCh == "" {
		return apperr.FieldError(
			public.CodeInvalidInput,
			"unregistered preference channel",
			"channel",
			apperr.ViolationRequired,
			"channel is required",
		)
	}
	if !s.channels.Valid(normCh) {
		return apperr.FieldError(
			public.CodeInvalidInput,
			"unregistered preference channel",
			"channel",
			apperr.ViolationNotAllowed,
			"must be a registered preference channel",
		)
	}
	s.hookMu.Lock()
	s.extraHooks[normCh] = append(s.extraHooks[normCh], hook)
	s.hookMu.Unlock()
	return nil
}

func (s *Service) withActorTx(ctx context.Context, userID uuid.UUID, fn func(context.Context, db.GlobalTx) error) error {
	if s.store == nil || s.globalTx == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	return s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return db.WithActorScope(txCtx, tx, userID, func(aCtx context.Context) error {
			return fn(aCtx, tx)
		})
	})
}

func (s *Service) withActorRead(ctx context.Context, userID uuid.UUID, fn func(context.Context, db.GlobalReader) error) error {
	if s.store == nil || (s.actorRead == nil && s.globalTx == nil) {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	if s.actorRead != nil {
		return s.actorRead.WithinActorRead(ctx, userID, fn)
	}
	return s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return db.WithActorScope(txCtx, tx, userID, func(aCtx context.Context) error {
			return fn(aCtx, tx)
		})
	})
}

func (s *Service) dispatchPreferenceHooks(ctx context.Context, changes []notifspi.PreferenceChangeEvent) error {
	var errs []error
	for _, evt := range changes {
		hooks := s.hooksForChannel(evt.Channel)
		for _, hook := range hooks {
			if err := hook(ctx, evt); err != nil {
				s.metrics.RecordPreferenceHookError(ctx, evt.Channel)
				s.logger.ErrorContext(ctx, "notifications_preference_hook_failed",
					slog.String("user_id", evt.UserID.String()),
					slog.String("category", string(evt.Category)),
					slog.String("channel", string(evt.Channel)),
					slog.Bool("enabled", evt.Enabled),
					slog.Bool("reset_to_default", evt.ResetToDefault),
					slog.String("error", err.Error()),
				)
				if _, ok := errors.AsType[*apperr.Error](err); ok {
					errs = append(errs, err)
				} else {
					errs = append(errs, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "notification preference hook failed"))
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Service) hooksForChannel(channel public.Channel) []notifspi.PreferenceHook {
	var out []notifspi.PreferenceHook
	if chSpec, ok := s.channels.Lookup(channel); ok && chSpec.OnChanged != nil {
		out = append(out, chSpec.OnChanged)
	}
	s.hookMu.RLock()
	extra := slices.Clone(s.extraHooks[channel])
	s.hookMu.RUnlock()
	if len(extra) > 0 {
		out = append(out, extra...)
	}
	return out
}
