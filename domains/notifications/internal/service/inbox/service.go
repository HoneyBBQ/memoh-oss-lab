// Package inbox implements personal notification inbox delivery/queries, open-channel user preferences,
// and site-wide localized announcement banner retrieval with configurable caching.
package inbox

import (
	"context"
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

const defaultMaxActiveAnnouncements int32 = 10

// Options configures pagination, banner caching, and suppression pepper for inbox and preferences operations.
// Note: AnnouncementCacheTTL == 0 explicitly disables banner caching.
type Options struct {
	DefaultPageSize        int32
	MaxPageSize            int32
	AnnouncementCacheTTL   time.Duration
	MaxActiveAnnouncements int32
	SuppressionPepper      []byte
}

// Dependencies holds the narrow ports required by the inbox service.
type Dependencies struct {
	GlobalTx      db.GlobalTransactor
	ActorRead     db.ActorReadRunner
	GlobalRead    db.GlobalReader
	AdminRead     db.GlobalReader
	Store         ports.InboxStore
	Templates     ports.TemplateEngine
	Categories    *notifspi.CategoryRegistry
	Metrics       ports.MetricsRecorder
	LocaleMatcher *i18n.Matcher
	Users         iampub.DirectoryReader
	Teams         iampub.TeamReader
	Now           func() time.Time
}

// Service owns personal inbox items, open-channel notification preferences, and active banner reads.
type Service struct {
	opts          Options
	globalTx      db.GlobalTransactor
	actorRead     db.ActorReadRunner
	globalRead    db.GlobalReader
	adminRead     db.GlobalReader
	store         ports.InboxStore
	templates     ports.TemplateEngine
	categories    *notifspi.CategoryRegistry
	metrics       ports.MetricsRecorder
	localeMatcher *i18n.Matcher
	users         iampub.DirectoryReader
	teams         iampub.TeamReader
	now           func() time.Time

	bannerMu      sync.RWMutex
	cachedBanners []public.Announcement
	bannerExp     time.Time
}

// New constructs an inbox Service preserving explicit AnnouncementCacheTTL == 0 as cache-disabled.
func New(opts Options, deps Dependencies) *Service {
	if opts.DefaultPageSize <= 0 {
		opts.DefaultPageSize = pagination.DefaultLimit
	}
	if opts.MaxPageSize <= 0 {
		opts.MaxPageSize = pagination.MaxLimit
	}
	if opts.MaxActiveAnnouncements <= 0 {
		opts.MaxActiveAnnouncements = defaultMaxActiveAnnouncements
	}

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
		globalRead:    deps.GlobalRead,
		adminRead:     deps.AdminRead,
		store:         deps.Store,
		templates:     deps.Templates,
		categories:    categories,
		metrics:       metricsRec,
		localeMatcher: matcher,
		users:         deps.Users,
		teams:         deps.Teams,
		now:           nowFn,
	}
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
