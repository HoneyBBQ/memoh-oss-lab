// Package admin implements staff-plane notification management: site-wide announcement CRUD,
// paginated zero-PII delivery and suppression inspection, and suppression removal under fail-closed admin auditing.
package admin

import (
	"context"
	"sync"
	"time"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

const (
	auditTargetNotifAnnouncements = "notif_announcements"
	auditTargetNotifDeliveries    = "notif_deliveries"
	auditTargetNotifSuppressions  = "notif_suppressions"
	auditTargetWildcard           = "*"
	auditMetaLimit                = "limit"

	defaultSuppressionsPageSize int32 = 50
	maxSuppressionsPageSize     int32 = 200
)

// BannerInvalidator clears cached active site-wide banners after staff announcement mutations.
type BannerInvalidator interface {
	InvalidateBannerCache()
}

// Options configures pagination bounds and suppression hashing for staff operations.
type Options struct {
	DefaultPageSize   int32
	MaxPageSize       int32
	SuppressionPepper []byte
}

// Dependencies holds the narrow ports required by the admin service.
type Dependencies struct {
	AdminRead         db.GlobalReader
	AdminWrite        db.GlobalTransactor
	GlobalRead        db.GlobalReader
	GlobalTx          db.GlobalTransactor
	Store             ports.AdminStore
	Dispatcher        public.DefaultDispatcher
	Users             iampub.DirectoryReader
	StaffAuditor      authctx.AdminAuditor
	Metrics           ports.MetricsRecorder
	BannerInvalidator BannerInvalidator
	LocaleMatcher     *i18n.Matcher
	Now               func() time.Time
}

// Service owns staff-plane notification announcement management, operational notice dispatch, and zero-PII ops inspection.
type Service struct {
	opts              Options
	adminRead         db.GlobalReader
	adminWrite        db.GlobalTransactor
	globalRead        db.GlobalReader
	globalTx          db.GlobalTransactor
	store             ports.AdminStore
	dispatcher        public.DefaultDispatcher
	users             iampub.DirectoryReader
	metrics           ports.MetricsRecorder
	bannerInvalidator BannerInvalidator
	localeMatcher     *i18n.Matcher
	now               func() time.Time

	auditorMu sync.RWMutex
	auditor   authctx.AdminAuditor
}

// New constructs an admin Service with deterministic defaults.
func New(opts Options, deps Dependencies) *Service {
	if opts.DefaultPageSize <= 0 {
		opts.DefaultPageSize = pagination.DefaultLimit
	}
	if opts.MaxPageSize <= 0 {
		opts.MaxPageSize = pagination.MaxLimit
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
	auditor := deps.StaffAuditor
	if auditor == nil {
		auditor = authctx.NewDefaultAdminAuditor()
	}

	return &Service{
		opts:              opts,
		adminRead:         deps.AdminRead,
		adminWrite:        deps.AdminWrite,
		globalRead:        deps.GlobalRead,
		globalTx:          deps.GlobalTx,
		store:             deps.Store,
		dispatcher:        deps.Dispatcher,
		users:             deps.Users,
		metrics:           metricsRec,
		bannerInvalidator: deps.BannerInvalidator,
		localeMatcher:     matcher,
		now:               nowFn,
		auditor:           auditor,
	}
}

// SetStaffAuditor replaces the staff admin auditor used by staff-plane operations.
func (s *Service) SetStaffAuditor(auditor authctx.AdminAuditor) {
	if auditor == nil {
		return
	}
	s.auditorMu.Lock()
	s.auditor = auditor
	s.auditorMu.Unlock()
}

func (s *Service) currentAuditor() authctx.AdminAuditor {
	s.auditorMu.RLock()
	auditor := s.auditor
	s.auditorMu.RUnlock()
	return auditor
}

func (s *Service) runAudited(ctx context.Context, in authctx.AdminAuditInput, fn func(context.Context) error) error {
	auditor := s.currentAuditor()
	if auditor == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "staff auditor is not configured")
	}
	return auditor.WithAdminAuditScope(ctx, in, fn)
}

func (s *Service) runAuditedGlobalTx(
	ctx context.Context,
	in authctx.AdminAuditInput,
	fn func(context.Context, db.GlobalTx) error,
) error {
	auditor := s.currentAuditor()
	if auditor == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "staff auditor is not configured")
	}
	writer := s.writerHandle()
	if writer == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	return authctx.WithinAuditedGlobalTx(ctx, auditor, writer, in, fn)
}

func (s *Service) readerHandle() db.GlobalReader {
	if s.adminRead != nil {
		return s.adminRead
	}
	return s.globalRead
}

func (s *Service) writerHandle() db.GlobalTransactor {
	if s.adminWrite != nil {
		return s.adminWrite
	}
	return s.globalTx
}

func (s *Service) invalidateBanners() {
	if s.bannerInvalidator != nil {
		s.bannerInvalidator.InvalidateBannerCache()
	}
}
