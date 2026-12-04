package notifications

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	notifjobs "github.com/felinics/memoh/v2/domains/notifications/internal/jobs"
	"github.com/felinics/memoh/v2/domains/notifications/internal/metrics"
	"github.com/felinics/memoh/v2/domains/notifications/internal/provider"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/email"
	notifevents "github.com/felinics/memoh/v2/domains/notifications/internal/service/events"
	"github.com/felinics/memoh/v2/domains/notifications/internal/service/inbox"
	"github.com/felinics/memoh/v2/domains/notifications/internal/store"
	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/domains/notifications/internal/transport"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/authctx"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	subUserErasure      = "notifications.user_erasure"
	subUserCreated      = "notifications.user_created"
	subWaitlistApproved = "notifications.waitlist_approved"
	subSecurityAlert    = "notifications.security_alert"

	staffRoleOPS        = "OPS"
	staffRoleSuperAdmin = "SUPERADMIN"
)

var (
	_ app.PublicMounter             = (*Module)(nil)
	_ app.AdminMounter              = (*Module)(nil)
	_ app.WorkerRegistrar           = (*Module)(nil)
	_ app.EventRegistrar            = (*Module)(nil)
	_ app.MetricRunner              = (*Module)(nil)
	_ app.Closer                    = (*Module)(nil)
	_ app.RolePermissionContributor = (*Module)(nil)
)

// Dependencies supplies runtime database handles, cross-domain readers, telemetry, and SPI extensions
// for notifications Module construction. Passing nil handles is safe for offline wiring tests.
type Dependencies struct {
	// Pool provides primary global/actor-scoped database access and advisory-lock leader election.
	Pool *db.Pool
	// AdminReader provides isolated read-only database access (role_admin_ro) for staff queries.
	AdminReader db.GlobalReader
	// AdminWriter provides isolated staff-plane write transactions (role_admin_rw) for announcements, suppressions, and delivery feedback.
	AdminWriter db.Transactor
	// SystemReader provides least-privilege system read access (role_system_ro) for background state gauges.
	SystemReader db.SystemReadRunner
	// Events optionally supplies a domain event publisher.
	Events events.Publisher
	// Jobs supplies the River job enqueuer used by critical and default email dispatchers.
	Jobs jobs.Enqueuer
	// StaffAuditor enforces fail-closed staff auditing on admin notification operations.
	StaffAuditor authctx.AdminAuditor
	// Limiter enforces rate limits on public RFC 8058 one-click unsubscribe requests.
	Limiter redis.RateLimiter
	// LocaleMatcher resolves BCP-47 locales for template rendering and site announcements.
	LocaleMatcher *i18n.Matcher
	// MeterProvider optionally overrides the OpenTelemetry MeterProvider used for notifications metrics.
	MeterProvider metric.MeterProvider
	// TracerProvider optionally overrides the OpenTelemetry TracerProvider used for notifications spans.
	TracerProvider trace.TracerProvider
	// Logger optionally supplies a structured logger for notifications workers and metrics.
	Logger *slog.Logger
	// Now optionally overrides the UTC clock for deterministic tests.
	Now func() time.Time
	// Users resolves customer user email/locale by ID for zero-PII event handlers and suppression clearing.
	Users iampub.DirectoryReader
	// Teams verifies team membership for team-scoped preference reads and mutations.
	Teams iampub.TeamReader
	// Waitlist resolves applicant email/locale by entry ID for zero-PII waitlist approval events.
	Waitlist iampub.WaitlistReader
	// Extension plugs custom email drivers, template packs, programmatic templates, categories, and auditors.
	Extension notifspi.Extension
}

// Module wires notifications persistence, SPI registries, orthogonal services, workers, metrics, and transport.
type Module struct {
	cfg      Config
	metrics  *metrics.Recorder
	renderer *templates.Renderer
	email    *email.Service
	inbox    *inbox.Service
	events   *notifevents.Service
	admin    *admin.Service
	handler  *transport.Handler
	now      func() time.Time
}

// New constructs the notifications Module from cfg and standardized cross-domain Dependencies.
func New(cfg Config, deps Dependencies) *Module {
	cfg = normalizeModuleConfig(cfg)
	localeMatcher := deps.LocaleMatcher
	if localeMatcher == nil {
		localeMatcher = i18n.DefaultMatcher()
	}

	categories, err := domain.NewCategoryRegistry(deps.Extension.ExtraCategories...)
	if err != nil {
		panic(fmt.Sprintf("notifications: build category registry: %v", err))
	}
	emailProv, renderer := buildSPIEngines(cfg, deps)
	globalTx, globalExec, globalRead, actorRead := splitPoolHandles(deps.Pool)
	st := store.New()

	metricsRec := metrics.New(metrics.Options{
		MeterProvider: deps.MeterProvider,
		Logger:        deps.Logger,
		LeaderPool:    deps.Pool,
		SystemReader:  deps.SystemReader,
		GlobalReader:  firstNonNilReader(deps.AdminReader, globalRead),
		StateReader:   st,
	})

	emailSvc, inboxSvc, eventsSvc, adminSvc := buildDomainServices(
		cfg, deps, localeMatcher, categories, emailProv, renderer, st, metricsRec, globalTx, globalExec, globalRead, actorRead,
	)

	return &Module{
		cfg:      cfg,
		metrics:  metricsRec,
		renderer: renderer,
		email:    emailSvc,
		inbox:    inboxSvc,
		events:   eventsSvc,
		admin:    adminSvc,
		handler:  transport.NewHandler(inboxSvc, adminSvc, emailSvc, localeMatcher),
		now:      deps.Now,
	}
}

// WithStaffAuditor wires a fail-closed staff audit enforcer onto the notifications Module.
func (m *Module) WithStaffAuditor(auditor authctx.AdminAuditor) *Module {
	if m != nil && m.admin != nil {
		m.admin.SetStaffAuditor(auditor)
	}
	return m
}

// CriticalDispatcher returns the narrow db.Tx-free CriticalDispatcher contract for peer domains.
func (m *Module) CriticalDispatcher() public.CriticalDispatcher {
	return m.email
}

// DefaultDispatcher returns the narrow db.Tx-free DefaultDispatcher contract for non-critical email notifications.
func (m *Module) DefaultDispatcher() public.DefaultDispatcher {
	return m.email
}

// InAppWriter returns the narrow personal inbox writer contract for peer consumers.
func (m *Module) InAppWriter() public.InAppWriter {
	return m.inbox
}

// DeliveryFeedbackRecorder returns the provider-neutral asynchronous delivery feedback recorder contract.
func (m *Module) DeliveryFeedbackRecorder() notifspi.DeliveryFeedbackRecorder {
	return m.email
}

// TemplateRegistry returns the open-set TemplateRegistry containing all built-in and extension templates.
func (m *Module) TemplateRegistry() *notifspi.TemplateRegistry {
	if m == nil || m.renderer == nil {
		return nil
	}
	return m.renderer.Registry()
}

// RegisteredTemplateIDs returns the sorted identifiers of all registered email and inbox templates.
func (m *Module) RegisteredTemplateIDs() []string {
	reg := m.TemplateRegistry()
	if reg == nil {
		return nil
	}
	specs := reg.List("")
	ids := make([]string, len(specs))
	for i, spec := range specs {
		ids[i] = spec.ID
	}
	return ids
}

// Catalog returns the merged i18n message catalog backing the module's template renderer.
func (m *Module) Catalog() *i18n.Catalog {
	if m == nil || m.renderer == nil {
		return nil
	}
	return m.renderer.Catalog()
}

// RenderEmailPreview renders any registered email template through the live renderer using the module's
// configured brand, merged i18n catalog, frontend base URL, and optional unsubscribe URL.
func (m *Module) RenderEmailPreview(locale, templateID string, payload any, unsubscribeURL string) (notifspi.RenderedTemplate, error) {
	if m == nil || m.renderer == nil {
		return notifspi.RenderedTemplate{}, errors.New("notifications: template renderer is not initialized")
	}
	return m.renderer.RenderEmailPreview(locale, templateID, payload, m.cfg.FrontendBaseURL, unsubscribeURL)
}

// RenderInboxPreview renders any registered personal inbox template through the live renderer.
func (m *Module) RenderInboxPreview(locale string, payload public.InboxPayload) (string, notifspi.RenderedTemplate, error) {
	if m == nil || m.renderer == nil {
		return "", notifspi.RenderedTemplate{}, errors.New("notifications: template renderer is not initialized")
	}
	return m.renderer.RenderInboxPreview(locale, payload)
}

// RegisterPublic mounts customer/public memoh.notifications.v1.NotificationService and RFC 8058 one-click unsubscribe onto reg and router.
func (m *Module) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterPublic(reg, router)
}

// RegisterAdmin mounts staff memoh.notifications.admin.v1.NotificationService onto reg and router.
func (m *Module) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	m.handler.RegisterAdmin(reg, router)
}

// RegisterWorkers registers notifications_critical, notifications_default, and maintenance periodic cleanup onto reg.
func (m *Module) RegisterWorkers(reg *jobs.Registry) {
	notifjobs.Register(reg, m.email, notifjobs.Options{
		CriticalMaxWorkers:    m.cfg.CriticalMaxWorkers,
		DefaultMaxWorkers:     m.cfg.DefaultMaxWorkers,
		CriticalWorkerTimeout: m.cfg.CriticalWorkerTimeout,
		DefaultWorkerTimeout:  m.cfg.DefaultWorkerTimeout,
		CleanupInterval:       m.cfg.CleanupInterval,
		CleanupTimeout:        m.cfg.CleanupTimeout,
		CleanupBatchLimit:     m.cfg.CleanupBatchLimit,
		CleanupMaxBatches:     m.cfg.CleanupMaxBatches,
		Now:                   m.now,
	})
}

// RegisterEventSubscribers registers all notifications CloudEvents consumers onto reg.
func (m *Module) RegisterEventSubscribers(reg *events.SubscriberRegistry) {
	if reg == nil {
		return
	}
	reg.Register(events.Subscriber{
		Name:           subUserErasure,
		EventTypes:     []string{iampub.EventUserDeletedV1},
		HandleGlobalTx: m.events.HandleUserDeletedTx,
	})
	reg.Register(events.Subscriber{
		Name:         subUserCreated,
		EventTypes:   []string{iampub.EventUserCreatedV1},
		HandleEffect: m.events.HandleUserCreated,
	})
	reg.Register(events.Subscriber{
		Name:         subWaitlistApproved,
		EventTypes:   []string{iampub.EventWaitlistApprovedV1},
		HandleEffect: m.events.HandleWaitlistApproved,
	})
	reg.Register(events.Subscriber{
		Name:         subSecurityAlert,
		EventTypes:   []string{iampub.EventSecurityAlertV1},
		HandleEffect: m.events.HandleSecurityAlert,
	})
}

// RolePermissions contributes notifications staff write permissions to the platform RBAC matrix.
func (m *Module) RolePermissions() app.RolePermissionSet {
	return app.RolePermissionSet{
		StaffRoles: map[string][]authctx.Permission{
			staffRoleOPS:        {public.PermStaffWrite},
			staffRoleSuperAdmin: {public.PermStaffWrite},
		},
	}
}

// RunMetrics starts advisory-lock leader-elected background sampling for notifications suppression and banner gauges.
func (m *Module) RunMetrics(ctx context.Context) error {
	if m == nil || m.metrics == nil {
		return nil
	}
	return m.metrics.RunMetrics(ctx)
}

// SampleMetricsOnce performs a single synchronous snapshot sample for notifications state gauges.
func (m *Module) SampleMetricsOnce(ctx context.Context) error {
	if m == nil || m.metrics == nil {
		return nil
	}
	return m.metrics.SampleMetricsOnce(ctx)
}

// Close unregisters observable OpenTelemetry metric callbacks cleanly and idempotently.
func (m *Module) Close() error {
	if m == nil || m.metrics == nil {
		return nil
	}
	return m.metrics.Close()
}

func normalizeModuleConfig(cfg Config) Config {
	if strings.TrimSpace(cfg.Provider) == "" {
		cfg = DefaultConfig()
	}
	if strings.TrimSpace(cfg.AppName) == "" {
		cfg.AppName = defaultBrandAppName
	}
	return cfg
}

func buildSPIEngines(cfg Config, deps Dependencies) (notifspi.EmailProvider, *templates.Renderer) {
	emailProv, err := buildEmailProvider(cfg, deps)
	if err != nil {
		panic(fmt.Sprintf("notifications: build email provider: %v", err))
	}
	renderer, err := templates.NewRenderer(templates.Options{
		OverrideDir:       cfg.TemplatesOverrideDir,
		LocaleOverrideDir: cfg.LocaleOverrideDir,
		Brand:             cfg.EffectiveBrand(deps.Extension.Brand),
		FrontendBaseURL:   cfg.FrontendBaseURL,
		Matcher:           deps.LocaleMatcher,
		TemplatePacks:     deps.Extension.TemplatePacks,
		ExtraTemplates:    deps.Extension.Templates,
	})
	if err != nil {
		panic(fmt.Sprintf("notifications: compile templates: %v", err))
	}
	return emailProv, renderer
}

func buildEmailProvider(cfg Config, deps Dependencies) (notifspi.EmailProvider, error) {
	if deps.Extension.EmailProvider != nil {
		return deps.Extension.EmailProvider, nil
	}
	reg := notifspi.NewEmailProviderRegistry()
	for driver, factory := range deps.Extension.EmailProviderFactories {
		if err := reg.Register(driver, factory); err != nil {
			return nil, fmt.Errorf("register custom email driver %q: %w", driver, err)
		}
	}
	if !reg.Has(ProviderSMTP) {
		smtpFactory := provider.NewSMTPFactory(provider.SMTPOptions{
			Host:           cfg.SMTP.Host,
			Port:           cfg.SMTP.Port,
			Username:       cfg.SMTP.Username,
			Password:       cfg.SMTP.Password.ExposeSecret(),
			TLSPolicy:      cfg.SMTP.TLSPolicy,
			AllowTLS12:     cfg.SMTP.AllowTLS12,
			Timeout:        cfg.SMTP.Timeout,
			TracerProvider: deps.TracerProvider,
		})
		if err := reg.Register(ProviderSMTP, smtpFactory); err != nil {
			return nil, fmt.Errorf("register builtin smtp driver: %w", err)
		}
	}
	return reg.Build(context.Background(), cfg.Provider, cfg.ProviderConfig)
}

func splitPoolHandles(pool *db.Pool) (db.GlobalTransactor, db.GlobalExec, db.GlobalReader, db.ActorReadRunner) {
	if pool == nil {
		return nil, nil, nil, nil
	}
	return pool, pool, pool, pool
}

func buildDomainServices(
	cfg Config,
	deps Dependencies,
	localeMatcher *i18n.Matcher,
	categories *notifspi.CategoryRegistry,
	emailProv notifspi.EmailProvider,
	renderer *templates.Renderer,
	st *store.Store,
	metricsRec *metrics.Recorder,
	globalTx db.GlobalTransactor,
	globalExec db.GlobalExec,
	globalRead db.GlobalReader,
	actorRead db.ActorReadRunner,
) (*email.Service, *inbox.Service, *notifevents.Service, *admin.Service) {
	pepper := []byte(cfg.SuppressionPepper.ExposeSecret())
	emailSvc := buildEmailService(cfg, deps, localeMatcher, categories, emailProv, renderer, st, metricsRec, globalTx, globalExec, globalRead, actorRead, pepper)
	inboxSvc := buildInboxService(cfg, deps, localeMatcher, categories, renderer, st, metricsRec, globalTx, globalRead, actorRead, pepper)
	eventsSvc := notifevents.New(notifevents.Options{
		SecurityAlertTTL: cfg.SecurityAlertTTL,
	}, notifevents.Dependencies{
		GlobalTx:      globalTx,
		Store:         st,
		Email:         emailSvc,
		Inbox:         inboxSvc,
		Users:         deps.Users,
		Waitlist:      deps.Waitlist,
		LocaleMatcher: localeMatcher,
		Now:           deps.Now,
	})
	adminSvc := buildAdminService(cfg, deps, localeMatcher, st, emailSvc, metricsRec, inboxSvc, globalTx, globalRead, pepper)
	return emailSvc, inboxSvc, eventsSvc, adminSvc
}

func buildEmailService(
	cfg Config,
	deps Dependencies,
	localeMatcher *i18n.Matcher,
	categories *notifspi.CategoryRegistry,
	emailProv notifspi.EmailProvider,
	renderer *templates.Renderer,
	st *store.Store,
	metricsRec *metrics.Recorder,
	globalTx db.GlobalTransactor,
	globalExec db.GlobalExec,
	globalRead db.GlobalReader,
	actorRead db.ActorReadRunner,
	pepper []byte,
) *email.Service {
	return email.New(email.Options{
		StreamSenders:                maps.Clone(cfg.StreamSenders),
		PublicBaseURL:                cfg.PublicBaseURL,
		FrontendBaseURL:              cfg.FrontendBaseURL,
		SuppressionPepper:            pepper,
		UnsubscribeSecret:            []byte(cfg.UnsubscribeSecret.ExposeSecret()),
		UnsubscribeTokenTTL:          cfg.UnsubscribeTokenTTL,
		DedupLeaseTTL:                cfg.DedupLeaseTTL,
		DedupRetention:               cfg.DedupRetention,
		DeliveryRetention:            cfg.DeliveryRetention,
		HardBounceProbeEligibility:   cfg.HardBounceProbeEligibility,
		HardBounceProbeInterval:      cfg.HardBounceProbeInterval,
		UnsubscribeRateLimitPerIP:    cfg.UnsubscribeRateLimitPerIP,
		UnsubscribeRateLimitPerToken: cfg.UnsubscribeRateLimitPerToken,
		ProviderName:                 strings.ToLower(strings.TrimSpace(cfg.Provider)),
	}, email.Dependencies{
		AdminWriter:       deps.AdminWriter,
		GlobalTx:          globalTx,
		ActorRead:         actorRead,
		GlobalExec:        globalExec,
		GlobalRead:        globalRead,
		Store:             st,
		Enqueuer:          deps.Jobs,
		Provider:          emailProv,
		Templates:         renderer,
		Categories:        categories,
		Metrics:           metricsRec,
		Limiter:           deps.Limiter,
		LocaleMatcher:     localeMatcher,
		JobPayloadKeyring: buildJobPayloadKeyring(cfg),
		Logger:            deps.Logger,
		Now:               deps.Now,
	})
}

func buildJobPayloadKeyring(cfg Config) *kcrypto.Keyring {
	secret := cfg.JobPayloadEncryptionKey.ExposeSecret()
	if strings.TrimSpace(secret) == "" {
		secret = cfg.SuppressionPepper.ExposeSecret()
	}
	if strings.TrimSpace(secret) == "" {
		return nil
	}
	kid := strings.TrimSpace(cfg.JobPayloadEncryptionKeyID)
	if kid == "" {
		kid = defaultJobPayloadEncryptionKeyID
	}
	var prev map[string]string
	if len(cfg.PreviousJobPayloadEncryptionKeys) > 0 {
		prev = make(map[string]string, len(cfg.PreviousJobPayloadEncryptionKeys))
		for prevKID, prevSecret := range cfg.PreviousJobPayloadEncryptionKeys {
			prev[strings.TrimSpace(prevKID)] = prevSecret.ExposeSecret()
		}
	}
	kr, err := kcrypto.NewKeyringFromSecret(kid, secret, prev)
	if err != nil {
		panic(fmt.Sprintf("notifications: build job payload keyring: %v", err))
	}
	return kr
}

func buildInboxService(
	cfg Config,
	deps Dependencies,
	localeMatcher *i18n.Matcher,
	categories *notifspi.CategoryRegistry,
	renderer *templates.Renderer,
	st *store.Store,
	metricsRec *metrics.Recorder,
	globalTx db.GlobalTransactor,
	globalRead db.GlobalReader,
	actorRead db.ActorReadRunner,
	pepper []byte,
) *inbox.Service {
	return inbox.New(inbox.Options{
		DefaultPageSize:        cfg.DefaultPageSize,
		MaxPageSize:            cfg.MaxPageSize,
		AnnouncementCacheTTL:   cfg.AnnouncementCacheTTL,
		MaxActiveAnnouncements: cfg.MaxActiveAnnouncements,
		SuppressionPepper:      pepper,
	}, inbox.Dependencies{
		GlobalTx:      globalTx,
		ActorRead:     actorRead,
		GlobalRead:    globalRead,
		AdminRead:     deps.AdminReader,
		Store:         st,
		Templates:     renderer,
		Categories:    categories,
		Metrics:       metricsRec,
		LocaleMatcher: localeMatcher,
		Users:         deps.Users,
		Teams:         deps.Teams,
		Now:           deps.Now,
	})
}

func buildAdminService(
	cfg Config,
	deps Dependencies,
	localeMatcher *i18n.Matcher,
	st *store.Store,
	dispatcher public.DefaultDispatcher,
	metricsRec *metrics.Recorder,
	bannerInvalidator admin.BannerInvalidator,
	globalTx db.GlobalTransactor,
	globalRead db.GlobalReader,
	pepper []byte,
) *admin.Service {
	auditor := deps.StaffAuditor
	if auditor == nil {
		auditor = deps.Extension.StaffAuditor
	}
	return admin.New(admin.Options{
		DefaultPageSize:   cfg.DefaultPageSize,
		MaxPageSize:       cfg.MaxPageSize,
		SuppressionPepper: pepper,
	}, admin.Dependencies{
		AdminRead:         deps.AdminReader,
		AdminWrite:        deps.AdminWriter,
		GlobalRead:        globalRead,
		GlobalTx:          globalTx,
		Store:             st,
		Dispatcher:        dispatcher,
		Users:             deps.Users,
		StaffAuditor:      auditor,
		Metrics:           metricsRec,
		BannerInvalidator: bannerInvalidator,
		LocaleMatcher:     localeMatcher,
		Now:               deps.Now,
	})
}

func firstNonNilReader(readers ...db.GlobalReader) db.GlobalReader {
	for _, r := range readers {
		if r != nil {
			return r
		}
	}
	return nil
}
