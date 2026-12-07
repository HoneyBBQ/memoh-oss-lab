package bootstrap

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/domains/notifications"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/domains/site"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/storage"
)

// DomainEventsQueue aliases the canonical River queue consuming transactional CloudEvents delivery jobs.
const DomainEventsQueue = events.DefaultQueue

// IAMPort exposes read-only cross-domain IAM lookup contracts safe for overlay modules constructed before IAM finishes wiring.
type IAMPort interface {
	iampub.TeamReader
	iampub.DirectoryReader
	iampub.WaitlistReader
	// TeamActiveChecker returns a same-transaction read-only SPI guard verifying team active status post lifecycle lock.
	TeamActiveChecker() iamspi.TeamActiveChecker
}

// InfraDeps carries optional live runtime handles injected explicitly by cmd/ entrypoints.
// Passing a zero-value InfraDeps constructs routers, ConnectRPC registrars, and worker registries safely offline.
type InfraDeps struct {
	Pool           *db.Pool
	AdminROPool    *db.Pool
	AdminRWPool    *db.Pool
	WorkerPool     *db.Pool
	SystemReader   db.SystemReadRunner
	Redis          *redis.Client
	Limiter        redis.RateLimiter
	Storage        *storage.Client
	Enqueuer       jobs.Enqueuer
	Flags          flags.Evaluator
	FlagRegistry   *flags.Registry
	Logger         *slog.Logger
	ReadyChecks    []httpkit.ReadinessCheck
	Env            string
	Worker         *jobs.WorkerConfig
	I18N           *i18n.Config
	IAM            *iam.Config
	Notifications  *notifications.Config
	MeterProvider  metric.MeterProvider
	TracerProvider trace.TracerProvider
	Now            func() time.Time
}

// CoreRuntime exposes constructed OSS core modules and infrastructure ports to overlay extensions.
type CoreRuntime struct {
	Pool           *db.Pool
	AdminReader    db.GlobalReader
	AdminWriter    db.Transactor
	SystemReader   db.SystemReadRunner
	WorkerPool     *db.Pool
	Events         events.Publisher
	Jobs           jobs.Enqueuer
	Flags          flags.Evaluator
	FlagRegistry   *flags.Registry
	FlagStore      *flags.Store
	Redis          *redis.Client
	Limiter        redis.RateLimiter
	Storage        *storage.Client
	LocaleMatcher  *i18n.Matcher
	IAM            IAMPort
	Notifications  *notifications.Module
	MeterProvider  metric.MeterProvider
	TracerProvider trace.TracerProvider
	Logger         *slog.Logger
	Now            func() time.Time
	IsDev          bool
}

// Extension allows an optional host module to inject IAM and Notifications SPI extensions,
// kernel/app.Container-managed domain modules, site configuration overrides, and optional low-level hooks
// without build tags or reverse module imports.
//
// Note: Notifications driver factories, template packs, templates, and categories must be supplied on
// the initial Extension passed to AssembleWithExtension so the notifications module is ready before
// BuildOverlay runs. StaffAuditor returned by BuildOverlay is automatically propagated to both IAM and Notifications.
type Extension struct {
	BuildOverlay             func(rt CoreRuntime) Extension
	IAM                      iamspi.Extension
	Notifications            notifspi.Extension
	Modules                  []any
	SiteEdition              string
	ConfigureSite            func(*site.Config)
	RegisterFlags            func(*flags.Registry) error
	RegisterEventSubscribers func(reg *events.SubscriberRegistry)
	ExtraPublicMount         func(*rpckit.ServiceRegistrar, *httpkit.Router)
	ExtraAdminMount          func(*rpckit.ServiceRegistrar, *httpkit.Router)
	ExtraInternalMount       func(*rpckit.ServiceRegistrar, *httpkit.Router)
	ExtraWorkers             func(workers *jobs.Registry)
}

// Assembly holds the explicitly wired app.Container, HTTP routers, ConnectRPC service registrars,
// worker/event registries, feature flags, and core OSS domain modules.
type Assembly struct {
	Container         *app.Container
	PublicRouter      *httpkit.Router
	AdminRouter       *httpkit.Router
	InternalRouter    *httpkit.Router
	PublicRegistrar   *rpckit.ServiceRegistrar
	AdminRegistrar    *rpckit.ServiceRegistrar
	InternalRegistrar *rpckit.ServiceRegistrar
	Workers           *jobs.Registry
	EventSubscribers  *events.SubscriberRegistry
	Publisher         events.Publisher
	FlagRegistry      *flags.Registry
	FlagStore         *flags.Store
	LocaleMatcher     *i18n.Matcher
	Site              *site.Module
	IAM               *iam.Module
	Notifications     *notifications.Module
	meterProvider     metric.MeterProvider
	tracerProvider    trace.TracerProvider
}

// WorkerAssembly holds the unified River worker registry and the underlying module container
// so worker entrypoints can release container-owned resources cleanly on shutdown.
type WorkerAssembly struct {
	Registry  *jobs.Registry
	container *app.Container
}

// Assemble constructs all OSS core domain modules, app.Container, ConnectRPC registrars, HTTP routers,
// health probes, and River worker registry, enforcing GitOps staff_auth startup validation.
func Assemble(cfg APIConfig, deps InfraDeps) (*Assembly, error) {
	return AssembleWithExtension(cfg, deps, Extension{})
}

// AssembleWithExtension constructs the OSS core assembly, applies overlay hooks from ext via app.Container,
// mounts all planes, and validates iam.staff_auth.custom_roles against every mounted staff:* permission.
func AssembleWithExtension(cfg APIConfig, deps InfraDeps, ext Extension) (*Assembly, error) {
	publicRouter, adminRouter, internalRouter := newAssemblyRouters(deps.ReadyChecks)
	publicReg, adminReg, internalReg, err := newAssemblyRegistrars(cfg.InternalRPC.SharedSecret, deps.MeterProvider, deps.TracerProvider)
	if err != nil {
		return nil, err
	}

	core, resolvedExt, err := assembleCore(coreConfigs{
		notifications: cfg.Notifications,
		iam:           cfg.IAM,
		i18n:          cfg.I18N,
		env:           cfg.Env,
	}, deps, ext, false)
	if err != nil {
		return nil, err
	}

	siteMod := buildSiteModule(cfg, core.iam, core.localeMatcher, core.flags, core.container, resolvedExt, deps.MeterProvider)
	core.container.Add(siteMod)

	core.container.MountPublic(publicReg, publicRouter)
	core.container.MountAdmin(adminReg, adminRouter)
	core.container.MountInternal(internalReg, internalRouter)
	mountExtraRoutes(resolvedExt, publicReg, publicRouter, adminReg, adminRouter, internalReg, internalRouter)

	knownStaffPerms := collectKnownStaffPermissions(adminReg, core.container, resolvedExt.IAM.PermissionContributors)
	if valErr := core.iam.ValidateStaffAuthConfig(knownStaffPerms); valErr != nil {
		_ = core.container.Close()
		return nil, valErr
	}

	return &Assembly{
		Container:         core.container,
		PublicRouter:      publicRouter,
		AdminRouter:       adminRouter,
		InternalRouter:    internalRouter,
		PublicRegistrar:   publicReg,
		AdminRegistrar:    adminReg,
		InternalRegistrar: internalReg,
		Workers:           core.workers,
		EventSubscribers:  core.subscribers,
		Publisher:         core.publisher,
		FlagRegistry:      core.flagRegistry,
		FlagStore:         core.flagStore,
		LocaleMatcher:     core.localeMatcher,
		Site:              siteMod,
		IAM:               core.iam,
		Notifications:     core.notifications,
		meterProvider:     deps.MeterProvider,
		tracerProvider:    deps.TracerProvider,
	}, nil
}

// AssembleWorkers builds the unified River worker registry and closable module container for worker entrypoints
// without instantiating HTTP routers or requiring API-only configuration sections.
func AssembleWorkers(deps InfraDeps) (*WorkerAssembly, error) {
	return AssembleWorkersWithExtension(deps, Extension{})
}

// AssembleWorkersWithExtension builds the unified River worker registry and closable module container,
// applying optional overlay hooks.
func AssembleWorkersWithExtension(deps InfraDeps, ext Extension) (*WorkerAssembly, error) {
	notifCfg := notifications.DefaultConfig()
	if deps.Notifications != nil {
		notifCfg = *deps.Notifications
	}
	var i18nCfg i18n.Config
	if deps.I18N != nil {
		i18nCfg = *deps.I18N
	}
	iamCfg := iam.DefaultConfig()
	if deps.IAM != nil {
		iamCfg = *deps.IAM
	}
	core, _, err := assembleCore(coreConfigs{
		notifications: notifCfg,
		iam:           iamCfg,
		i18n:          i18nCfg,
		env:           deps.Env,
	}, deps, ext, true)
	if err != nil {
		return nil, err
	}
	return &WorkerAssembly{
		Registry:  core.workers,
		container: core.container,
	}, nil
}

// BuildSiteConfig derives the standalone OSS site.Config from cfg (never exposing private backend SentryDSN).
func BuildSiteConfig(cfg APIConfig) site.Config {
	matcher := BuildLocaleMatcher(cfg.I18N)
	methods := []string{"email_otp"}
	if cfg.IAM.WebAuthn.RPID != "" || cfg.IAM.WebAuthn.RPDisplayName != "" || len(cfg.IAM.WebAuthn.RPOrigins) > 0 {
		methods = append(methods, "passkey")
	}
	if cfg.IAM.OAuth.Apple.Enabled {
		methods = append(methods, "oauth_apple")
	}
	if cfg.IAM.OAuth.GitHub.Enabled {
		methods = append(methods, "oauth_github")
	}
	if cfg.IAM.OAuth.Google.Enabled {
		methods = append(methods, "oauth_google")
	}
	return site.Config{
		Edition:          site.DefaultEdition,
		CellID:           cfg.CellID,
		DefaultLocale:    matcher.DefaultLocale(),
		SupportedLocales: matcher.SupportedLocales(),
		WaitlistEnabled:  cfg.IAM.AdmissionMode == iampub.AdmissionWaitlist,
		AuthMethods:      methods,
		ErrorTracking:    resolveSiteErrorTracking(cfg),
	}
}

// RunMetrics runs all registered MetricRunners in the assembly container concurrently until ctx is canceled.
func (a *Assembly) RunMetrics(ctx context.Context) error {
	if a == nil || a.Container == nil {
		return nil
	}
	return a.Container.RunMetrics(ctx)
}

// RunBackground runs all registered BackgroundRunners in the assembly container concurrently until ctx is canceled.
func (a *Assembly) RunBackground(ctx context.Context) error {
	if a == nil || a.Container == nil {
		return nil
	}
	return a.Container.RunBackground(ctx)
}

// Close releases all assembly-owned resources in LIFO order through the module container.
func (a *Assembly) Close() error {
	if a == nil || a.Container == nil {
		return nil
	}
	return a.Container.Close()
}

// Close releases all worker assembly-owned resources in LIFO order through the module container.
func (w *WorkerAssembly) Close() error {
	if w == nil || w.container == nil {
		return nil
	}
	return w.container.Close()
}
