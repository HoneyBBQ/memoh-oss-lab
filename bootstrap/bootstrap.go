package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/domains/notifications"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/domains/site"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/storage"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// DomainEventsQueue aliases the canonical River queue consuming transactional CloudEvents delivery jobs.
const DomainEventsQueue = events.DefaultQueue

var (
	_ IAMPort                          = (*liveIAMPort)(nil)
	_ IAMPort                          = (*iam.Module)(nil)
	_ authctx.AdminAuditor             = (*liveStaffAuditor)(nil)
	_ authctx.TxAdminAuditor           = (*liveStaffAuditor)(nil)
	_ authctx.StaffAuditCommitObserver = (*liveStaffAuditor)(nil)
)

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
}

// WorkerAssembly holds the unified River worker registry and the underlying module container
// so worker entrypoints can release container-owned resources cleanly on shutdown.
type WorkerAssembly struct {
	Registry  *jobs.Registry
	container *app.Container
}

type coreConfigs struct {
	notifications notifications.Config
	iam           iam.Config
	i18n          i18n.Config
	env           string
}

type coreInfra struct {
	adminReader  db.GlobalReader
	adminWriter  db.Transactor
	systemReader db.SystemReadRunner
	limiter      redis.RateLimiter
}

type coreAssembly struct {
	container     *app.Container
	subscribers   *events.SubscriberRegistry
	publisher     events.Publisher
	flags         flags.Evaluator
	flagStore     *flags.Store
	flagRegistry  *flags.Registry
	localeMatcher *i18n.Matcher
	notifications *notifications.Module
	iam           *iam.Module
	workers       *jobs.Registry
}

type liveIAMPort struct {
	mod *iam.Module
}

type liveStaffAuditor struct {
	auditor authctx.AdminAuditor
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

// BuildOfflineRoutersAndWorkers constructs routers, ConnectRPC registrars, and worker registry with zero database or network I/O.
func BuildOfflineRoutersAndWorkers(cfg APIConfig) (*Assembly, error) {
	return Assemble(cfg, InfraDeps{})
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

func (r *liveIAMPort) GetTeamSummary(ctx context.Context, teamID iampub.TeamID) (iampub.TeamSummary, error) {
	if r.mod == nil {
		return iampub.TeamSummary{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetTeamSummary(ctx, teamID)
}

func (r *liveIAMPort) GetTeamByIDGlobal(ctx context.Context, teamID iampub.TeamID) (iampub.Team, error) {
	if r.mod == nil {
		return iampub.Team{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetTeamByIDGlobal(ctx, teamID)
}

func (r *liveIAMPort) ListTeamsByIDsGlobal(ctx context.Context, teamIDs []iampub.TeamID) (map[iampub.TeamID]iampub.Team, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListTeamsByIDsGlobal(ctx, teamIDs)
}

func (r *liveIAMPort) GetTeamPrimaryOwner(ctx context.Context, teamID iampub.TeamID) (iampub.UserID, error) {
	if r.mod == nil {
		return iampub.UserID{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetTeamPrimaryOwner(ctx, teamID)
}

func (r *liveIAMPort) ListOwnedActiveTeams(ctx context.Context, ownerUserID iampub.UserID) ([]iampub.Team, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListOwnedActiveTeams(ctx, ownerUserID)
}

func (r *liveIAMPort) GetUserByIDGlobal(ctx context.Context, userID iampub.UserID) (iampub.User, error) {
	if r.mod == nil {
		return iampub.User{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetUserByIDGlobal(ctx, userID)
}

func (r *liveIAMPort) ListUsersByIDsGlobal(ctx context.Context, userIDs []iampub.UserID) (map[iampub.UserID]iampub.User, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListUsersByIDsGlobal(ctx, userIDs)
}

func (r *liveIAMPort) GetStaffUserByIDGlobal(ctx context.Context, staffID uuid.UUID) (iampub.StaffUser, error) {
	if r.mod == nil {
		return iampub.StaffUser{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetStaffUserByIDGlobal(ctx, staffID)
}

func (r *liveIAMPort) ListStaffUsersByIDsGlobal(ctx context.Context, staffIDs []uuid.UUID) (map[uuid.UUID]iampub.StaffUser, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.ListStaffUsersByIDsGlobal(ctx, staffIDs)
}

func (r *liveIAMPort) SearchTeamsAdmin(ctx context.Context, query string, limit int32) ([]iampub.Team, error) {
	if r.mod == nil {
		return nil, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.SearchTeamsAdmin(ctx, query, limit)
}

func (r *liveIAMPort) GetWaitlistEntryByIDGlobal(ctx context.Context, entryID uuid.UUID) (iampub.WaitlistEntry, error) {
	if r.mod == nil {
		return iampub.WaitlistEntry{}, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.GetWaitlistEntryByIDGlobal(ctx, entryID)
}

func (r *liveIAMPort) TeamActiveChecker() iamspi.TeamActiveChecker {
	return r
}

func (r *liveIAMPort) IsTeamActiveTx(ctx context.Context, reader db.Reader, teamID iampub.TeamID) (bool, error) {
	if r.mod == nil {
		return false, errors.New("bootstrap: IAM port called before bootstrap completed")
	}
	return r.mod.TeamActiveChecker().IsTeamActiveTx(ctx, reader, teamID)
}

func (a *liveStaffAuditor) WithAdminAuditScope(ctx context.Context, in authctx.AdminAuditInput, fn func(context.Context) error) error {
	if a == nil || a.auditor == nil {
		return errors.New("bootstrap: staff auditor called before bootstrap completed")
	}
	return a.auditor.WithAdminAuditScope(ctx, in, fn)
}

func (a *liveStaffAuditor) RecordStaffAuditGlobalTx(ctx context.Context, tx db.GlobalTx, in authctx.AdminAuditInput) (authctx.AdminAuditReceipt, error) {
	if a == nil || a.auditor == nil {
		return authctx.AdminAuditReceipt{}, errors.New("bootstrap: staff auditor called before bootstrap completed")
	}
	if txAud, ok := a.auditor.(authctx.TxAdminAuditor); ok {
		return txAud.RecordStaffAuditGlobalTx(ctx, tx, in)
	}
	var receipt authctx.AdminAuditReceipt
	if err := a.auditor.WithAdminAuditScope(ctx, in, func(scopedCtx context.Context) error {
		receipt, _ = authctx.AdminAuditReceiptFromContext(scopedCtx)
		return nil
	}); err != nil {
		return authctx.AdminAuditReceipt{}, err
	}
	return receipt, nil
}

func (a *liveStaffAuditor) RecordStaffAuditFailureBestEffort(ctx context.Context, in authctx.AdminAuditInput, cause error) {
	if a == nil || a.auditor == nil {
		return
	}
	if txAud, ok := a.auditor.(authctx.TxAdminAuditor); ok {
		txAud.RecordStaffAuditFailureBestEffort(ctx, in, cause)
	}
}

func (a *liveStaffAuditor) RecordStaffAuditCommitted(ctx context.Context, receipt authctx.AdminAuditReceipt) {
	if a == nil || a.auditor == nil {
		return
	}
	if obs, ok := a.auditor.(authctx.StaffAuditCommitObserver); ok {
		obs.RecordStaffAuditCommitted(ctx, receipt)
	}
}

func newAssemblyRouters(readyChecks []httpkit.ReadinessCheck) (*httpkit.Router, *httpkit.Router, *httpkit.Router) {
	publicRouter := httpkit.NewRouter()
	adminRouter := httpkit.NewRouter()
	internalRouter := httpkit.NewRouter()
	publicRouter.RegisterProbes(readyChecks...)
	adminRouter.RegisterProbes(readyChecks...)
	internalRouter.RegisterProbes(readyChecks...)
	return publicRouter, adminRouter, internalRouter
}

func newAssemblyRegistrars(
	internalSecret config.Secret,
	mp metric.MeterProvider,
	tp trace.TracerProvider,
) (*rpckit.ServiceRegistrar, *rpckit.ServiceRegistrar, *rpckit.ServiceRegistrar, error) {
	pubOTel, err := rpckit.NewMetricsOnlyOTelInterceptor(metricsOTelOptions(mp)...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bootstrap: create public OTel interceptor: %w", err)
	}
	adminOTel, err := rpckit.NewMetricsOnlyOTelInterceptor(metricsOTelOptions(mp)...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bootstrap: create admin OTel interceptor: %w", err)
	}
	internalOTel, err := rpckit.NewOTelInterceptor(true, internalOTelOptions(mp, tp)...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bootstrap: create internal OTel interceptor: %w", err)
	}

	publicReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER, pubOTel, requireValidExplicitBearer())
	publicReg.Use(rpckit.NewAuthInterceptor(publicReg))

	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF, adminOTel, requireValidExplicitBearer())
	adminReg.Use(rpckit.NewAuthInterceptor(adminReg))

	internalReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL, internalOTel, rpckit.NewInternalServerInterceptor(internalSecret))
	internalReg.Use(rpckit.NewAuthInterceptor(internalReg))
	return publicReg, adminReg, internalReg, nil
}

func metricsOTelOptions(mp metric.MeterProvider) []otelconnect.Option {
	if mp == nil {
		return nil
	}
	return []otelconnect.Option{otelconnect.WithMeterProvider(mp)}
}

func internalOTelOptions(mp metric.MeterProvider, tp trace.TracerProvider) []otelconnect.Option {
	var opts []otelconnect.Option
	if mp != nil {
		opts = append(opts, otelconnect.WithMeterProvider(mp))
	}
	if tp != nil {
		opts = append(opts, otelconnect.WithTracerProvider(tp))
	}
	return opts
}

func assembleCore(cfgs coreConfigs, deps InfraDeps, ext Extension, disableStateMetrics bool) (coreAssembly, Extension, error) {
	infra := resolveCoreInfra(deps)
	eventSubscribers, publisher := initCoreEvents(deps)
	flagReg, flagStore, flagEval := initCoreFlags(deps)
	localeMatcher := BuildLocaleMatcher(cfgs.i18n)
	liveIAM := &liveIAMPort{}
	liveAuditor := &liveStaffAuditor{}

	notifMod := notifications.New(cfgs.notifications, notifications.Dependencies{
		Pool:                deps.Pool,
		AdminReader:         infra.adminReader,
		AdminWriter:         infra.adminWriter,
		SystemReader:        infra.systemReader,
		Events:              publisher,
		Jobs:                deps.Enqueuer,
		StaffAuditor:        liveAuditor,
		Limiter:             infra.limiter,
		LocaleMatcher:       localeMatcher,
		MeterProvider:       deps.MeterProvider,
		DisableStateMetrics: disableStateMetrics,
		TracerProvider:      deps.TracerProvider,
		Logger:              deps.Logger,
		Now:                 deps.Now,
		Users:               liveIAM,
		Teams:               liveIAM,
		Waitlist:            liveIAM,
		Extension:           ext.Notifications,
	})

	resolvedExt := resolveCoreExtension(ext, CoreRuntime{
		Pool: deps.Pool, AdminReader: infra.adminReader, AdminWriter: infra.adminWriter,
		SystemReader: infra.systemReader, WorkerPool: deps.WorkerPool, Events: publisher,
		Jobs: deps.Enqueuer, Flags: flagEval, FlagRegistry: flagReg, FlagStore: flagStore,
		Redis: deps.Redis, Limiter: infra.limiter, Storage: deps.Storage, LocaleMatcher: localeMatcher,
		IAM: liveIAM, Notifications: notifMod, MeterProvider: deps.MeterProvider,
		TracerProvider: deps.TracerProvider, Logger: deps.Logger, Now: deps.Now, IsDev: IsDevEnv(cfgs.env),
	})

	staffAuditor := resolveStaffAuditor(resolvedExt)
	liveAuditor.auditor = staffAuditor

	iamMod := buildIAMModule(cfgs.iam, deps, infra, publisher, flagEval, notifMod, staffAuditor, localeMatcher, resolvedExt, disableStateMetrics)
	liveIAM.mod = iamMod

	container := app.NewContainer(app.WithLogger(deps.Logger))
	container.Add(notifMod, iamMod)
	container.Add(resolvedExt.Modules...)

	if err := registerAllFlags(flagReg, container, resolvedExt); err != nil {
		_ = container.Close()
		return coreAssembly{}, Extension{}, err
	}

	workers := wireSubscribersAndWorkers(deps, eventSubscribers, container, resolvedExt)
	return coreAssembly{
		container: container, subscribers: eventSubscribers, publisher: publisher, flags: flagEval,
		flagStore: flagStore, flagRegistry: flagReg, localeMatcher: localeMatcher,
		notifications: notifMod, iam: iamMod, workers: workers,
	}, resolvedExt, nil
}

func resolveCoreInfra(deps InfraDeps) coreInfra {
	var out coreInfra
	if deps.AdminROPool != nil {
		out.adminReader = deps.AdminROPool
	}
	if deps.AdminRWPool != nil {
		out.adminWriter = deps.AdminRWPool
	} else if deps.Pool != nil {
		out.adminWriter = deps.Pool
	}
	if deps.SystemReader != nil {
		out.systemReader = deps.SystemReader
	} else if deps.WorkerPool != nil {
		out.systemReader = deps.WorkerPool
	}
	if deps.Limiter != nil {
		out.limiter = deps.Limiter
	} else if deps.Redis != nil && deps.Redis.Raw() != nil {
		out.limiter = redis.NewRateLimiter(deps.Redis)
	}
	return out
}

func initCoreEvents(deps InfraDeps) (*events.SubscriberRegistry, events.Publisher) {
	subscribers := events.NewSubscriberRegistry(
		events.WithSubscriberMeterProvider(deps.MeterProvider),
		events.WithSubscriberTracerProvider(deps.TracerProvider),
	)
	if deps.Pool == nil && deps.WorkerPool == nil && deps.Enqueuer == nil {
		return subscribers, nil
	}
	pubOpts := []events.PublisherOption{events.WithPublisherMeterProvider(deps.MeterProvider)}
	if deps.Now != nil {
		pubOpts = append(pubOpts, events.WithPublisherClock(deps.Now))
	}
	return subscribers, events.NewTxPublisher(deps.Enqueuer, subscribers, pubOpts...)
}

func initCoreFlags(deps InfraDeps) (*flags.Registry, *flags.Store, flags.Evaluator) {
	flagReg := deps.FlagRegistry
	var flagStore *flags.Store
	if s, ok := deps.Flags.(*flags.Store); ok && s != nil {
		flagStore = s
		if flagReg == nil {
			flagReg = s.Registry()
		}
	}
	if flagReg == nil {
		flagReg = flags.NewRegistry()
	}
	flagEval := deps.Flags
	if flagEval == nil {
		flagStore = flags.NewStoreWithRegistry(flagReg, nil, nil)
		flagEval = flagStore
	}
	return flagReg, flagStore, flagEval
}

func resolveCoreExtension(ext Extension, rt CoreRuntime) Extension {
	if ext.BuildOverlay == nil {
		return ext
	}
	return mergeExtensions(ext, ext.BuildOverlay(rt))
}

func resolveStaffAuditor(ext Extension) authctx.AdminAuditor {
	if ext.IAM.StaffAuditor != nil {
		return ext.IAM.StaffAuditor
	}
	if ext.Notifications.StaffAuditor != nil {
		return ext.Notifications.StaffAuditor
	}
	return authctx.NewDefaultAdminAuditor()
}

func buildIAMModule(
	cfg iam.Config,
	deps InfraDeps,
	infra coreInfra,
	publisher events.Publisher,
	flagEval flags.Evaluator,
	notifMod *notifications.Module,
	staffAuditor authctx.AdminAuditor,
	localeMatcher *i18n.Matcher,
	ext Extension,
	disableStateMetrics bool,
) *iam.Module {
	roleContainer := app.NewContainer()
	roleContainer.Add(notifMod)
	roleContainer.Add(ext.Modules...)

	contributors := make([]iamspi.PermissionContributor, 0, len(ext.IAM.PermissionContributors)+1)
	contributors = append(contributors, iamspi.FromRolePermissionSet(roleContainer.RolePermissions()))
	contributors = append(contributors, ext.IAM.PermissionContributors...)

	iamExt := ext.IAM
	iamExt.PermissionContributors = contributors
	iamExt.StaffAuditor = staffAuditor

	return iam.New(cfg, iam.Dependencies{
		Pool:                deps.Pool,
		AdminReader:         infra.adminReader,
		AdminWriter:         infra.adminWriter,
		SystemReader:        infra.systemReader,
		Events:              publisher,
		Jobs:                deps.Enqueuer,
		Flags:               flagEval,
		StaffAuditor:        staffAuditor,
		Redis:               deps.Redis,
		Limiter:             infra.limiter,
		LocaleMatcher:       localeMatcher,
		MeterProvider:       deps.MeterProvider,
		DisableStateMetrics: disableStateMetrics,
		TracerProvider:      deps.TracerProvider,
		Logger:              deps.Logger,
		Now:                 deps.Now,
		Extension:           iamExt,
		Critical:            notifMod.CriticalDispatcher(),
		Default:             notifMod.DefaultDispatcher(),
	})
}

func registerAllFlags(flagReg *flags.Registry, container *app.Container, ext Extension) error {
	if err := container.RegisterFlags(flagReg); err != nil {
		return fmt.Errorf("bootstrap: register module flags: %w", err)
	}
	if ext.RegisterFlags != nil {
		if err := ext.RegisterFlags(flagReg); err != nil {
			return fmt.Errorf("bootstrap: register extension flags: %w", err)
		}
	}
	return nil
}

func wireSubscribersAndWorkers(
	deps InfraDeps,
	eventSubscribers *events.SubscriberRegistry,
	container *app.Container,
	ext Extension,
) *jobs.Registry {
	container.RegisterEventSubscribers(eventSubscribers)
	if ext.RegisterEventSubscribers != nil {
		ext.RegisterEventSubscribers(eventSubscribers)
	}

	workers := newCoreWorkerRegistry(deps, eventSubscribers)
	container.RegisterWorkers(workers)
	if ext.ExtraWorkers != nil {
		ext.ExtraWorkers(workers)
	}
	return workers
}

func newCoreWorkerRegistry(deps InfraDeps, subscribers *events.SubscriberRegistry) *jobs.Registry {
	workers := jobs.NewRegistry()
	if deps.Logger != nil {
		workers.SetLogger(deps.Logger)
	}
	stdQueues := jobs.RegisterStandardQueues(workers)

	wCfg := jobs.DefaultWorkerConfig()
	if deps.Worker != nil {
		wCfg = *deps.Worker
	}
	defaultWorkers := wCfg.DefaultQueueWorkers
	if defaultWorkers < 1 {
		defaultWorkers = jobs.DefaultWorkerConfig().DefaultQueueWorkers
	}
	if explicit, ok := wCfg.QueueWorkers[DomainEventsQueue]; ok && explicit >= 1 {
		workers.DefineQueue(DomainEventsQueue, explicit)
	}
	existingQueues := workers.Queues()
	for _, q := range subscribers.Queues() {
		if _, exists := existingQueues[q]; exists {
			continue
		}
		qWorkers := defaultWorkers
		if explicit, ok := wCfg.QueueWorkers[q]; ok && explicit >= 1 {
			qWorkers = explicit
		}
		workers.DefineQueue(q, qWorkers)
		existingQueues[q] = qWorkers
	}

	deliverTimeout := wCfg.EventDeliverTimeout
	if deliverTimeout <= 0 {
		deliverTimeout = events.DefaultDeliverTimeout
	}
	var transactor db.Transactor
	if deps.WorkerPool != nil {
		transactor = deps.WorkerPool
	} else if deps.Pool != nil {
		transactor = deps.Pool
	}
	events.RegisterDeliverTask(
		workers,
		stdQueues.DomainEvents,
		transactor,
		subscribers,
		events.WithDeliverTimeout(deliverTimeout),
		events.WithDeliverLogger(deps.Logger),
	)
	return workers
}

func buildSiteModule(
	cfg APIConfig,
	iamMod *iam.Module,
	localeMatcher *i18n.Matcher,
	flagEval flags.Evaluator,
	container *app.Container,
	ext Extension,
	mp metric.MeterProvider,
) *site.Module {
	siteCfg := BuildSiteConfig(cfg)
	if iamMod != nil {
		siteCfg.AuthMethods = iamMod.CustomerAuthMethods()
	}
	siteCfg.DefaultLocale = localeMatcher.DefaultLocale()
	siteCfg.SupportedLocales = localeMatcher.SupportedLocales()
	if edition := strings.TrimSpace(ext.SiteEdition); edition != "" {
		siteCfg.Edition = edition
	}
	if ext.ConfigureSite != nil {
		ext.ConfigureSite(&siteCfg)
	}
	waitlistEnabled := func(ctx context.Context) bool {
		if se, ok := flagEval.(flags.StringEvaluator); ok {
			mode := se.String(ctx, iampub.FlagRegistrationMode, string(cfg.IAM.AdmissionMode))
			return strings.EqualFold(strings.TrimSpace(mode), string(iampub.AdmissionWaitlist))
		}
		return siteCfg.WaitlistEnabled
	}
	return site.New(siteCfg, site.Dependencies{
		Features:        container.SiteFeatures(),
		WaitlistEnabled: waitlistEnabled,
		MeterProvider:   mp,
	})
}

func resolveSiteErrorTracking(cfg APIConfig) *sitepub.ErrorTrackingConfig {
	effectiveTel, _ := telemetry.ApplyStandardOTelEnv(cfg.Telemetry)
	dsn := strings.TrimSpace(effectiveTel.ClientSentryDSN)
	if dsn == "" {
		return nil
	}
	env := strings.TrimSpace(effectiveTel.SentryEnvironment)
	if env == "" {
		env = strings.TrimSpace(effectiveTel.Environment)
	}
	if env == "" {
		env = strings.TrimSpace(cfg.Env)
	}
	return &sitepub.ErrorTrackingConfig{
		DSN:         dsn,
		Environment: env,
		Release:     strings.TrimSpace(effectiveTel.SentryRelease),
		SampleRate:  effectiveTel.SentrySampleRate,
	}
}

func mountExtraRoutes(
	ext Extension,
	publicReg *rpckit.ServiceRegistrar,
	publicRouter *httpkit.Router,
	adminReg *rpckit.ServiceRegistrar,
	adminRouter *httpkit.Router,
	internalReg *rpckit.ServiceRegistrar,
	internalRouter *httpkit.Router,
) {
	if ext.ExtraPublicMount != nil {
		ext.ExtraPublicMount(publicReg, publicRouter)
	}
	if ext.ExtraAdminMount != nil {
		ext.ExtraAdminMount(adminReg, adminRouter)
	}
	if ext.ExtraInternalMount != nil {
		ext.ExtraInternalMount(internalReg, internalRouter)
	}
}

func collectKnownStaffPermissions(
	adminReg *rpckit.ServiceRegistrar,
	container *app.Container,
	contributors []iamspi.PermissionContributor,
) []authctx.Permission {
	var out []authctx.Permission
	add := func(perm authctx.Permission) {
		trimmed := authctx.Permission(strings.TrimSpace(string(perm)))
		if strings.HasPrefix(string(trimmed), authctx.StaffPermissionPrefix) && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	add(authctx.StaffReadOnly)
	add(iampub.PermStaffWrite)
	add(notifpub.PermStaffWrite)
	if adminReg != nil {
		for _, proc := range adminReg.Procedures() {
			add(proc.Permission)
		}
	}
	if container != nil {
		for _, perms := range container.RolePermissions().StaffRoles {
			for _, perm := range perms {
				add(perm)
			}
		}
	}
	for _, contributor := range contributors {
		if contributor == nil {
			continue
		}
		for _, spec := range contributor.ExtraStaffRoles() {
			for _, perm := range spec.Permissions {
				add(perm)
			}
		}
	}
	return out
}

func mergeExtensions(base, overlay Extension) Extension {
	merged := Extension{
		BuildOverlay:             overlay.BuildOverlay,
		IAM:                      iamspi.MergeExtensions(base.IAM, overlay.IAM),
		Notifications:            notifspi.MergeExtensions(base.Notifications, overlay.Notifications),
		Modules:                  mergeModules(base.Modules, overlay.Modules),
		SiteEdition:              base.SiteEdition,
		ConfigureSite:            chainPtrFunc(base.ConfigureSite, overlay.ConfigureSite),
		RegisterFlags:            chainErrFunc(base.RegisterFlags, overlay.RegisterFlags),
		RegisterEventSubscribers: chainUnaryFunc(base.RegisterEventSubscribers, overlay.RegisterEventSubscribers),
		ExtraPublicMount:         chainMountFunc(base.ExtraPublicMount, overlay.ExtraPublicMount),
		ExtraAdminMount:          chainMountFunc(base.ExtraAdminMount, overlay.ExtraAdminMount),
		ExtraInternalMount:       chainMountFunc(base.ExtraInternalMount, overlay.ExtraInternalMount),
		ExtraWorkers:             chainUnaryFunc(base.ExtraWorkers, overlay.ExtraWorkers),
	}
	if edition := strings.TrimSpace(overlay.SiteEdition); edition != "" {
		merged.SiteEdition = edition
	}
	return merged
}

func mergeModules(base, overlay []any) []any {
	out := make([]any, 0, len(base)+len(overlay))
	for _, mod := range base {
		if mod != nil {
			out = append(out, mod)
		}
	}
	for _, mod := range overlay {
		if mod != nil {
			out = append(out, mod)
		}
	}
	return out
}

func chainPtrFunc[T any](first, second func(*T)) func(*T) {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(v *T) {
		first(v)
		second(v)
	}
}

func chainUnaryFunc[T any](first, second func(T)) func(T) {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(v T) {
		first(v)
		second(v)
	}
}

func chainErrFunc[T any](first, second func(T) error) func(T) error {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(v T) error {
		return errors.Join(first(v), second(v))
	}
}

func chainMountFunc(
	first, second func(*rpckit.ServiceRegistrar, *httpkit.Router),
) func(*rpckit.ServiceRegistrar, *httpkit.Router) {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
		first(reg, router)
		second(reg, router)
	}
}
