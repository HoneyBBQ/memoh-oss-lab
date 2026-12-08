package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"

	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/domains/site"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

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

type assemblyPlanes struct {
	publicRouter   *httpkit.Router
	adminRouter    *httpkit.Router
	internalRouter *httpkit.Router
	publicReg      *rpckit.ServiceRegistrar
	adminReg       *rpckit.ServiceRegistrar
	internalReg    *rpckit.ServiceRegistrar
}

func newAssemblyPlanes(cfg APIConfig, deps InfraDeps) (assemblyPlanes, error) {
	pubRouter, adminRouter, intRouter := newAssemblyRouters(
		cfg.AdminHTTP.Enabled,
		cfg.InternalRPC.Enabled,
		deps.ReadyChecks,
	)
	pubReg, adminReg, intReg, err := newAssemblyRegistrars(
		cfg,
		deps.MeterProvider,
		deps.TracerProvider,
	)
	if err != nil {
		return assemblyPlanes{}, err
	}
	return assemblyPlanes{
		publicRouter:   pubRouter,
		adminRouter:    adminRouter,
		internalRouter: intRouter,
		publicReg:      pubReg,
		adminReg:       adminReg,
		internalReg:    intReg,
	}, nil
}

func buildAssembly(core coreAssembly, planes assemblyPlanes, siteMod *site.Module, deps InfraDeps) *Assembly {
	return &Assembly{
		Container:         core.container,
		PublicRouter:      planes.publicRouter,
		AdminRouter:       planes.adminRouter,
		InternalRouter:    planes.internalRouter,
		PublicRegistrar:   planes.publicReg,
		AdminRegistrar:    planes.adminReg,
		InternalRegistrar: planes.internalReg,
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
	}
}

func newAssemblyRouters(
	adminEnabled bool,
	internalEnabled bool,
	readyChecks []httpkit.ReadinessCheck,
) (*httpkit.Router, *httpkit.Router, *httpkit.Router) {
	publicRouter := httpkit.NewRouter()
	publicRouter.RegisterProbes(readyChecks...)

	var adminRouter, internalRouter *httpkit.Router
	if adminEnabled {
		adminRouter = httpkit.NewRouter()
		adminRouter.RegisterProbes(readyChecks...)
	}
	if internalEnabled {
		internalRouter = httpkit.NewRouter()
		internalRouter.RegisterProbes(readyChecks...)
	}
	return publicRouter, adminRouter, internalRouter
}

func newAssemblyRegistrars(
	cfg APIConfig,
	mp metric.MeterProvider,
	tp trace.TracerProvider,
) (*rpckit.ServiceRegistrar, *rpckit.ServiceRegistrar, *rpckit.ServiceRegistrar, error) {
	pubOTel, err := rpckit.NewMetricsOnlyOTelInterceptor(metricsOTelOptions(mp)...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bootstrap: create public OTel interceptor: %w", err)
	}
	publicReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER, pubOTel, requireValidExplicitBearer())
	publicReg.Use(rpckit.NewAuthInterceptor(publicReg))
	applyRegistrarMaxBodyBytes(publicReg, cfg.PublicHTTP.MaxBodyBytes)

	var adminReg, internalReg *rpckit.ServiceRegistrar
	if cfg.AdminHTTP.Enabled {
		adminOTel, adminErr := rpckit.NewMetricsOnlyOTelInterceptor(metricsOTelOptions(mp)...)
		if adminErr != nil {
			return nil, nil, nil, fmt.Errorf("bootstrap: create admin OTel interceptor: %w", adminErr)
		}
		adminReg = rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF, adminOTel, requireValidExplicitBearer())
		adminReg.Use(rpckit.NewAuthInterceptor(adminReg))
		applyRegistrarMaxBodyBytes(adminReg, cfg.AdminHTTP.MaxBodyBytes)
	}
	if cfg.InternalRPC.Enabled {
		internalOTel, intErr := rpckit.NewOTelInterceptor(true, internalOTelOptions(mp, tp)...)
		if intErr != nil {
			return nil, nil, nil, fmt.Errorf("bootstrap: create internal OTel interceptor: %w", intErr)
		}
		internalReg = rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL, internalOTel, rpckit.NewInternalServerInterceptor(cfg.InternalRPC.SharedSecret))
		internalReg.Use(rpckit.NewAuthInterceptor(internalReg))
		applyRegistrarMaxBodyBytes(internalReg, cfg.InternalRPC.HTTP.MaxBodyBytes)
	}
	return publicReg, adminReg, internalReg, nil
}

func applyRegistrarMaxBodyBytes(reg *rpckit.ServiceRegistrar, maxBodyBytes int64) {
	if reg == nil || maxBodyBytes <= 0 {
		return
	}
	if maxBodyBytes > math.MaxInt {
		maxBodyBytes = math.MaxInt
	}
	reg.UseHTTPOptions(connecthttp.WithReadMaxBytes(int(maxBodyBytes)))
}

func mountAssemblyPlanes(cfg APIConfig, container *app.Container, ext Extension, planes assemblyPlanes) {
	container.MountPublic(planes.publicReg, planes.publicRouter)
	if cfg.AdminHTTP.Enabled {
		container.MountAdmin(planes.adminReg, planes.adminRouter)
	}
	if cfg.InternalRPC.Enabled {
		container.MountInternal(planes.internalReg, planes.internalRouter)
	}
	mountExtraRoutes(ext, planes.publicReg, planes.publicRouter, planes.adminReg, planes.adminRouter, planes.internalReg, planes.internalRouter)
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

	notifMod := notifications.New(cfgs.notifications, notifications.Dependencies{
		Pool:          deps.Pool,
		LocaleMatcher: localeMatcher,
		MeterProvider: deps.MeterProvider,
		Logger:        deps.Logger,
		Now:           deps.Now,
		Users:         liveIAM,
		Teams:         liveIAM,
		Extension:     ext.Notifications,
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
	iamMod := buildIAMModule(cfgs.iam, deps, infra, publisher, flagEval, staffAuditor, localeMatcher, resolvedExt, disableStateMetrics)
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
	}
	if deps.SystemReader != nil {
		out.systemReader = deps.SystemReader
	} else if deps.WorkerPool != nil {
		out.systemReader = deps.WorkerPool
	}
	switch {
	case deps.Limiter != nil:
		out.limiter = deps.Limiter
	case deps.Redis != nil && deps.Redis.Raw() != nil:
		out.limiter = redis.NewRateLimiterWithMeterProvider(deps.Redis, deps.MeterProvider)
	default:
		out.limiter = redis.NewMemoryRateLimiterWithMeterProvider(deps.MeterProvider)
		if deps.Logger != nil {
			deps.Logger.Info("bootstrap_rate_limiter_fallback",
				slog.String("redis_mode", "in_memory_fallback"),
			)
		}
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

func buildIAMModule(
	cfg iam.Config,
	deps InfraDeps,
	infra coreInfra,
	publisher events.Publisher,
	flagEval flags.Evaluator,
	staffAuditor authctx.AdminAuditor,
	localeMatcher *i18n.Matcher,
	ext Extension,
	disableStateMetrics bool,
) *iam.Module {
	roleContainer := app.NewContainer()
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
	if deps.MeterProvider != nil {
		workers.SetMeterProvider(deps.MeterProvider)
	}
	stdQueues := jobs.RegisterStandardQueues(workers)

	wCfg := jobs.DefaultWorkerConfig()
	if deps.Worker != nil {
		wCfg = *deps.Worker
	}
	configureSubscriberQueues(workers, subscribers, wCfg)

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
		events.WithDeliverMeterProvider(deps.MeterProvider),
	)
	return workers
}

func configureSubscriberQueues(workers *jobs.Registry, subscribers *events.SubscriberRegistry, wCfg jobs.WorkerConfig) {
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
}

func buildSiteModule(
	cfg APIConfig,
	iamMod *iam.Module,
	localeMatcher *i18n.Matcher,
	container *app.Container,
	ext Extension,
	hasDB bool,
	mp metric.MeterProvider,
) *site.Module {
	siteCfg := BuildSiteConfig(cfg)
	var needsInitialSetup func(context.Context) (bool, error)
	if iamMod != nil {
		siteCfg.AuthMethods = iamMod.CustomerAuthMethods()
		if mode := toSiteTenancyMode(iamMod.TenancyMode()); mode.Valid() {
			siteCfg.TenancyMode = mode
		}
		if mode := toSiteAdmissionMode(iamMod.AdmissionMode()); mode.Valid() {
			siteCfg.AdmissionMode = mode
		}
		if hasDB {
			needsInitialSetup = iamMod.NeedsInitialSetup
		}
	}
	siteCfg.DefaultLocale = localeMatcher.DefaultLocale()
	siteCfg.SupportedLocales = localeMatcher.SupportedLocales()
	if edition := strings.TrimSpace(ext.SiteEdition); edition != "" {
		siteCfg.Edition = edition
	}
	if ext.ConfigureSite != nil {
		ext.ConfigureSite(&siteCfg)
	}
	resolveAdmission, resolveFeatures := buildSiteAdmissionCallbacks(iamMod, siteCfg.AdmissionMode)
	return site.New(siteCfg, site.Dependencies{
		Features:          container.SiteFeatures(),
		ResolveFeatures:   resolveFeatures,
		AdmissionMode:     resolveAdmission,
		NeedsInitialSetup: needsInitialSetup,
		MeterProvider:     mp,
	})
}

func buildSiteAdmissionCallbacks(
	iamMod *iam.Module,
	defaultMode sitepub.AdmissionMode,
) (
	func(context.Context) sitepub.AdmissionMode,
	func(context.Context, sitepub.AdmissionMode, []string) []string,
) {
	resolveAdmission := func(ctx context.Context) sitepub.AdmissionMode {
		if iamMod != nil {
			if mode := toSiteAdmissionMode(iamMod.ResolveAdmissionMode(ctx)); mode.Valid() {
				return mode
			}
		}
		return defaultMode
	}
	resolveFeatures := func(_ context.Context, mode sitepub.AdmissionMode, base []string) []string {
		out := make([]string, 0, len(base)+1)
		for _, f := range base {
			if f != "iam.waitlist" {
				out = append(out, f)
			}
		}
		if mode == sitepub.AdmissionModeWaitlist {
			out = append(out, "iam.waitlist")
		}
		return out
	}
	return resolveAdmission, resolveFeatures
}

func toSiteTenancyMode(mode iampub.TenancyMode) sitepub.TenancyMode {
	switch mode {
	case iampub.TenancyModeSingle:
		return sitepub.TenancyModeSingle
	case iampub.TenancyModeMulti:
		return sitepub.TenancyModeMulti
	default:
		return ""
	}
}

func toSiteAdmissionMode(mode iampub.AdmissionMode) sitepub.AdmissionMode {
	switch mode {
	case iampub.AdmissionOpen:
		return sitepub.AdmissionModeOpen
	case iampub.AdmissionInviteOnly:
		return sitepub.AdmissionModeInviteOnly
	case iampub.AdmissionWaitlist:
		return sitepub.AdmissionModeWaitlist
	default:
		return ""
	}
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
	if ext.ExtraPublicMount != nil && publicReg != nil && publicRouter != nil {
		ext.ExtraPublicMount(publicReg, publicRouter)
	}
	if ext.ExtraAdminMount != nil && adminReg != nil && adminRouter != nil {
		ext.ExtraAdminMount(adminReg, adminRouter)
	}
	if ext.ExtraInternalMount != nil && internalReg != nil && internalRouter != nil {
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
