package bootstrap

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/domains/notifications"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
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
