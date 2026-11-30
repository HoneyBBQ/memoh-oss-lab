package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/riverqueue/river"

	"github.com/felinics/memoh/v2/domains/audit"
	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/quota"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

// DomainEventsQueue is the canonical River queue consuming transactional CloudEvents fanout jobs.
const DomainEventsQueue = "domain_events"

// InfraDeps carries optional live runtime handles injected explicitly by cmd/ entrypoints.
// Passing a zero-value InfraDeps constructs routers, ConnectRPC registrars, and worker registries safely offline.
type InfraDeps struct {
	Pool        *db.Pool
	AdminROPool *db.Pool
	Enqueuer    jobs.Enqueuer
	Flags       flags.Evaluator
	Logger      *slog.Logger
	ReadyChecks []httpkit.ReadinessCheck
}

// Extension allows an optional overlay (such as ee/bootstrap) to inject commercial quota/metering
// implementations and mount extra ConnectRPC/HTTP routes and River workers without core build tags or ee/ imports.
type Extension struct {
	QuotaGuard         quota.Guard
	UsageMeter         quota.Meter
	ExtraPublicMount   func(*rpckit.ServiceRegistrar, *httpkit.Router)
	ExtraAdminMount    func(*rpckit.ServiceRegistrar, *httpkit.Router)
	ExtraInternalMount func(*rpckit.ServiceRegistrar, *httpkit.Router)
	ExtraWorkers       func(workers *jobs.Registry)
}

// Assembly holds the explicitly wired HTTP routers, ConnectRPC service registrars, worker registry, and domain modules.
type Assembly struct {
	PublicRouter      *httpkit.Router
	AdminRouter       *httpkit.Router
	InternalRouter    *httpkit.Router
	PublicRegistrar   *rpckit.ServiceRegistrar
	AdminRegistrar    *rpckit.ServiceRegistrar
	InternalRegistrar *rpckit.ServiceRegistrar
	Workers           *jobs.Registry
	QuotaGuard        quota.Guard
	UsageMeter        quota.Meter
	Audit             *audit.Module
	IAM               *iam.Module
}

// Assemble constructs all OSS core domain modules, ConnectRPC registrars, HTTP routers, health probes,
// and River worker registry using default self-hosted UnlimitedGuard and NoopMeter seams.
func Assemble(cfg APIConfig, deps InfraDeps) *Assembly {
	return AssembleWithExtension(cfg, deps, Extension{})
}

// AssembleWithExtension constructs the OSS core assembly and applies optional overlay hooks from ext.
func AssembleWithExtension(cfg APIConfig, deps InfraDeps, ext Extension) *Assembly {
	publicRouter := httpkit.NewRouter()
	adminRouter := httpkit.NewRouter()
	internalRouter := httpkit.NewRouter()

	publicRouter.RegisterProbes(deps.ReadyChecks...)
	adminRouter.RegisterProbes(deps.ReadyChecks...)
	internalRouter.RegisterProbes(deps.ReadyChecks...)

	pubOTel, err := rpckit.NewOTelInterceptor(false)
	if err != nil {
		panic(fmt.Sprintf("bootstrap: create public OTel interceptor: %v", err))
	}
	adminOTel, err := rpckit.NewOTelInterceptor(false)
	if err != nil {
		panic(fmt.Sprintf("bootstrap: create admin OTel interceptor: %v", err))
	}
	internalOTel, err := rpckit.NewOTelInterceptor(true)
	if err != nil {
		panic(fmt.Sprintf("bootstrap: create internal OTel interceptor: %v", err))
	}

	publicReg := rpckit.NewRegistrar(pubOTel)
	publicReg.Use(rpckit.NewAuthInterceptor(publicReg))

	adminReg := rpckit.NewRegistrar(adminOTel)
	adminReg.Use(rpckit.NewAuthInterceptor(adminReg))

	internalReg := rpckit.NewRegistrar(
		internalOTel,
		rpckit.NewInternalServerInterceptor(cfg.InternalRPC.SharedSecret),
	)
	internalReg.Use(rpckit.NewAuthInterceptor(internalReg))

	workers := newCoreWorkerRegistry(deps.Logger)

	var adminReader db.GlobalReader
	if deps.AdminROPool != nil {
		adminReader = deps.AdminROPool
	}

	var publisher events.Publisher
	if deps.Pool != nil {
		publisher = events.NewTxPublisher(deps.Enqueuer)
	}

	flagEval := deps.Flags
	if flagEval == nil {
		flagEval = flags.NewStore(nil)
	}

	quotaGuard := ext.QuotaGuard
	if quotaGuard == nil {
		quotaGuard = quota.UnlimitedGuard()
	}
	usageMeter := ext.UsageMeter
	if usageMeter == nil {
		usageMeter = quota.NoopMeter()
	}

	auditCfg := cfg.Audit
	if auditCfg.DefaultPageSize == 0 && auditCfg.MaxPageSize == 0 {
		auditCfg = audit.DefaultConfig()
	}

	auditMod := audit.New(auditCfg, deps.Pool, adminReader)
	iamMod := iam.New(cfg.IAM, deps.Pool, adminReader, publisher, flagEval, quotaGuard)

	auditMod.RegisterPublic(publicReg, publicRouter)
	auditMod.RegisterAdmin(adminReg, adminRouter)
	auditMod.RegisterWorkers(workers)

	iamMod.RegisterPublic(publicReg, publicRouter)
	iamMod.RegisterAdmin(adminReg, adminRouter)
	iamMod.RegisterWorkers(workers)

	if ext.ExtraPublicMount != nil {
		ext.ExtraPublicMount(publicReg, publicRouter)
	}
	if ext.ExtraAdminMount != nil {
		ext.ExtraAdminMount(adminReg, adminRouter)
	}
	if ext.ExtraInternalMount != nil {
		ext.ExtraInternalMount(internalReg, internalRouter)
	}
	if ext.ExtraWorkers != nil {
		ext.ExtraWorkers(workers)
	}

	return &Assembly{
		PublicRouter:      publicRouter,
		AdminRouter:       adminRouter,
		InternalRouter:    internalRouter,
		PublicRegistrar:   publicReg,
		AdminRegistrar:    adminReg,
		InternalRegistrar: internalReg,
		Workers:           workers,
		QuotaGuard:        quotaGuard,
		UsageMeter:        usageMeter,
		Audit:             auditMod,
		IAM:               iamMod,
	}
}

// AssembleWorkers builds the unified River worker registry for worker entrypoints
// without instantiating HTTP routers or requiring API-only configuration sections.
func AssembleWorkers(deps InfraDeps) *jobs.Registry {
	return AssembleWorkersWithExtension(deps, Extension{})
}

// AssembleWorkersWithExtension builds the unified River worker registry and applies optional overlay hooks.
func AssembleWorkersWithExtension(deps InfraDeps, ext Extension) *jobs.Registry {
	workers := newCoreWorkerRegistry(deps.Logger)

	var publisher events.Publisher
	if deps.Pool != nil && deps.Enqueuer != nil {
		publisher = events.NewTxPublisher(deps.Enqueuer)
	}
	flagEval := deps.Flags
	if flagEval == nil {
		flagEval = flags.NewStore(nil)
	}
	quotaGuard := ext.QuotaGuard
	if quotaGuard == nil {
		quotaGuard = quota.UnlimitedGuard()
	}

	auditMod := audit.New(audit.DefaultConfig(), deps.Pool, nil)
	iamMod := iam.New(iam.DefaultConfig(), deps.Pool, nil, publisher, flagEval, quotaGuard)

	auditMod.RegisterWorkers(workers)
	iamMod.RegisterWorkers(workers)
	if ext.ExtraWorkers != nil {
		ext.ExtraWorkers(workers)
	}
	return workers
}

func newCoreWorkerRegistry(logger *slog.Logger) *jobs.Registry {
	workers := jobs.NewRegistry()
	workers.AddQueue(DomainEventsQueue, jobs.DefaultWorkerConfig().DefaultQueueWorkers)
	jobs.AddWorker(workers, &domainEventFanoutWorker{logger: logger})
	return workers
}

// BuildOfflineRoutersAndWorkers constructs routers, ConnectRPC registrars, and worker registry with zero database or network I/O.
func BuildOfflineRoutersAndWorkers(cfg APIConfig) *Assembly {
	return Assemble(cfg, InfraDeps{})
}

type domainEventFanoutWorker struct {
	river.WorkerDefaults[events.FanoutJobArgs]
	logger *slog.Logger
}

func (*domainEventFanoutWorker) Timeout(*river.Job[events.FanoutJobArgs]) time.Duration {
	return 30 * time.Second
}

func (w *domainEventFanoutWorker) Work(ctx context.Context, job *river.Job[events.FanoutJobArgs]) error {
	if w.logger != nil {
		w.logger.InfoContext(ctx, "domain_event_fanout_processed",
			slog.String("event_id", job.Args.EventID.String()),
			slog.String("event_type", job.Args.EventType),
			slog.String("team_id", job.Args.TeamID.String()),
		)
	}
	return nil
}
