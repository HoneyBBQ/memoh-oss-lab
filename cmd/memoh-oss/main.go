// Command memoh-oss runs the self-contained Open-Source Memoh server and River workers in a single binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/kernel/buildinfo"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/storage"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	serviceName              = "memoh-oss"
	envPrefix                = "MEMOH_"
	publicHTTPAddrEnv        = envPrefix + "PUBLIC_HTTP__ADDR"
	telemetryShutdownTimeout = 5 * time.Second
)

type ossRuntimeDeps struct {
	pool          *db.Pool
	adminROPool   *db.Pool
	adminRWPool   *db.Pool
	workerPool    *db.Pool
	storageClient *storage.Client
	redisClient   *redis.Client
	enqueuer      jobs.Enqueuer
	readyChecks   []httpkit.ReadinessCheck
	mp            metric.MeterProvider
	tp            trace.TracerProvider
	logger        *slog.Logger
}

func defaultOSSConfig() bootstrap.AllInOneConfig {
	cfg := bootstrap.DefaultAllInOneConfig()
	cfg.Telemetry = telemetry.DefaultConfig(serviceName)
	return cfg
}

func main() {
	cfgPath := flag.String("config", "deploy/configs/oss.yaml", "path to Memoh OSS YAML configuration file")
	showVersion := flag.Bool("version", false, "print binary build version metadata and exit")
	healthcheck := flag.Bool("healthcheck", false, "probe local /readyz endpoint and exit 0 on HTTP 200 or 1 otherwise")
	healthcheckURL := flag.String("healthcheck-url", "", "override readiness probe URL for -healthcheck")
	flag.Parse()

	if *showVersion {
		if err := printVersion(os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	if *healthcheck {
		os.Exit(runHealthcheck(context.Background(), *cfgPath, *healthcheckURL, os.Stderr))
	}

	bootLogger := telemetry.NewLogger(os.Stdout, slog.LevelInfo)
	if err := run(*cfgPath); err != nil {
		bootLogger.ErrorContext(context.Background(), "memoh_oss_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func runHealthcheck(ctx context.Context, cfgPath, explicitURL string, stderr io.Writer) int {
	targetURL := bootstrap.ResolveHealthcheckURL(
		explicitURL,
		cfgPath,
		"public_http",
		publicHTTPAddrEnv,
		defaultOSSConfig().PublicHTTP.Addr,
	)
	if err := bootstrap.RunHealthcheck(ctx, targetURL); err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	return 0
}

func (d *ossRuntimeDeps) Close(ctx context.Context) {
	if d.redisClient != nil {
		if err := d.redisClient.Close(); err != nil && d.logger != nil {
			d.logger.WarnContext(context.WithoutCancel(ctx), "oss_redis_close_failed", slog.String("error", err.Error()))
		}
	}
	if d.workerPool != nil {
		d.workerPool.Close()
	}
	if d.adminRWPool != nil {
		d.adminRWPool.Close()
	}
	if d.adminROPool != nil {
		d.adminROPool.Close()
	}
	if d.pool != nil {
		d.pool.Close()
	}
}

func (d *ossRuntimeDeps) effectiveWorkerPool() *db.Pool {
	if d.workerPool != nil {
		return d.workerPool
	}
	return d.pool
}

func (d *ossRuntimeDeps) systemReader() db.SystemReadRunner {
	if d.workerPool != nil {
		return d.workerPool
	}
	return nil
}

func openOSSRuntimeDeps(ctx context.Context, cfg bootstrap.AllInOneConfig, logger *slog.Logger, telRuntime *telemetry.Runtime) (*ossRuntimeDeps, error) {
	mp := telRuntime.MeterProvider()
	tp := telRuntime.TracerProvider()
	deps, err := openOSSDBPools(ctx, cfg, logger, mp, tp)
	if err != nil {
		return nil, err
	}

	storageClient, err := storage.OpenOptional(
		ctx,
		cfg.Storage,
		storage.WithMeterProvider(mp),
		storage.WithTracerProvider(tp),
	)
	if err != nil {
		deps.Close(ctx)
		return nil, err
	}
	deps.storageClient = storageClient

	cfg.Redis.Logger = logger
	cfg.Redis.MeterProvider = mp
	cfg.Redis.TracerProvider = tp
	redisClient, err := redis.Open(cfg.Redis)
	if err != nil {
		deps.Close(ctx)
		return nil, err
	}
	deps.redisClient = redisClient

	enqueuer, err := jobs.NewEnqueuer(deps.pool)
	if err != nil {
		deps.Close(ctx)
		return nil, err
	}
	deps.enqueuer = enqueuer
	deps.readyChecks = buildOSSReadinessChecks(deps)
	return deps, nil
}

func openOSSDBPools(
	ctx context.Context,
	cfg bootstrap.AllInOneConfig,
	logger *slog.Logger,
	mp metric.MeterProvider,
	tp trace.TracerProvider,
) (*ossRuntimeDeps, error) {
	deps := &ossRuntimeDeps{mp: mp, tp: tp, logger: logger}
	pool, err := openNamedPool(ctx, cfg.DB, "app", logger, mp, tp)
	if err != nil {
		return nil, err
	}
	deps.pool = pool

	if !cfg.AdminDB.DSN.IsEmpty() {
		deps.adminROPool, err = openNamedPool(ctx, cfg.AdminDB, "admin_ro", logger, mp, tp)
		if err != nil {
			deps.Close(ctx)
			return nil, err
		}
	}
	if !cfg.AdminRWDB.DSN.IsEmpty() {
		deps.adminRWPool, err = openNamedPool(ctx, cfg.AdminRWDB, "admin_rw", logger, mp, tp)
		if err != nil {
			deps.Close(ctx)
			return nil, err
		}
	}
	if !cfg.WorkerDB.DSN.IsEmpty() {
		deps.workerPool, err = openNamedPool(ctx, cfg.WorkerDB, "worker", logger, mp, tp)
		if err != nil {
			deps.Close(ctx)
			return nil, err
		}
	}
	return deps, nil
}

func openNamedPool(
	ctx context.Context,
	cfg db.PoolConfig,
	defaultName string,
	logger *slog.Logger,
	mp metric.MeterProvider,
	tp trace.TracerProvider,
) (*db.Pool, error) {
	if strings.TrimSpace(cfg.PoolName) == "" {
		cfg.PoolName = defaultName
	}
	if logger != nil {
		cfg.Logger = logger
	}
	cfg.MeterProvider = mp
	cfg.TracerProvider = tp
	return db.Open(ctx, cfg)
}

func buildOSSReadinessChecks(deps *ossRuntimeDeps) []httpkit.ReadinessCheck {
	checks := []httpkit.ReadinessCheck{
		{Name: "db", Check: deps.pool.Ping},
		{Name: "redis", Check: deps.redisClient.Ping},
	}
	if deps.adminROPool != nil {
		checks = append(checks, httpkit.ReadinessCheck{Name: "admin_db", Check: deps.adminROPool.Ping})
	}
	if deps.adminRWPool != nil {
		checks = append(checks, httpkit.ReadinessCheck{Name: "admin_rw_db", Check: deps.adminRWPool.Ping})
	}
	if deps.workerPool != nil {
		checks = append(checks, httpkit.ReadinessCheck{Name: "worker_db", Check: deps.workerPool.Ping})
	}
	return checks
}

func run(cfgPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(defaultOSSConfig(), []string{cfgPath}, envPrefix)
	if err != nil {
		return err
	}
	applyBuildInfoDefaults(&cfg)

	telRuntime, err := telemetry.Setup(ctx, cfg.Telemetry)
	if err != nil {
		return err
	}
	logger := buildProcessLogger(telRuntime.Logger(), cfg.Env, cfg.CellID)
	slog.SetDefault(logger)
	defer func() {
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), telemetryShutdownTimeout)
		defer cancel()
		if shutErr := telRuntime.Shutdown(sCtx); shutErr != nil {
			logger.WarnContext(sCtx, "telemetry_shutdown_failed", slog.String("error", shutErr.Error()))
		}
	}()

	logger.InfoContext(ctx, "memoh_oss_starting",
		slog.String("version", buildinfo.ServiceVersion()),
		slog.Bool("otlp_enabled", telRuntime.Enabled()),
		slog.Bool("error_tracking_enabled", telRuntime.ErrorTrackingEnabled()),
	)

	if runErr := runOSSWithTelemetry(ctx, stop, cfg, logger, telRuntime); runErr != nil {
		if !errors.Is(runErr, context.Canceled) {
			telRuntime.CaptureFatalError(ctx, runErr)
		}
		return runErr
	}
	logger.InfoContext(context.WithoutCancel(ctx), "memoh_oss_stopped")
	return nil
}

func printVersion(w io.Writer) error {
	_, err := fmt.Fprintln(w, buildinfo.Current().String())
	return err
}

func applyBuildInfoDefaults(cfg *bootstrap.AllInOneConfig) {
	if strings.TrimSpace(cfg.Telemetry.Environment) == "" {
		cfg.Telemetry.Environment = cfg.Env
	}
	if strings.TrimSpace(cfg.Telemetry.SentryRelease) == "" {
		cfg.Telemetry.SentryRelease = buildinfo.ServiceVersion()
	}
}

func buildProcessLogger(base *slog.Logger, env, cellID string) *slog.Logger {
	attrs := []any{slog.String("env", env)}
	if trimmed := strings.TrimSpace(cellID); trimmed != "" {
		attrs = append(attrs, slog.String("cell_id", trimmed))
	}
	return base.With(attrs...)
}

func runOSSWithTelemetry(
	ctx context.Context,
	stopSignals func(),
	cfg bootstrap.AllInOneConfig,
	logger *slog.Logger,
	telRuntime *telemetry.Runtime,
) error {
	logger.InfoContext(ctx, "memoh_oss_migrating_database")
	if migErr := bootstrap.RunMigrations(ctx, cfg.Migrator); migErr != nil {
		return migErr
	}

	deps, err := openOSSRuntimeDeps(ctx, cfg, logger, telRuntime)
	if err != nil {
		return err
	}
	defer deps.Close(ctx)

	return serveOSSRuntime(ctx, stopSignals, cfg, logger, deps)
}

func serveOSSRuntime(ctx context.Context, stopSignals func(), cfg bootstrap.AllInOneConfig, logger *slog.Logger, deps *ossRuntimeDeps) error {
	cfg.Worker.Logger = logger
	cfg.Worker.MeterProvider = deps.mp
	cfg.Worker.TracerProvider = deps.tp
	apiCfg := cfg.ToAPIConfig()
	//nolint:contextcheck // AssembleWithExtension wires synchronous module constructors that do not accept a request context.
	asm, err := assembleOSSAPIAssembly(apiCfg, cfg, logger, deps)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := asm.Close(); closeErr != nil {
			logger.WarnContext(context.WithoutCancel(ctx), "oss_assembly_close_failed", slog.String("error", closeErr.Error()))
		}
	}()

	//nolint:contextcheck // AssembleWorkers wires synchronous module constructors that do not accept a request context.
	workerAsm, err := assembleOSSWorkerAssembly(cfg, logger, deps)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := workerAsm.Close(); closeErr != nil {
			logger.WarnContext(context.WithoutCancel(ctx), "oss_worker_assembly_close_failed", slog.String("error", closeErr.Error()))
		}
	}()

	bgCtx, cancelBG := context.WithCancel(context.WithoutCancel(ctx))
	var bgWG sync.WaitGroup
	startOSSBackgroundCollectors(bgCtx, &bgWG, asm, workerAsm.Registry, deps, logger)

	workerClient, err := startOSSWorkerClient(ctx, deps.effectiveWorkerPool(), workerAsm.Registry, cfg.Worker)
	if err != nil {
		cancelBG()
		bgWG.Wait()
		return err
	}
	logger.InfoContext(ctx, "worker_client_started")

	return runOSSServers(ctx, stopSignals, apiCfg, asm, workerClient, func() {
		cancelBG()
		bgWG.Wait()
	}, logger)
}

func runOSSServers(
	ctx context.Context,
	stopSignals func(),
	apiCfg bootstrap.APIConfig,
	asm *bootstrap.Assembly,
	workerClient *jobs.Client,
	stopBG func(),
	logger *slog.Logger,
) error {
	var (
		drainOnce     sync.Once
		workerStopErr error
		workerDone    = make(chan struct{})
	)
	startWorkerDrain := func() {
		drainOnce.Do(func() {
			logCtx := context.WithoutCancel(ctx)
			logger.InfoContext(logCtx, "worker_draining")
			go func() {
				defer close(workerDone)
				started := time.Now()
				workerStopErr = workerClient.Stop(logCtx)
				durMS := time.Since(started).Milliseconds()
				if workerStopErr != nil {
					logger.WarnContext(logCtx, "worker_drained",
						slog.Int64("duration_ms", durMS),
						slog.String("error", workerStopErr.Error()),
					)
					return
				}
				logger.InfoContext(logCtx, "worker_drained", slog.Int64("duration_ms", durMS))
			}()
		})
	}

	servers := bootstrap.NewHTTPServers(apiCfg, asm, logger)
	httpErr := servers.StartAndServe(ctx, logger, func() {
		if stopSignals != nil {
			stopSignals()
		}
		startWorkerDrain()
	})

	startWorkerDrain()
	<-workerDone
	stopBG()
	return errors.Join(httpErr, workerStopErr)
}

func assembleOSSAPIAssembly(
	apiCfg bootstrap.APIConfig,
	cfg bootstrap.AllInOneConfig,
	logger *slog.Logger,
	deps *ossRuntimeDeps,
) (*bootstrap.Assembly, error) {
	return bootstrap.AssembleWithExtension(
		apiCfg,
		bootstrap.InfraDeps{
			Pool:           deps.pool,
			AdminROPool:    deps.adminROPool,
			AdminRWPool:    deps.adminRWPool,
			WorkerPool:     deps.workerPool,
			SystemReader:   deps.systemReader(),
			Redis:          deps.redisClient,
			Storage:        deps.storageClient,
			Enqueuer:       deps.enqueuer,
			Logger:         logger,
			ReadyChecks:    deps.readyChecks,
			Env:            cfg.Env,
			Worker:         &cfg.Worker,
			MeterProvider:  deps.mp,
			TracerProvider: deps.tp,
		},
		bootstrap.Extension{},
	)
}

func startOSSWorkerClient(
	ctx context.Context,
	pool *db.Pool,
	reg *jobs.Registry,
	cfg jobs.WorkerConfig,
) (*jobs.Client, error) {
	workerClient, err := jobs.NewWorkerClient(pool, reg, cfg)
	if err != nil {
		return nil, err
	}
	if startErr := workerClient.Start(context.WithoutCancel(ctx)); startErr != nil {
		return nil, startErr
	}
	return workerClient, nil
}

func buildOSSWorkerInfraDeps(
	cfg bootstrap.WorkerProcessConfig,
	logger *slog.Logger,
	deps *ossRuntimeDeps,
	enqueuer jobs.Enqueuer,
) bootstrap.InfraDeps {
	return bootstrap.InfraDeps{
		Pool:           deps.effectiveWorkerPool(),
		WorkerPool:     deps.workerPool,
		AdminROPool:    deps.adminROPool,
		AdminRWPool:    deps.adminRWPool,
		SystemReader:   deps.systemReader(),
		Redis:          deps.redisClient,
		Storage:        deps.storageClient,
		Enqueuer:       enqueuer,
		Logger:         logger,
		Env:            cfg.Env,
		Worker:         &cfg.Worker,
		I18N:           &cfg.I18N,
		IAM:            &cfg.IAM,
		Notifications:  &cfg.Notifications,
		MeterProvider:  deps.mp,
		TracerProvider: deps.tp,
	}
}

func assembleOSSWorkerAssembly(cfg bootstrap.AllInOneConfig, logger *slog.Logger, deps *ossRuntimeDeps) (*bootstrap.WorkerAssembly, error) {
	workerPool := deps.effectiveWorkerPool()
	workerEnqueuer, err := jobs.NewEnqueuer(workerPool)
	if err != nil {
		return nil, err
	}
	return bootstrap.AssembleWorkers(buildOSSWorkerInfraDeps(cfg.ToWorkerProcessConfig(), logger, deps, workerEnqueuer))
}

func startOSSBackgroundCollectors(
	ctx context.Context,
	wg *sync.WaitGroup,
	asm *bootstrap.Assembly,
	workerReg *jobs.Registry,
	deps *ossRuntimeDeps,
	logger *slog.Logger,
) {
	lagCollector := jobs.NewQueueLagCollector(
		deps.effectiveWorkerPool(),
		workerReg,
		jobs.DefaultQueueLagPollInterval,
		logger,
		jobs.WithQueueLagMeterProvider(deps.mp),
	)
	wg.Go(func() {
		defer telemetry.RecoverGoroutine(ctx, logger, "oss.queue_lag")
		if runErr := lagCollector.Run(ctx); runErr != nil && !errors.Is(runErr, context.Canceled) {
			logger.WarnContext(ctx, "queue_lag_collector_stopped", slog.String("error", runErr.Error()))
		}
	})
	wg.Go(func() {
		defer telemetry.RecoverGoroutine(ctx, logger, "oss.metrics_collectors")
		if runErr := asm.RunMetrics(ctx); runErr != nil && !errors.Is(runErr, context.Canceled) {
			logger.WarnContext(ctx, "oss_metrics_collectors_stopped", slog.String("error", runErr.Error()))
		}
	})
	wg.Go(func() {
		defer telemetry.RecoverGoroutine(ctx, logger, "oss.background_runners")
		if runErr := asm.RunBackground(ctx); runErr != nil && !errors.Is(runErr, context.Canceled) {
			logger.WarnContext(ctx, "oss_background_runners_stopped", slog.String("error", runErr.Error()))
		}
	})
}
