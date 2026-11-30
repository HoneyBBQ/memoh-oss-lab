// Command memoh-oss runs the self-contained Open-Source Memoh server and River workers in a single binary.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/felinics/memoh/v2/internal/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/quota"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func defaultOSSConfig() bootstrap.AllInOneConfig {
	cfg := bootstrap.DefaultAllInOneConfig()
	cfg.Telemetry = telemetry.DefaultConfig("memoh-oss")
	return cfg
}

func main() {
	cfgPath := flag.String("config", "deploy/dev/configs/oss.yaml", "path to Memoh OSS YAML configuration file")
	flag.Parse()

	bootLogger := telemetry.NewLogger(os.Stdout, slog.LevelInfo)
	if err := run(*cfgPath); err != nil {
		bootLogger.Error("memoh_oss_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(cfgPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(defaultOSSConfig(), []string{cfgPath}, "MEMOH_")
	if err != nil {
		return err
	}

	telRuntime, err := telemetry.Setup(ctx, cfg.Telemetry)
	if err != nil {
		return err
	}
	defer func() { _ = telRuntime.Shutdown(context.WithoutCancel(ctx)) }()

	logger := telRuntime.Logger().With(
		slog.String("env", cfg.Env),
		slog.String("cell_id", cfg.CellID),
	)

	logger.Info("memoh_oss_migrating_database")
	if err := bootstrap.RunMigrations(ctx, cfg.Migrator); err != nil {
		return err
	}

	pool, err := db.Open(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer pool.Close()

	var adminROPool *db.Pool
	if !cfg.AdminDB.DSN.IsEmpty() {
		adminROPool, err = db.Open(ctx, cfg.AdminDB)
		if err != nil {
			return err
		}
		defer adminROPool.Close()
	}

	redisClient, err := redis.Open(cfg.Redis)
	if err != nil {
		return err
	}
	defer func() { _ = redisClient.Close() }()

	enqueuer, err := jobs.NewEnqueuer(pool)
	if err != nil {
		return err
	}

	readyChecks := []httpkit.ReadinessCheck{
		{Name: "db", Check: pool.Ping},
		{Name: "redis", Check: redisClient.Ping},
	}
	if adminROPool != nil {
		readyChecks = append(readyChecks, httpkit.ReadinessCheck{
			Name:  "admin_db",
			Check: adminROPool.Ping,
		})
	}

	apiCfg := cfg.ToAPIConfig()
	asm := bootstrap.AssembleWithExtension(
		apiCfg,
		bootstrap.InfraDeps{
			Pool:        pool,
			AdminROPool: adminROPool,
			Enqueuer:    enqueuer,
			Logger:      logger,
			ReadyChecks: readyChecks,
		},
		bootstrap.Extension{
			QuotaGuard: quota.UnlimitedGuard(),
			UsageMeter: quota.NoopMeter(),
		},
	)

	workerClient, err := jobs.NewWorkerClient(pool, asm.Workers, cfg.Worker)
	if err != nil {
		return err
	}
	if err := workerClient.Start(ctx); err != nil {
		return err
	}

	servers := bootstrap.NewHTTPServers(apiCfg, asm, logger)
	httpErr := servers.StartAndServe(ctx, logger, nil)

	return errors.Join(
		httpErr,
		workerClient.Stop(ctx),
	)
}
