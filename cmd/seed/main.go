//go:build devseed

// Command seed runs OSS database migrations and populates deterministic idempotent IAM and Audit development fixtures.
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
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func main() {
	cfgPath := flag.String("config", "deploy/dev/configs/oss.yaml", "path to OSS YAML configuration file")
	flag.Parse()

	bootLogger := telemetry.NewLogger(os.Stdout, slog.LevelInfo)
	if err := run(*cfgPath); err != nil {
		bootLogger.Error("seed_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(cfgPath string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{cfgPath}, "MEMOH_")
	if err != nil {
		return err
	}
	if !cfg.IsDevEnv() {
		return errors.New("seed refused: devseed may only run in local, dev, or test environments")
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

	if err := bootstrap.RunMigrations(ctx, cfg.Migrator); err != nil {
		return err
	}

	pool, err := db.Open(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer pool.Close()

	asm := bootstrap.Assemble(cfg.ToAPIConfig(), bootstrap.InfraDeps{
		Pool:   pool,
		Logger: logger,
	})

	seeded, err := asm.IAM.Seed(ctx)
	if err != nil {
		return err
	}

	auditEvt, err := asm.Audit.SeedDemoEvent(ctx, seeded.Team.ID.UUID(), seeded.User.ID.UUID(), seeded.Team.Slug)
	if err != nil {
		return err
	}

	logger.Info("oss_devseed_completed",
		slog.String("user_id", seeded.User.ID.String()),
		slog.String("email", seeded.User.Email),
		slog.String("team_id", seeded.Team.ID.String()),
		slog.String("team_slug", seeded.Team.Slug),
		slog.String("audit_event_id", auditEvt.ID.String()),
	)
	return nil
}
