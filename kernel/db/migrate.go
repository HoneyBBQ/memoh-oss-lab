package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/felinics/memoh/v2/kernel/config"
)

// MigrateConfig configures schema migration credentials and DDL timeouts isolated from runtime pools.
type MigrateConfig struct {
	DSN              config.Secret `json:"dsn"`
	ConnectTimeout   time.Duration `json:"connect_timeout"`
	LockTimeout      time.Duration `json:"lock_timeout"`
	StatementTimeout time.Duration `json:"statement_timeout"`
}

// DefaultMigrateConfig returns safe connection, lock, and statement timeouts for DDL migrations.
func DefaultMigrateConfig() MigrateConfig {
	return MigrateConfig{
		ConnectTimeout:   10 * time.Second,
		LockTimeout:      15 * time.Second,
		StatementTimeout: 5 * time.Minute,
	}
}

// Validate enforces required migration DSN and positive DDL timeout bounds.
func (c MigrateConfig) Validate() error {
	var errs []error
	if c.DSN.IsEmpty() {
		errs = append(errs, errors.New("db: migrate dsn is required"))
	}
	if c.ConnectTimeout <= 0 {
		errs = append(errs, errors.New("db: migrate connect_timeout must be positive"))
	}
	if c.LockTimeout < time.Millisecond {
		errs = append(errs, errors.New("db: migrate lock_timeout must be >= 1ms"))
	}
	if c.StatementTimeout < time.Millisecond {
		errs = append(errs, errors.New("db: migrate statement_timeout must be >= 1ms"))
	}
	return errors.Join(errs...)
}

func buildMigrateConnConfig(cfg MigrateConfig) (*pgx.ConnConfig, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	connCfg, err := pgx.ParseConfig(cfg.DSN.ExposeSecret())
	if err != nil {
		return nil, fmt.Errorf("db: parse migrator dsn: %w", err)
	}
	connCfg.ConnectTimeout = cfg.ConnectTimeout
	if connCfg.RuntimeParams == nil {
		connCfg.RuntimeParams = make(map[string]string, 2)
	}
	connCfg.RuntimeParams["lock_timeout"] = strconv.FormatInt(cfg.LockTimeout.Milliseconds(), 10)
	connCfg.RuntimeParams["statement_timeout"] = strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10)
	return connCfg, nil
}

func resolveMigrationsFS(migrationsFS fs.FS, dir string) (fs.FS, error) {
	cleaned := strings.TrimSpace(dir)
	if cleaned == "" || cleaned == "." {
		return migrationsFS, nil
	}
	subFS, err := fs.Sub(migrationsFS, cleaned)
	if err != nil {
		return nil, fmt.Errorf("db: sub migrations fs %q: %w", dir, err)
	}
	return subFS, nil
}

// MigrateUp runs standard goose UTC-timestamp SQL migrations with out-of-order support (-allow-missing)
// using the default goose_db_version history table so parallel feature branches can merge safely.
func MigrateUp(ctx context.Context, cfg MigrateConfig, migrationsFS fs.FS, dir string) error {
	return MigrateUpWithTable(ctx, cfg, migrationsFS, dir, "")
}

// MigrateUpWithTable runs goose UTC-timestamp SQL migrations with out-of-order support,
// tracking applied versions in tableName when non-empty (or default goose_db_version when empty).
func MigrateUpWithTable(ctx context.Context, cfg MigrateConfig, migrationsFS fs.FS, dir, tableName string) error {
	connCfg, err := buildMigrateConnConfig(cfg)
	if err != nil {
		return err
	}
	subFS, err := resolveMigrationsFS(migrationsFS, dir)
	if err != nil {
		return err
	}

	sqlDB := stdlib.OpenDB(*connCfg)
	defer func() { _ = sqlDB.Close() }()

	opts := []goose.ProviderOption{
		goose.WithAllowOutofOrder(true),
	}
	if tableName != "" {
		opts = append(opts, goose.WithTableName(tableName))
	}

	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		sqlDB,
		subFS,
		opts...,
	)
	if err != nil {
		return fmt.Errorf("db: create goose provider for %q: %w", dir, err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("db: goose up %q: %w", dir, err)
	}
	return nil
}
