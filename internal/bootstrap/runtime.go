package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/felinics/memoh/v2/db/migrations"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

// RunMigrations executes Goose SQL migrations (Pattern A unified primary OLTP schema)
// and River queue schema migrations using isolated MigrateConfig credentials.
func RunMigrations(ctx context.Context, mainMig db.MigrateConfig) error {
	if err := db.MigrateUp(ctx, mainMig, migrations.FS, "."); err != nil {
		return fmt.Errorf("migrate primary sql: %w", err)
	}
	if err := migrateRiverForConfig(ctx, mainMig); err != nil {
		return fmt.Errorf("migrate river schema: %w", err)
	}
	return nil
}

func migrateRiverForConfig(ctx context.Context, mig db.MigrateConfig) error {
	if err := mig.Validate(); err != nil {
		return err
	}
	poolCfg := db.DefaultPoolConfig()
	poolCfg.DSN = mig.DSN
	poolCfg.MaxConns = 4
	poolCfg.MinConns = 0
	poolCfg.ConnectTimeout = mig.ConnectTimeout
	poolCfg.LockTimeout = mig.LockTimeout
	poolCfg.StatementTimeout = mig.StatementTimeout

	migPool, err := db.Open(ctx, poolCfg)
	if err != nil {
		return err
	}
	defer migPool.Close()
	return jobs.MigrateSchema(ctx, migPool.RawPool())
}

// HTTPServers bundles the three physically isolated listeners of the API process.
type HTTPServers struct {
	Public      *http.Server
	Admin       *http.Server
	InternalRPC *http.Server
	asm         *Assembly
	publicCfg   httpkit.ServerConfig
	adminCfg    httpkit.ServerConfig
	rpcCfg      httpkit.ServerConfig
}

// NewHTTPServers constructs the public (:18080), admin (:18081), and internal ConnectRPC H2C (:19090) servers
// with all ServerConfig, EdgeConfig, OTel, and SharedSecret fields wired.
func NewHTTPServers(cfg APIConfig, asm *Assembly, logger *slog.Logger) HTTPServers {
	publicHandler := httpkit.EdgeMiddleware(
		asm.PublicRouter,
		cfg.Edge,
		NewPublicAuthenticator(cfg, nil),
		logger,
	)
	adminHandler := httpkit.EdgeMiddleware(
		asm.AdminRouter,
		httpkit.DefaultEdgeConfig(),
		NewAdminAuthenticator(cfg, nil),
		logger,
	)

	internalRouter := asm.InternalRouter
	if internalRouter == nil {
		internalRouter = httpkit.NewRouter()
		internalRouter.RegisterProbes()
	}

	return HTTPServers{
		Public:      httpkit.NewHTTPServer(cfg.PublicHTTP, publicHandler, false),
		Admin:       httpkit.NewHTTPServer(cfg.AdminHTTP, adminHandler, false),
		InternalRPC: httpkit.NewHTTPServer(cfg.InternalRPC.HTTP, internalRouter, true),
		asm:         asm,
		publicCfg:   cfg.PublicHTTP,
		adminCfg:    cfg.AdminHTTP,
		rpcCfg:      cfg.InternalRPC.HTTP,
	}
}

// StartAndServe starts all three HTTP servers and drains/shuts them down gracefully via httpkit.RunServers.
func (s HTTPServers) StartAndServe(ctx context.Context, logger *slog.Logger, onDrain func()) error {
	return httpkit.RunServers(
		ctx,
		logger,
		func() {
			if s.asm != nil {
				if s.asm.PublicRouter != nil {
					s.asm.PublicRouter.SetDraining(true)
				}
				if s.asm.AdminRouter != nil {
					s.asm.AdminRouter.SetDraining(true)
				}
				if s.asm.InternalRouter != nil {
					s.asm.InternalRouter.SetDraining(true)
				}
			}
			if onDrain != nil {
				onDrain()
			}
		},
		httpkit.ManagedServer{Name: "public_http", Config: s.publicCfg, Server: s.Public},
		httpkit.ManagedServer{Name: "admin_http", Config: s.adminCfg, Server: s.Admin},
		httpkit.ManagedServer{Name: "internal_rpc", Config: s.rpcCfg, Server: s.InternalRPC},
	)
}
