package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"connectrpc.com/grpcreflect"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/felinics/memoh/v2/db/migrations"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

// HTTPServers bundles the three physically isolated listeners of the API process and optional diagnostics listener.
type HTTPServers struct {
	Public      *http.Server
	Admin       *http.Server
	InternalRPC *http.Server
	Pprof       *http.Server
	asm         *Assembly
	publicCfg   httpkit.ServerConfig
	adminCfg    httpkit.ServerConfig
	rpcCfg      httpkit.ServerConfig
	pprofSrv    *httpkit.ManagedServer
}

// NewHTTPServers constructs the public (:18080), admin (:18081), internal ConnectRPC H2C (:19090),
// and optional fail-closed diagnostics pprof servers with all ServerConfig, EdgeConfig, reflection,
// trusted proxy CIDRs, OTel, and SharedSecret fields wired strictly from explicit configuration.
func NewHTTPServers(cfg APIConfig, asm *Assembly, logger *slog.Logger) HTTPServers {
	if asm == nil {
		asm = &Assembly{}
	}
	mountReflectionIfEnabled(cfg.PublicHTTP.GRPCReflectionEnabled, asm.PublicRegistrar, asm.PublicRouter)
	mountReflectionIfEnabled(cfg.AdminHTTP.GRPCReflectionEnabled, asm.AdminRegistrar, asm.AdminRouter)
	mountReflectionIfEnabled(cfg.InternalRPC.HTTP.GRPCReflectionEnabled, asm.InternalRegistrar, asm.InternalRouter)

	var (
		resolver      iampub.CredentialResolver
		staffResolver iampub.StaffSessionResolver
	)
	if asm.IAM != nil {
		resolver = asm.IAM.CredentialResolver()
		staffResolver = asm.IAM.StaffSessionResolver()
	}
	localeMatcher := BuildLocaleMatcher(cfg.I18N)
	if asm.LocaleMatcher != nil {
		localeMatcher = asm.LocaleMatcher
	}

	otelOpts := edgeOTelOptions(asm)
	pubEdge := cfg.Edge
	pubEdge.LocaleMatcher = localeMatcher
	publicHandler := httpkit.EdgeMiddleware(routerOrProbes(asm.PublicRouter), pubEdge, NewPublicAuthenticator(cfg, resolver), logger, otelOpts...)

	adminEdge := httpkit.DefaultEdgeConfig()
	adminEdge.LocaleMatcher = localeMatcher
	adminEdge.TrustedOrigins = adminTrustedOrigins(cfg.IAM.AdminFrontendBaseURL)
	adminEdge.TrustedProxyCIDRs = slices.Clone(cfg.Edge.TrustedProxyCIDRs)
	adminEdge.AllowLocalPlainHTTP = cfg.Edge.AllowLocalPlainHTTP
	adminHandler := httpkit.EdgeMiddleware(routerOrProbes(asm.AdminRouter), adminEdge, NewAdminAuthenticator(cfg, staffResolver), logger, otelOpts...)

	pprofManaged, pprofHTTP := optionalPprofServer(cfg.Diagnostics)
	return HTTPServers{
		Public:      httpkit.NewHTTPServer(cfg.PublicHTTP, withExplicitBearer(withMFATicketCookies(publicHandler)), false),
		Admin:       httpkit.NewHTTPServer(cfg.AdminHTTP, withExplicitBearer(adminHandler), false),
		InternalRPC: httpkit.NewHTTPServer(cfg.InternalRPC.HTTP, httpkit.InternalEdgeMiddleware(routerOrProbes(asm.InternalRouter), logger), true),
		Pprof:       pprofHTTP,
		asm:         asm,
		publicCfg:   cfg.PublicHTTP,
		adminCfg:    cfg.AdminHTTP,
		rpcCfg:      cfg.InternalRPC.HTTP,
		pprofSrv:    pprofManaged,
	}
}

// RunMigrations executes Goose SQL migrations (Pattern A unified primary OLTP schema)
// and River queue schema migrations using isolated MigrateConfig credentials.
func RunMigrations(ctx context.Context, mainMig db.MigrateConfig) error {
	if err := db.MigrateUp(ctx, mainMig, migrations.FS, "."); err != nil {
		return fmt.Errorf("migrate primary sql: %w", err)
	}
	if err := jobs.MigrateWithConfig(ctx, mainMig); err != nil {
		return fmt.Errorf("migrate river schema: %w", err)
	}
	return nil
}

// StartAndServe starts all configured HTTP servers (including optional pprof diagnostics)
// and drains/shuts them down gracefully via httpkit.RunServers.
func (s HTTPServers) StartAndServe(ctx context.Context, logger *slog.Logger, onDrain func()) error {
	managed := []httpkit.ManagedServer{
		{Name: "public_http", Config: s.publicCfg, Server: s.Public},
		{Name: "admin_http", Config: s.adminCfg, Server: s.Admin},
		{Name: "internal_rpc", Config: s.rpcCfg, Server: s.InternalRPC},
	}
	if s.pprofSrv != nil {
		managed = append(managed, *s.pprofSrv)
	}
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
		managed...,
	)
}

func mountReflectionIfEnabled(enabled bool, reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if !enabled || reg == nil || router == nil {
		return
	}
	if slices.Contains(router.ConnectPrefixes(), "/"+grpcreflect.ReflectV1ServiceName+"/") {
		return
	}
	reg.MountReflection(router)
}

func optionalPprofServer(cfg httpkit.DiagnosticsConfig) (*httpkit.ManagedServer, *http.Server) {
	srv, ok := httpkit.NewPprofManagedServer(cfg)
	if !ok {
		return nil, nil
	}
	return &srv, srv.Server
}

func routerOrProbes(router *httpkit.Router) *httpkit.Router {
	if router == nil {
		router = httpkit.NewRouter()
		router.RegisterProbes()
	}
	return router
}

func adminTrustedOrigins(adminFrontendBaseURL string) []string {
	if origin, err := httpkit.ParseOrigin(adminFrontendBaseURL); err == nil {
		return []string{origin}
	}
	return nil
}

func edgeOTelOptions(asm *Assembly) []otelhttp.Option {
	if asm == nil {
		return nil
	}
	var opts []otelhttp.Option
	if asm.meterProvider != nil {
		opts = append(opts, otelhttp.WithMeterProvider(asm.meterProvider))
	}
	if asm.tracerProvider != nil {
		opts = append(opts, otelhttp.WithTracerProvider(asm.tracerProvider))
	}
	return opts
}
