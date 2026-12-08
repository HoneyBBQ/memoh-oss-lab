package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"connectrpc.com/grpcreflect/v2"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/felinics/memoh/v2/db/migrations"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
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

// NewHTTPServers constructs the public (:18080) listener, optional admin (:18081) and internal ConnectRPC H2C (:19090)
// listeners (only when enabled in cfg), and optional fail-closed diagnostics pprof server with all ServerConfig,
// EdgeConfig, reflection, trusted proxy CIDRs, OTel, and SharedSecret fields wired strictly from explicit configuration.
func NewHTTPServers(cfg APIConfig, asm *Assembly, logger *slog.Logger) HTTPServers {
	if asm == nil {
		asm = &Assembly{}
	}
	mountEnabledReflections(cfg, asm)

	resolver, staffResolver, pubAuthOpts := resolveServerAuthenticators(asm)
	localeMatcher := resolveServerLocaleMatcher(cfg, asm)
	otelOpts := edgeOTelOptions(asm)
	allowPrivatePlain := cfg.Security.IsPrivateNetwork()

	pubEdge := cfg.Edge
	pubEdge.LocaleMatcher = localeMatcher
	pubEdge.AllowPrivateNetworkPlainHTTP = allowPrivatePlain
	publicHandler := httpkit.EdgeMiddleware(routerOrProbes(asm.PublicRouter), pubEdge, NewPublicAuthenticator(cfg, resolver, pubAuthOpts...), logger, otelOpts...)

	adminSrv := buildOptionalAdminServer(cfg, asm, staffResolver, localeMatcher, allowPrivatePlain, logger, otelOpts)
	var internalSrv *http.Server
	if cfg.InternalRPC.Enabled {
		internalSrv = httpkit.NewHTTPServer(cfg.InternalRPC.HTTP, httpkit.InternalEdgeMiddleware(routerOrProbes(asm.InternalRouter), logger), true)
	}

	pprofManaged, pprofHTTP := optionalPprofServer(cfg.Diagnostics)
	return HTTPServers{
		Public:      httpkit.NewHTTPServer(cfg.PublicHTTP, withExplicitBearer(withMFATicketCookies(publicHandler)), false),
		Admin:       adminSrv,
		InternalRPC: internalSrv,
		Pprof:       pprofHTTP,
		asm:         asm,
		publicCfg:   cfg.PublicHTTP,
		adminCfg:    cfg.AdminHTTP.ServerConfig,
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

// StartAndServe starts all enabled HTTP servers (including optional pprof diagnostics)
// and drains/shuts them down gracefully via httpkit.RunServers.
func (s HTTPServers) StartAndServe(ctx context.Context, logger *slog.Logger, onDrain func()) error {
	managed := []httpkit.ManagedServer{
		{Name: "public_http", Config: s.publicCfg, Server: s.Public},
	}
	if s.Admin != nil {
		managed = append(managed, httpkit.ManagedServer{Name: "admin_http", Config: s.adminCfg, Server: s.Admin})
	}
	if s.InternalRPC != nil {
		managed = append(managed, httpkit.ManagedServer{Name: "internal_rpc", Config: s.rpcCfg, Server: s.InternalRPC})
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

func mountEnabledReflections(cfg APIConfig, asm *Assembly) {
	mountReflectionIfEnabled(cfg.PublicHTTP.GRPCReflectionEnabled, asm.PublicRegistrar, asm.PublicRouter)
	if cfg.AdminHTTP.Enabled {
		mountReflectionIfEnabled(cfg.AdminHTTP.GRPCReflectionEnabled, asm.AdminRegistrar, asm.AdminRouter)
	}
	if cfg.InternalRPC.Enabled {
		mountReflectionIfEnabled(cfg.InternalRPC.HTTP.GRPCReflectionEnabled, asm.InternalRegistrar, asm.InternalRouter)
	}
}

func resolveServerAuthenticators(asm *Assembly) (iampub.CredentialResolver, iampub.StaffSessionResolver, []PublicAuthOption) {
	if asm == nil || asm.IAM == nil {
		return nil, nil, nil
	}
	return asm.IAM.CredentialResolver(), asm.IAM.StaffSessionResolver(), []PublicAuthOption{
		WithDefaultTeamResolver(asm.IAM.DefaultTeamID),
	}
}

func resolveServerLocaleMatcher(cfg APIConfig, asm *Assembly) *i18n.Matcher {
	if asm != nil && asm.LocaleMatcher != nil {
		return asm.LocaleMatcher
	}
	return BuildLocaleMatcher(cfg.I18N)
}

func buildOptionalAdminServer(
	cfg APIConfig,
	asm *Assembly,
	staffResolver iampub.StaffSessionResolver,
	localeMatcher *i18n.Matcher,
	allowPrivatePlain bool,
	logger *slog.Logger,
	otelOpts []otelhttp.Option,
) *http.Server {
	if !cfg.AdminHTTP.Enabled {
		return nil
	}
	adminEdge := httpkit.DefaultEdgeConfig()
	adminEdge.LocaleMatcher = localeMatcher
	adminEdge.TrustedOrigins = adminTrustedOrigins(cfg.IAM.AdminFrontendBaseURL)
	adminEdge.TrustedProxyCIDRs = slices.Clone(cfg.Edge.TrustedProxyCIDRs)
	adminEdge.AllowLocalPlainHTTP = cfg.Edge.AllowLocalPlainHTTP
	adminEdge.AllowPrivateNetworkPlainHTTP = allowPrivatePlain
	adminHandler := httpkit.EdgeMiddleware(routerOrProbes(asm.AdminRouter), adminEdge, NewAdminAuthenticator(cfg, staffResolver), logger, otelOpts...)
	return httpkit.NewHTTPServer(cfg.AdminHTTP.ServerConfig, withExplicitBearer(adminHandler), false)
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
