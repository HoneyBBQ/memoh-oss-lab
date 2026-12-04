package site

import (
	"context"
	"strings"

	"go.opentelemetry.io/otel/metric"

	"github.com/felinics/memoh/v2/domains/site/internal/metrics"
	"github.com/felinics/memoh/v2/domains/site/internal/service/meta"
	"github.com/felinics/memoh/v2/domains/site/internal/transport"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var (
	_ app.PublicMounter    = (*Module)(nil)
	_ app.Closer           = (*Module)(nil)
	_ sitepub.MetaProvider = (*Module)(nil)
)

// Dependencies supplies optional runtime collaborators injected at composition time.
type Dependencies struct {
	// Features lists additional capability identifiers contributed by active modules (e.g. app.Container.SiteFeatures()).
	Features []string
	// WaitlistEnabled optionally overrides static Config.WaitlistEnabled dynamically per request.
	WaitlistEnabled func(context.Context) bool
	// MeterProvider optionally overrides the OpenTelemetry MeterProvider used for site discovery metrics.
	MeterProvider metric.MeterProvider
}

// Module is the thin composition facade for the site capability discovery domain.
type Module struct {
	svc     *meta.Service
	handler *transport.Handler
}

// New constructs a standalone site Module, applying DefaultConfig fallbacks for omitted fields.
func New(cfg Config, deps Dependencies) *Module {
	defaults := DefaultConfig()
	edition := strings.TrimSpace(cfg.Edition)
	if edition == "" {
		edition = defaults.Edition
	}
	defaultLocale := strings.TrimSpace(cfg.DefaultLocale)
	if defaultLocale == "" {
		defaultLocale = defaults.DefaultLocale
	}
	supportedLocales := cfg.SupportedLocales
	if len(supportedLocales) == 0 {
		supportedLocales = defaults.SupportedLocales
	}
	authMethods := cfg.AuthMethods
	if len(authMethods) == 0 {
		authMethods = defaults.AuthMethods
	}

	baseMeta := sitepub.Meta{
		Edition:          edition,
		CellID:           cfg.CellID,
		DefaultLocale:    defaultLocale,
		SupportedLocales: supportedLocales,
		Capabilities: sitepub.Capabilities{
			WaitlistEnabled: cfg.WaitlistEnabled,
			AuthMethods:     authMethods,
			Features:        cfg.Features,
		},
		ErrorTracking: cfg.ErrorTracking,
	}

	recorder := metrics.NewRecorder(deps.MeterProvider)
	svc := meta.NewService(baseMeta, deps.Features, deps.WaitlistEnabled, recorder)
	return &Module{
		svc:     svc,
		handler: transport.NewHandler(svc),
	}
}

// RegisterPublic mounts SiteService onto the customer-facing ConnectRPC registrar and HTTP router.
func (m *Module) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if m == nil || m.handler == nil {
		return
	}
	m.handler.RegisterPublic(reg, router)
}

// GetSiteMeta resolves the current public deployment capability metadata snapshot.
func (m *Module) GetSiteMeta(ctx context.Context) (sitepub.Meta, error) {
	if m == nil || m.svc == nil {
		return sitepub.Meta{}, nil
	}
	return m.svc.GetSiteMeta(ctx)
}

// Close satisfies app.Closer for uniform LIFO container shutdown.
func (m *Module) Close() error {
	return nil
}
