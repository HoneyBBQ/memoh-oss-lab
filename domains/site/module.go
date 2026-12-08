package site

import (
	"context"
	"slices"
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
	// ResolveFeatures optionally transforms the merged feature list dynamically per request using the resolved AdmissionMode.
	ResolveFeatures func(context.Context, sitepub.AdmissionMode, []string) []string
	// WaitlistEnabled optionally overrides static Config.WaitlistEnabled dynamically per request.
	WaitlistEnabled func(context.Context) bool
	// AdmissionMode optionally overrides static Config.AdmissionMode dynamically per request.
	AdmissionMode func(context.Context) sitepub.AdmissionMode
	// NeedsInitialSetup dynamically reports whether a single-tenant deployment is awaiting initial owner setup.
	NeedsInitialSetup func(context.Context) (bool, error)
	// MeterProvider optionally overrides the OpenTelemetry MeterProvider used for site discovery metrics.
	MeterProvider metric.MeterProvider
}

// Module is the thin composition facade for the site capability discovery domain.
type Module struct {
	svc     *meta.Service
	handler *transport.Handler
}

// New constructs a standalone site Module, applying DefaultConfig fallbacks for omitted edition and locale fields.
// Empty AuthMethods are preserved verbatim and never fabricated.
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

	baseMeta := sitepub.Meta{
		Edition:          edition,
		CellID:           cfg.CellID,
		DefaultLocale:    defaultLocale,
		SupportedLocales: supportedLocales,
		Capabilities: sitepub.Capabilities{
			WaitlistEnabled: cfg.WaitlistEnabled,
			AuthMethods:     slices.Clone(cfg.AuthMethods),
			Features:        cfg.Features,
			TenancyMode:     cfg.TenancyMode,
			AdmissionMode:   cfg.AdmissionMode,
		},
		ErrorTracking: cfg.ErrorTracking,
	}

	recorder := metrics.NewRecorder(deps.MeterProvider)
	svc := meta.NewService(baseMeta, meta.Options{
		ExtraFeatures:     deps.Features,
		ResolveFeatures:   deps.ResolveFeatures,
		WaitlistEnabled:   deps.WaitlistEnabled,
		AdmissionMode:     deps.AdmissionMode,
		NeedsInitialSetup: deps.NeedsInitialSetup,
		Metrics:           recorder,
	})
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
