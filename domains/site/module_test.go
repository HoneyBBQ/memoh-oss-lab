package site_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"

	"connectrpc.com/connect"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	sitev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1/sitev1connect"
	"github.com/felinics/memoh/v2/domains/site"
	sitepub "github.com/felinics/memoh/v2/domains/site/public"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

func TestSiteModuleAnnotationsCapabilitiesFeaturesAndNoBillingEnabledField(t *testing.T) {
	t.Parallel()

	// Verify SiteCapabilities proto schema exposes features and has ZERO billing_enabled field.
	capDesc := (&sitev1.SiteCapabilities{}).ProtoReflect().Descriptor()
	if capDesc.Fields().ByName("features") == nil {
		t.Fatal("expected memoh.site.v1.SiteCapabilities.features field")
	}
	if capDesc.Fields().ByName("billing_enabled") != nil {
		t.Fatal("memoh.site.v1.SiteCapabilities must not define legacy billing_enabled field")
	}

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	dynamicWaitlist := true
	cfg := site.DefaultConfig()
	cfg.AuthMethods = []string{"email_otp", "passkey", "email_otp"}
	cfg.Features = []string{"audit", "self_hosted"}
	cfg.ErrorTracking = &sitepub.ErrorTrackingConfig{
		DSN:         "https://public@err.example.com/1",
		Environment: "prod",
		Release:     "v2.1.0",
		SampleRate:  0.5,
	}

	mod := site.New(cfg, site.Dependencies{
		Features:        []string{"support", "audit"},
		WaitlistEnabled: func(context.Context) bool { return dynamicWaitlist },
		MeterProvider:   mp,
	})
	t.Cleanup(func() { _ = mod.Close() })

	// Mounting onto PLANE_CUSTOMER registrar passes ValidateAllAnnotated with exact 4-axis policy.
	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	pubRouter := httpkit.NewRouter()
	mod.RegisterPublic(pubReg, pubRouter)

	if err := pubReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("ValidateAllAnnotated failed: %v", err)
	}
	procs := pubReg.Procedures()
	if len(procs) != 1 {
		t.Fatalf("mounted procedures = %d, want 1", len(procs))
	}
	metaProc := procs[0]
	if sitev1connect.SiteServiceGetSiteMetaProcedure != "/memoh.site.v1.SiteService/GetSiteMeta" {
		t.Fatalf("SiteServiceGetSiteMetaProcedure = %q, want %q", sitev1connect.SiteServiceGetSiteMetaProcedure, "/memoh.site.v1.SiteService/GetSiteMeta")
	}
	if metaProc.Procedure != sitev1connect.SiteServiceGetSiteMetaProcedure ||
		metaProc.Plane != commonv1.Plane_PLANE_CUSTOMER ||
		metaProc.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC ||
		metaProc.Scope != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED ||
		metaProc.AllowMachine ||
		metaProc.Permission != "" ||
		!metaProc.Annotated {
		t.Fatalf("unexpected GetSiteMeta procedure metadata: %+v", metaProc)
	}

	// Mounting SiteService (PLANE_CUSTOMER) onto a PLANE_STAFF registrar must fail ValidateAllAnnotated.
	staffReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	mod.RegisterPublic(staffReg, nil)
	if err := staffReg.ValidateAllAnnotated(); err == nil {
		t.Fatal("expected mounting PLANE_CUSTOMER SiteService on PLANE_STAFF registrar to fail validation")
	}

	// Anonymous ConnectRPC call succeeds and returns normalized capabilities and features.
	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(pubRouter, httpkit.DefaultEdgeConfig(), nil, nil))
	srv.Start()

	cli := sitev1connect.NewSiteServiceClient(srv.Client(), srv.URL)
	resp, err := cli.GetSiteMeta(t.Context(), connect.NewRequest(&sitev1.GetSiteMetaRequest{}))
	if err != nil {
		t.Fatalf("GetSiteMeta RPC failed: %v", err)
	}

	msg := resp.Msg
	if msg.GetEdition() != site.DefaultEdition {
		t.Fatalf("Edition = %q, want %q", msg.GetEdition(), site.DefaultEdition)
	}
	if msg.GetCellId() != "" {
		t.Fatalf("CellId = %q, want empty in standalone OSS mode", msg.GetCellId())
	}
	if !msg.GetCapabilities().GetWaitlistEnabled() {
		t.Fatal("expected dynamic WaitlistEnabled=true")
	}
	wantAuth := []string{"email_otp", "passkey"}
	if !slices.Equal(msg.GetCapabilities().GetAuthMethods(), wantAuth) {
		t.Fatalf("AuthMethods = %v, want %v", msg.GetCapabilities().GetAuthMethods(), wantAuth)
	}
	wantFeatures := []string{"audit", "self_hosted", "support"}
	if !slices.Equal(msg.GetCapabilities().GetFeatures(), wantFeatures) {
		t.Fatalf("Features = %v, want %v", msg.GetCapabilities().GetFeatures(), wantFeatures)
	}
	if msg.GetErrorTracking().GetDsn() != "https://public@err.example.com/1" || msg.GetErrorTracking().GetSampleRate() != 0.5 {
		t.Fatalf("unexpected ErrorTracking: %+v", msg.GetErrorTracking())
	}

	// Dynamic waitlist change reflects immediately on subsequent calls.
	dynamicWaitlist = false
	directMeta, err := mod.GetSiteMeta(t.Context())
	if err != nil {
		t.Fatalf("Module.GetSiteMeta failed: %v", err)
	}
	if directMeta.Capabilities.WaitlistEnabled {
		t.Fatal("expected updated dynamic WaitlistEnabled=false")
	}

	// Verify site.meta.requests counter recorded 2 calls.
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var gotRequests int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "site.meta.requests" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok && len(sum.DataPoints) > 0 {
					gotRequests = sum.DataPoints[0].Value
				}
			}
		}
	}
	if gotRequests != 2 {
		t.Fatalf("site.meta.requests = %d, want 2", gotRequests)
	}
}
