package bootstrap_test

import (
	"net/http/httptest"
	"slices"
	"testing"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	sitev1 "github.com/felinics/memoh/v2/gen/proto/memoh/site/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/site/v1/sitev1connect"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

type siteFeatureStub struct {
	features []string
}

func (s siteFeatureStub) SiteFeatures() []string {
	return s.features
}

func TestSiteMetaErrorTrackingVisibilityAndFallbacks(t *testing.T) {
	t.Parallel()

	// Private backend SentryDSN must NEVER be exposed when ClientSentryDSN is empty.
	privateOnlyCfg := bootstrap.DefaultAPIConfig()
	privateOnlyCfg.Telemetry.SentryDSN = config.NewSecret("https://backendsecret@sentry.example.com/1")
	if meta := bootstrap.BuildSiteConfig(privateOnlyCfg); meta.ErrorTracking != nil {
		t.Fatalf("expected ErrorTracking=nil when ClientSentryDSN is empty, got %+v", meta.ErrorTracking)
	}

	// Populated ClientSentryDSN advertises ErrorTrackingConfig via SiteService.GetSiteMeta.
	pubCfg := bootstrap.DefaultAPIConfig()
	pubCfg.Env = "staging"
	pubCfg.Telemetry.ClientSentryDSN = "https://clientpub@sentry.example.com/2"
	pubCfg.Telemetry.SentryRelease = "2.0.0-rc1"
	pubCfg.Telemetry.SentrySampleRate = 0.25

	asm, err := bootstrap.BuildOfflineRoutersAndWorkers(pubCfg)
	if err != nil {
		t.Fatalf("BuildOfflineRoutersAndWorkers: %v", err)
	}
	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		asm.PublicRouter,
		pubCfg.Edge,
		bootstrap.NewPublicAuthenticator(pubCfg, nil),
		nil,
	))
	pubSrv.Start()

	siteClient := sitev1connect.NewSiteServiceClient(pubSrv.Client(), pubSrv.URL)
	resp, err := siteClient.GetSiteMeta(t.Context(), connect.NewRequest(&sitev1.GetSiteMetaRequest{}))
	if err != nil {
		t.Fatalf("SiteService.GetSiteMeta failed: %v", err)
	}
	et := resp.Msg.GetErrorTracking()
	if et == nil {
		t.Fatal("expected non-nil ErrorTracking in GetSiteMetaResponse")
	}
	if et.GetDsn() != "https://clientpub@sentry.example.com/2" ||
		et.GetEnvironment() != "staging" ||
		et.GetRelease() != "2.0.0-rc1" ||
		et.GetSampleRate() != 0.25 {
		t.Fatalf("unexpected ErrorTrackingConfig: %+v", et)
	}
}

func TestBuildSiteConfigReflectsAdmissionAndWebAuthnConfig(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.IAM.AdmissionMode = iampub.AdmissionWaitlist
	meta := bootstrap.BuildSiteConfig(cfg)
	if !meta.WaitlistEnabled {
		t.Fatal("expected WaitlistEnabled=true when IAM admission_mode is WAITLIST")
	}
	if !slices.Contains(meta.AuthMethods, "passkey") {
		t.Fatalf("expected passkey in AuthMethods when WebAuthn is configured, got %v", meta.AuthMethods)
	}

	cfg.IAM.AdmissionMode = iampub.AdmissionInviteOnly
	cfg.IAM.WebAuthn = iam.WebAuthnConfig{}
	disabledMeta := bootstrap.BuildSiteConfig(cfg)
	if disabledMeta.WaitlistEnabled {
		t.Fatal("expected WaitlistEnabled=false when IAM admission_mode is INVITE_ONLY")
	}
	if slices.Contains(disabledMeta.AuthMethods, "passkey") {
		t.Fatalf("expected passkey omitted from AuthMethods when WebAuthn is disabled, got %v", disabledMeta.AuthMethods)
	}
}

func TestSiteMetaAggregatesModuleSiteFeaturesAndDynamicWaitlistFlag(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.IAM.AdmissionMode = iampub.AdmissionWaitlist
	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{
		SiteEdition: "cloud",
		Modules:     []any{siteFeatureStub{features: []string{"billing", "deployments"}}},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}
	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		asm.PublicRouter,
		cfg.Edge,
		bootstrap.NewPublicAuthenticator(cfg, nil),
		nil,
	))
	pubSrv.Start()

	siteClient := sitev1connect.NewSiteServiceClient(pubSrv.Client(), pubSrv.URL)
	resp, err := siteClient.GetSiteMeta(t.Context(), connect.NewRequest(&sitev1.GetSiteMetaRequest{}))
	if err != nil {
		t.Fatalf("GetSiteMeta: %v", err)
	}
	if resp.Msg.GetEdition() != "cloud" {
		t.Fatalf("edition = %q, want cloud", resp.Msg.GetEdition())
	}
	if !resp.Msg.GetCapabilities().GetWaitlistEnabled() {
		t.Fatal("expected WaitlistEnabled=true from YAML iam.admission_mode=WAITLIST flag default")
	}
	if !slices.Equal(resp.Msg.GetCapabilities().GetFeatures(), []string{"billing", "deployments"}) {
		t.Fatalf("features = %v, want [billing deployments]", resp.Msg.GetCapabilities().GetFeatures())
	}
}
