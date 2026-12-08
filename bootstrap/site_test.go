package bootstrap_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"connectrpc.com/connect"

	sitev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1/sitev1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

type siteFeatureStub struct {
	features []string
}

type siteIdentityProviderStub struct {
	name  string
	plane iamspi.IdentityPlane
}

func (s siteFeatureStub) SiteFeatures() []string {
	return s.features
}

func (p siteIdentityProviderStub) Name() string                { return p.name }
func (p siteIdentityProviderStub) Plane() iamspi.IdentityPlane { return p.plane }
func (p siteIdentityProviderStub) CallbackMethod() string      { return http.MethodGet }
func (p siteIdentityProviderStub) AllowsCrossSitePost() bool   { return false }
func (p siteIdentityProviderStub) AuthoritativeEmail() bool    { return true }
func (p siteIdentityProviderStub) AllowsAutoLink() bool        { return true }
func (p siteIdentityProviderStub) AllowedAuthorizeOrigins() []string {
	return []string{"https://idp.example"}
}

func (p siteIdentityProviderStub) ExtractCallbackHints(map[string]string) map[string]string {
	return nil
}

func (p siteIdentityProviderStub) AuthURL(context.Context, string, string, string) (string, error) {
	return "https://idp.example/auth", nil
}

func (p siteIdentityProviderStub) Exchange(context.Context, string, string, string) (iamspi.ExternalAuthIdentity, error) {
	return iamspi.ExternalAuthIdentity{}, nil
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
	cfg.IAM.WebAuthn = iam.WebAuthnConfig{
		RPID:          "app.memoh.example",
		RPDisplayName: "Memoh",
		RPOrigins:     []string{"https://app.memoh.example"},
	}
	cfg.IAM.OAuth.OIDC.Enabled = true
	meta := bootstrap.BuildSiteConfig(cfg)
	if !meta.WaitlistEnabled {
		t.Fatal("expected WaitlistEnabled=true when IAM admission_mode is WAITLIST")
	}
	if meta.TenancyMode != "single_tenant" || meta.AdmissionMode != "WAITLIST" {
		t.Fatalf("unexpected TenancyMode/AdmissionMode: %q / %q", meta.TenancyMode, meta.AdmissionMode)
	}
	for _, want := range []string{"password", "passkey", "oauth_oidc"} {
		if !slices.Contains(meta.AuthMethods, want) {
			t.Fatalf("expected %q in AuthMethods, got %v", want, meta.AuthMethods)
		}
	}

	cfg.IAM.AdmissionMode = iampub.AdmissionInviteOnly
	cfg.IAM.WebAuthn = iam.WebAuthnConfig{}
	cfg.IAM.LocalPassword.Enabled = false
	cfg.IAM.OAuth.OIDC.Enabled = false
	disabledMeta := bootstrap.BuildSiteConfig(cfg)
	if disabledMeta.WaitlistEnabled {
		t.Fatal("expected WaitlistEnabled=false when IAM admission_mode is INVITE_ONLY")
	}
	if len(disabledMeta.AuthMethods) != 0 {
		t.Fatalf("expected empty AuthMethods when all auth methods are disabled, got %v", disabledMeta.AuthMethods)
	}
}

func TestSiteMetaAggregatesModuleSiteFeaturesAndDynamicWaitlistFlag(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.AdminHTTP.Enabled = true
	cfg.IAM.Tenancy.Mode = iampub.TenancyModeMulti
	cfg.IAM.AdmissionMode = iampub.AdmissionWaitlist
	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{
		SiteEdition: "cloud",
		Modules:     []any{siteFeatureStub{features: []string{"billing", "deployments"}}},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })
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
	caps := resp.Msg.GetCapabilities()
	if !caps.GetWaitlistEnabled() ||
		caps.GetAdmissionMode() != sitev1.AdmissionMode_ADMISSION_MODE_WAITLIST ||
		caps.GetTenancyMode() != sitev1.TenancyMode_TENANCY_MODE_MULTI ||
		caps.GetNeedsInitialSetup() {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	for _, wantFeat := range []string{"billing", "deployments", "iam.invite_link", "iam.multi_team", "iam.totp", "iam.waitlist", "notifications.in_app"} {
		if !slices.Contains(caps.GetFeatures(), wantFeat) {
			t.Fatalf("features = %v, missing %q", caps.GetFeatures(), wantFeat)
		}
	}
}

func TestSiteMetaReflectsCustomSPIIdentityProvidersFromIAMRegistry(t *testing.T) {
	t.Parallel()

	cfg := bootstrap.DefaultAPIConfig()
	cfg.IAM.LocalPassword.Enabled = false
	cfg.IAM.WebAuthn = iam.WebAuthnConfig{
		RPID:          "localhost",
		RPDisplayName: "Memoh",
		RPOrigins:     []string{"http://localhost:3000"},
	}
	cfg.IAM.OAuth.Google.Enabled = true
	cfg.IAM.OAuth.Google.ClientID = "google-client-id"
	cfg.IAM.OAuth.Google.ClientSecret = config.NewSecret("google-client-secret")

	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{}, bootstrap.Extension{
		IAM: iamspi.Extension{
			IdentityProviders: []iamspi.IdentityProvider{
				siteIdentityProviderStub{name: "corp_sso", plane: iamspi.IdentityPlaneCustomer},
				siteIdentityProviderStub{name: "staff_only_idp", plane: iamspi.IdentityPlaneStaff},
			},
		},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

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
	wantMethods := []string{"passkey", "oauth_corp_sso", "oauth_google"}
	if got := resp.Msg.GetCapabilities().GetAuthMethods(); !slices.Equal(got, wantMethods) {
		t.Fatalf("GetSiteMeta AuthMethods = %v, want %v", got, wantMethods)
	}
	if slices.Contains(resp.Msg.GetCapabilities().GetAuthMethods(), "email_otp") {
		t.Fatal("GetSiteMeta must never fabricate email_otp when no mailer is configured")
	}
}
