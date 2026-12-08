package federation_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/federation"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	kredis "github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/redis/redistest"
)

type countingRateLimiter struct {
	*redistest.FakeRateLimiter
	counts  map[string]int64
	limits  map[string]int64
	windows map[string]time.Duration
}

type supportRoleContributor struct{}

func (c *countingRateLimiter) Allow(ctx context.Context, key string, limit int64, window time.Duration) (kredis.RateLimitResult, error) {
	if c.counts == nil {
		c.counts = make(map[string]int64)
		c.limits = make(map[string]int64)
		c.windows = make(map[string]time.Duration)
	}
	res, err := c.FakeRateLimiter.Allow(ctx, key, limit, window)
	if err != nil || !res.Allowed {
		return res, err
	}
	c.limits[key] = limit
	c.windows[key] = window
	c.counts[key]++
	if c.counts[key] > limit {
		return kredis.RateLimitResult{Allowed: false, Remaining: 0, RetryAfter: window}, nil
	}
	return kredis.RateLimitResult{Allowed: true, Remaining: limit - c.counts[key]}, nil
}

func (supportRoleContributor) ExtraTeamPermissions(public.Role) []authctx.Permission { return nil }

func (supportRoleContributor) ExtraStaffPermissions(public.StaffRole) []authctx.Permission {
	return nil
}

func (supportRoleContributor) ExtraAccountPermissions() []authctx.Permission      { return nil }
func (supportRoleContributor) SuspendedLifelinePermissions() []authctx.Permission { return nil }

func (supportRoleContributor) ExtraStaffRoles() []iamspi.StaffRoleSpec {
	return []iamspi.StaffRoleSpec{
		{Name: "SUPPORT", Priority: 30, Permissions: []authctx.Permission{authctx.StaffReadOnly, "staff:support:write"}},
	}
}

func TestPolymorphicOAuthDeferredMFALinkStaffRolePriorityBreakGlassWarnAndDeviceRateLimit(t *testing.T) {
	t.Parallel()

	now := iamtest.DefaultNow()
	user := iamtest.NewTestUser()

	st := iamtest.NewMemStore()
	st.Users.Seed(user)
	st.MFA.SeedTOTP(ports.TOTPFactor{UserID: user.ID, VerifiedAt: &now})
	st.Passkeys.Seed(ports.Passkey{UserID: user.ID})

	adminWriter := dbtest.NewFakeTransactor()
	customerTx := &dbtest.FakeGlobalTransactor{}
	limiter := &countingRateLimiter{FakeRateLimiter: redistest.NewFakeRateLimiter(true)}
	clock := shared.NewClock(func() time.Time { return now })

	// Custom customer provider "corp_sso" + neutral staff "oidc" provider registered via SPI!
	custProvider := &iamtest.StubIdentityProvider{
		ProviderName:  "corp_sso",
		IdentityPlane: iamspi.IdentityPlaneCustomer,
		AuthEmail:     true,
		AutoLink:      true,
		ExchangeIdentity: iamspi.ExternalAuthIdentity{
			Issuer:             "https://idp.example.com",
			Subject:            "corp-sub-1",
			Email:              "alice@example.com",
			EmailVerified:      true,
			AuthoritativeEmail: true,
		},
	}
	staffProvider := &iamtest.StubIdentityProvider{
		ProviderName:  federation.StaffOIDCProviderName,
		IdentityPlane: iamspi.IdentityPlaneStaff,
		ExchangeIdentity: iamspi.ExternalAuthIdentity{
			Issuer:        "https://idp.example.com",
			Subject:       "staff-sub-1",
			Email:         "ops@example.com",
			DisplayName:   "Support Ops",
			EmailVerified: true,
			Groups:        []string{"readonly-grp", "support-grp"},
		},
	}
	customStaffProvider := &iamtest.StubIdentityProvider{
		ProviderName:  "corp_staff_sso",
		IdentityPlane: iamspi.IdentityPlaneStaff,
		ExchangeIdentity: iamspi.ExternalAuthIdentity{
			Issuer:        "https://corp-staff.example.com",
			Subject:       "corp-staff-sub-1",
			Email:         "corp-ops@example.com",
			DisplayName:   "Corp Staff",
			EmailVerified: true,
			Groups:        []string{"support-grp"},
		},
	}
	reg, err := iamspi.NewIdentityProviderRegistry(custProvider, staffProvider, customStaffProvider)
	if err != nil {
		t.Fatal(err)
	}

	// Register custom SUPPORT staff role via SPI PermissionContributor.
	policy := shared.NewPolicy([]iamspi.PermissionContributor{supportRoleContributor{}}, public.EnvLive)
	security := shared.NewSecurityRecorder(st.SecurityEvents, nil, nil, nil, nil, clock)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{PublicPerIP: 10})
	custSettings := shared.CustomerSettings{FactorChallengeTTL: 5 * time.Minute, SessionTTL: time.Hour}
	sessions := shared.NewSessionHelper(customerTx, st.Repositories(), security, nil, rates, clock, custSettings)
	pendingStore := iamtest.NewMemPendingOAuthLinks()
	factorSvc := factor.New(factor.Deps{
		Passkeys:          st.Passkeys,
		MFA:               st.MFA,
		MFAChallenges:     st.MFAChallenges,
		OAuth:             st.OAuth,
		PendingOAuthLinks: pendingStore,
		Sessions:          sessions,
		Security:          security,
		Rates:             rates,
		Clock:             clock,
		Settings:          custSettings,
	})

	bgSecret := "emergency-secret-token-123456"
	bgDigest := sha256.Sum256([]byte(bgSecret))
	bgBackupDigest := sha256.Sum256([]byte("backup-secret-token-654321"))
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	fakeMailer := &iamtest.FakeOutboundMailer{}
	jobEnq := jobstest.NewFakeEnqueuer(jobs.NewRegistry())

	svc := federation.New(federation.Deps{
		AdminWriter:      adminWriter,
		OAuth:            st.OAuth,
		Staff:            st.Staff,
		DeviceAuth:       st.DeviceAuth,
		Providers:        reg,
		FactorSvc:        factorSvc,
		Sessions:         sessions,
		Security:         security,
		Mailer:           shared.NewOutboundMailer(fakeMailer, jobEnq, logger),
		Rates:            rates,
		Policy:           policy,
		Logger:           logger,
		Clock:            clock,
		CustomerSettings: custSettings,
		Settings: shared.FederationSettings{
			StaffSessionTTL: 8 * time.Hour,
			StaffGroupRoles: map[string]string{
				"readonly-grp": public.StaffReadOnly,
				"support-grp":  "SUPPORT",
			},
			BreakGlassEnabled: true,
			BreakGlassAccounts: []ports.BreakGlassAccount{
				{Email: "breakglass@example.com", DisplayName: "Break Glass", TokenDigest: bgDigest},
				{Email: "breakglass-backup@example.com", DisplayName: "Backup Break Glass", TokenDigest: bgBackupDigest},
			},
		},
	})

	// 1. Polymorphic customer OAuth auto-link on an MFA user defers CreateOAuthIdentity until MFA passes.
	start, err := svc.StartOAuth(t.Context(), "corp_sso", "/dashboard", "", "en-US", "198.51.100.1", "en-US")
	if err != nil {
		t.Fatalf("StartOAuth(corp_sso) failed: %v", err)
	}
	_, stateToken, _ := strings.Cut(start.AuthorizeURL, "state=")
	out, consumed, err := svc.FinishOAuth(t.Context(), public.OAuthCallbackInput{
		Provider:       "corp_sso",
		State:          stateToken,
		Code:           "auth-code",
		BrowserBinding: start.BrowserBinding,
		ClientIP:       "198.51.100.1",
	})
	if err != nil || !consumed || out.Outcome != public.LoginMFARequired || out.MFATicket == "" {
		t.Fatalf("expected MFA_REQUIRED on auto-link, got out=%+v consumed=%v err=%v", out, consumed, err)
	}
	if st.OAuth.CreatedCount() != 0 {
		t.Fatalf("CreateOAuthIdentity must not be called before MFA passes (got %d calls)", st.OAuth.CreatedCount())
	}
	digest := crypto.SHA256Sum(out.MFATicket)
	pending, found, err := pendingStore.Load(t.Context(), digest[:])
	if err != nil || !found || pending.Provider != "corp_sso" || pending.Subject != "corp-sub-1" {
		t.Fatalf("expected PendingOAuthLink saved in store, got (%+v, found=%v, err=%v)", pending, found, err)
	}

	// 2. Staff OIDC runs on AdminWriter and picks highest-priority SPI role ("SUPPORT" > "READONLY").
	staffStart, err := svc.StartStaffOIDC(t.Context(), "198.51.100.1")
	if err != nil {
		t.Fatalf("StartStaffOIDC failed: %v", err)
	}
	_, staffState, _ := strings.Cut(staffStart.AuthorizeURL, "state=")
	staffLogin, staffConsumed, err := svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          staffState,
		Code:           "staff-code",
		BrowserBinding: staffStart.BrowserBinding,
		ClientIP:       "198.51.100.1",
	})
	if err != nil || !staffConsumed || staffLogin.Staff.Role != "SUPPORT" {
		t.Fatalf("expected highest-priority SPI role SUPPORT, got login=%+v consumed=%v err=%v", staffLogin, staffConsumed, err)
	}
	if adminWriter.GlobalCalls < 3 {
		t.Fatalf("expected staff OIDC writes to execute on AdminWriter, got %d calls", adminWriter.GlobalCalls)
	}

	// 2b. Custom staff SPI provider executes StartStaffAuth + FinishStaffOIDC polymorphically.
	customStaffStart, err := svc.StartStaffAuth(t.Context(), "corp_staff_sso", "198.51.100.1")
	if err != nil {
		t.Fatalf("StartStaffAuth(corp_staff_sso) failed: %v", err)
	}
	_, customStaffState, _ := strings.Cut(customStaffStart.AuthorizeURL, "state=")
	customStaffLogin, customStaffConsumed, err := svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		Provider:       "corp_staff_sso",
		State:          customStaffState,
		Code:           "corp-staff-code",
		BrowserBinding: customStaffStart.BrowserBinding,
		ClientIP:       "198.51.100.1",
	})
	if err != nil || !customStaffConsumed || customStaffLogin.Staff.Role != "SUPPORT" || customStaffLogin.Staff.Email != "corp-ops@example.com" {
		t.Fatalf("custom staff SPI provider login failed: login=%+v consumed=%v err=%v", customStaffLogin, customStaffConsumed, err)
	}

	// 3. BreakGlassLogin enforces >=10 rune reason (rejecting multibyte <10 runes and control chars),
	// 15m/3x dedicated rate limit, 1h short session, WARN log, and security.break_glass.v1 alert fan-out.
	_, ctrlErr := svc.BreakGlassLogin(t.Context(), public.BreakGlassInput{
		Email:          "breakglass-backup@example.com",
		EmergencyToken: bgSecret,
		Reason:         "incident\n001",
		ClientIP:       "198.51.100.6",
	})
	_ = apperrtest.RequireError(t, ctrlErr, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)
	for _, badReason := range []string{"café-1234", "123456789"} {
		_, badErr := svc.BreakGlassLogin(t.Context(), public.BreakGlassInput{
			Email:          "breakglass@example.com",
			EmergencyToken: bgSecret,
			Reason:         badReason,
			ClientIP:       "198.51.100.5",
		})
		_ = apperrtest.RequireError(t, badErr, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)
	}
	bgLogin, err := svc.BreakGlassLogin(t.Context(), public.BreakGlassInput{
		Email:          "breakglass@example.com",
		EmergencyToken: bgSecret,
		Reason:         "incident-999",
		ClientIP:       "198.51.100.5",
	})
	if err != nil || bgLogin.Staff.Role != public.StaffSuperadmin {
		t.Fatalf("BreakGlassLogin failed: %+v, %v", bgLogin, err)
	}
	if bgLogin.ExpiresAt.Sub(clock.Now()) != time.Hour {
		t.Fatalf("BreakGlassLogin TTL = %v, want 1h cap (configured StaffSessionTTL=8h)", bgLogin.ExpiresAt.Sub(clock.Now()))
	}
	if !strings.Contains(logBuf.String(), `"msg":"staff_break_glass_login"`) || !strings.Contains(logBuf.String(), `"level":"WARN"`) {
		t.Fatalf("expected WARN staff_break_glass_login log, got %s", logBuf.String())
	}
	alerts := fakeMailer.BreakGlassAlerts()
	if len(alerts) != 2 || alerts[0].ToEmail != "breakglass@example.com" || alerts[1].ToEmail != "breakglass-backup@example.com" {
		t.Fatalf("expected break-glass alert fan-out to all 2 break-glass emails, got %+v", alerts)
	}
	if alerts[0].Reason != "incident-999" || alerts[0].OperatorID != public.FormatStaffID(bgLogin.Staff.ID) {
		t.Fatalf("unexpected BreakGlassAlertMail: %#v", alerts[0])
	}
	if jobEnq.InsertTxCalls != 1 || len(jobEnq.Enqueued()) != 2 {
		t.Fatalf("expected atomic InsertManyTx for 2 break-glass alert jobs, got insertTxCalls=%d enqueued=%d", jobEnq.InsertTxCalls, len(jobEnq.Enqueued()))
	}
	// 4th attempt within 15m window must be rate-limited (3/15m dedicated bucket).
	_, rlErr := svc.BreakGlassLogin(t.Context(), public.BreakGlassInput{
		Email:          "breakglass@example.com",
		EmergencyToken: bgSecret,
		Reason:         "incident-999-retry",
		ClientIP:       "198.51.100.5",
	})
	_ = apperrtest.RequireError(t, rlErr, apperr.KindRateLimited, public.CodeRateLimited)
	var sawBGWindow bool
	for k, w := range limiter.windows {
		if strings.Contains(k, "staff.break_glass") && w == 15*time.Minute && limiter.limits[k] == 3 {
			sawBGWindow = true
		}
	}
	if !sawBGWindow {
		t.Fatalf("expected dedicated 3/15m staff.break_glass rate-limit bucket, got limits=%+v windows=%+v", limiter.limits, limiter.windows)
	}

	// 3b. Raw provider.Exchange error maps to CodeOAuthInvalidIdentity (403), while existing *apperr.Error is preserved.
	staffProvider.ExchangeErr = errors.New("invalid ID token subject or nonce")
	badStart, err := svc.StartStaffOIDC(t.Context(), "198.51.100.2")
	if err != nil {
		t.Fatalf("StartStaffOIDC(badNonce): %v", err)
	}
	_, badState, _ := strings.Cut(badStart.AuthorizeURL, "state=")
	_, _, exchErr := svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          badState,
		Code:           "bad-code",
		BrowserBinding: badStart.BrowserBinding,
		ClientIP:       "198.51.100.2",
	})
	_ = apperrtest.RequireError(t, exchErr, apperr.KindPermissionDenied, public.CodeOAuthInvalidIdentity)
	staffProvider.ExchangeErr = apperr.New(apperr.KindDependency, public.CodeOAuthUnavailable, "upstream unavailable")
	unavailStart, err := svc.StartStaffOIDC(t.Context(), "198.51.100.3")
	if err != nil {
		t.Fatalf("StartStaffOIDC(unavail): %v", err)
	}
	_, unavailState, _ := strings.Cut(unavailStart.AuthorizeURL, "state=")
	_, _, exchErr = svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          unavailState,
		Code:           "unavail-code",
		BrowserBinding: unavailStart.BrowserBinding,
		ClientIP:       "198.51.100.3",
	})
	_ = apperrtest.RequireError(t, exchErr, apperr.KindDependency, public.CodeOAuthUnavailable)
	staffProvider.ExchangeErr = nil

	// 3c. Unknown/forged OAuth state normalizes store KindNotFound to KindPermissionDenied (no existence oracle).
	_, _, stateErr := svc.FinishOAuth(t.Context(), public.OAuthCallbackInput{
		Provider:       "corp_sso",
		State:          "forged-unknown-state",
		Code:           "auth-code",
		BrowserBinding: "some-binding",
		ClientIP:       "198.51.100.4",
	})
	_ = apperrtest.RequireError(t, stateErr, apperr.KindPermissionDenied, public.CodeOAuthInvalidState)
	_, _, stateErr = svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          "forged-unknown-staff-state",
		Code:           "staff-code",
		BrowserBinding: "some-binding",
		ClientIP:       "198.51.100.4",
	})
	_ = apperrtest.RequireError(t, stateErr, apperr.KindPermissionDenied, public.CodeOAuthInvalidState)

	// 4. StartStaffOIDC and PollDeviceToken enforce rate limits before opening a DB transaction.
	limiter.SetAllow(false)
	if _, limErr := svc.StartStaffOIDC(t.Context(), "198.51.100.7"); limErr == nil {
		t.Fatal("expected StartStaffOIDC rate limit error")
	}
	_, err = svc.PollDeviceToken(t.Context(), "mc_dev_abc", "198.51.100.7")
	_ = apperrtest.RequireKind(t, err, apperr.KindRateLimited)

	// 5. BreakGlassLogin succeeds with WARN log even when Mailer == nil (pure OSS emergency access).
	var noMailBuf bytes.Buffer
	noMailLogger := slog.New(slog.NewJSONHandler(&noMailBuf, nil))
	noMailRates := shared.NewRateGuard(redistest.NewFakeRateLimiter(true), nil, shared.RateLimitSettings{PublicPerIP: 10})
	noMailSvc := federation.New(federation.Deps{
		AdminWriter: adminWriter,
		Staff:       st.Staff,
		Sessions:    sessions,
		Security:    security,
		Rates:       noMailRates,
		Policy:      policy,
		Logger:      noMailLogger,
		Clock:       clock,
		Settings: shared.FederationSettings{
			StaffSessionTTL:   8 * time.Hour,
			BreakGlassEnabled: true,
			BreakGlassAccounts: []ports.BreakGlassAccount{
				{Email: "breakglass@example.com", DisplayName: "Break Glass", TokenDigest: bgDigest},
			},
		},
	})
	bgNoMail, bgNoMailErr := noMailSvc.BreakGlassLogin(t.Context(), public.BreakGlassInput{
		Email:          "breakglass@example.com",
		EmergencyToken: bgSecret,
		Reason:         "emergency-no-mailer-drill",
		ClientIP:       "198.51.100.99",
	})
	if bgNoMailErr != nil || bgNoMail.Staff.Role != public.StaffSuperadmin {
		t.Fatalf("BreakGlassLogin without Mailer failed: login=%+v err=%v", bgNoMail, bgNoMailErr)
	}
	if !strings.Contains(noMailBuf.String(), `"msg":"staff_break_glass_alert_mailer_unconfigured"`) {
		t.Fatalf("expected WARN staff_break_glass_alert_mailer_unconfigured log, got %s", noMailBuf.String())
	}
}
