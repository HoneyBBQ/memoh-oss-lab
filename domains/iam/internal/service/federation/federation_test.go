package federation_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/federation"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/app"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/redis"
)

type stubIdentityProvider struct {
	name               string
	plane              iamspi.IdentityPlane
	authoritativeEmail bool
	allowsAutoLink     bool
	exchangeIdentity   iamspi.ExternalAuthIdentity
	exchangeErr        error
}

type fakeFedUsers struct {
	ports.UserRepository
	user public.User
}

type fakeFedCeremonies struct {
	ports.CeremonyRepository
	states        map[[32]byte]ports.OAuthState
	oauthCreated  int
	staffUsers    map[string]public.StaffUser
	staffSessions int
	mfaChallenges int
}

type memPendingOAuthLinks struct {
	items map[[32]byte]ports.PendingOAuthLink
}

type countingAdminTransactor struct {
	*dbtest.FakeTransactor
	calls int
}

type fedLimiter struct {
	allow bool
}

type supportRoleContributor struct{}

type fakeFedCreds struct {
	ports.CredentialRepository
}

func (p *stubIdentityProvider) Name() string                { return p.name }
func (p *stubIdentityProvider) Plane() iamspi.IdentityPlane { return p.plane }
func (p *stubIdentityProvider) CallbackMethod() string      { return http.MethodGet }
func (p *stubIdentityProvider) AllowsCrossSitePost() bool   { return false }
func (p *stubIdentityProvider) AuthoritativeEmail() bool    { return p.authoritativeEmail }
func (p *stubIdentityProvider) AllowsAutoLink() bool        { return p.allowsAutoLink }
func (p *stubIdentityProvider) AllowedAuthorizeOrigins() []string {
	return []string{"https://idp.example.com"}
}

func (p *stubIdentityProvider) ExtractCallbackHints(map[string]string) map[string]string { return nil }

func (p *stubIdentityProvider) AuthURL(_ context.Context, state, _, _ string) (string, error) {
	return "https://idp.example.com/authorize?state=" + state, nil
}

func (p *stubIdentityProvider) Exchange(context.Context, string, string, string) (iamspi.ExternalAuthIdentity, error) {
	if p.exchangeErr != nil {
		return iamspi.ExternalAuthIdentity{}, p.exchangeErr
	}
	return p.exchangeIdentity, nil
}

func (f *fakeFedUsers) GetUserByNormalizedEmail(_ context.Context, _ db.GlobalReader, email string) (public.User, error) {
	if f.user.EmailNormalized == email {
		return f.user, nil
	}
	return public.User{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "not found")
}

func (f *fakeFedUsers) LockCustomer(context.Context, db.GlobalExec, public.UserID) (public.User, error) {
	return f.user, nil
}

func (f *fakeFedUsers) GetMFAStatus(context.Context, db.GlobalTx, public.UserID) (public.MFAStatus, error) {
	return public.MFAStatus{TOTPEnabled: true, PasskeyCount: 1}, nil
}

func (f *fakeFedUsers) InsertAuthSecurityEvent(context.Context, db.GlobalExec, ports.AuthSecurityEvent) error {
	return nil
}

func (m *memPendingOAuthLinks) Save(_ context.Context, digest []byte, link ports.PendingOAuthLink, _ time.Duration) error {
	if m.items == nil {
		m.items = make(map[[32]byte]ports.PendingOAuthLink)
	}
	m.items[[32]byte(digest)] = link
	return nil
}

func (m *memPendingOAuthLinks) Load(_ context.Context, digest []byte) (ports.PendingOAuthLink, bool, error) {
	v, ok := m.items[[32]byte(digest)]
	return v, ok, nil
}

func (m *memPendingOAuthLinks) Delete(_ context.Context, digest []byte) {
	delete(m.items, [32]byte(digest))
}

func (f *fakeFedCeremonies) CreateOAuthState(_ context.Context, _ db.GlobalTx, s ports.OAuthState) error {
	if f.states == nil {
		f.states = make(map[[32]byte]ports.OAuthState)
	}
	f.states[[32]byte(s.StateSHA256)] = s
	return nil
}

func (f *fakeFedCeremonies) LockOAuthState(_ context.Context, _ db.GlobalTx, digest []byte, plane, provider string, _ time.Time) (ports.OAuthState, error) {
	s, ok := f.states[[32]byte(digest)]
	if !ok || s.Plane != plane || s.Provider != provider {
		return ports.OAuthState{}, apperr.New(apperr.KindNotFound, public.CodeOAuthInvalidState, "invalid state")
	}
	return s, nil
}

func (f *fakeFedCeremonies) ConsumeOAuthState(context.Context, db.GlobalTx, uuid.UUID, time.Time) error {
	return nil
}

func (f *fakeFedCeremonies) LockOAuthSubject(context.Context, db.GlobalExec, string, string) error {
	return nil
}

func (f *fakeFedCeremonies) FindOAuthIdentity(context.Context, db.GlobalReader, string, string) (ports.OAuthIdentity, error) {
	return ports.OAuthIdentity{}, apperr.New(apperr.KindNotFound, public.CodeOAuthIdentityNotFound, "not found")
}

func (f *fakeFedCeremonies) CreateOAuthIdentity(context.Context, db.GlobalExec, ports.OAuthIdentity) error {
	f.oauthCreated++
	return nil
}

func (f *fakeFedCeremonies) CreateMFAChallenge(context.Context, db.GlobalTx, domain.MFAChallengeRecord, []byte) error {
	f.mfaChallenges++
	return nil
}

func (f *fakeFedCeremonies) UpsertStaffUser(_ context.Context, _ db.GlobalTx, u public.StaffUser, _, _ string, _ time.Time) (public.StaffUser, error) {
	if f.staffUsers == nil {
		f.staffUsers = make(map[string]public.StaffUser)
	}
	f.staffUsers[u.Email] = u
	return u, nil
}

func (f *fakeFedCeremonies) CreateStaffSession(context.Context, db.GlobalTx, ports.StaffSession, []byte) error {
	f.staffSessions++
	return nil
}

func (c *countingAdminTransactor) WithinGlobalTx(ctx context.Context, opts *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	c.calls++
	return c.FakeTransactor.WithinGlobalTx(ctx, opts, fn)
}

func (l *fedLimiter) Allow(context.Context, string, int64, time.Duration) (redis.RateLimitResult, error) {
	return redis.RateLimitResult{Allowed: l.allow, RetryAfter: time.Second}, nil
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

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	users := &fakeFedUsers{user: public.User{
		ID: userID, Email: "alice@example.com", EmailNormalized: "alice@example.com", Status: public.UserActive,
	}}
	ceremonies := &fakeFedCeremonies{}
	adminWriter := &countingAdminTransactor{FakeTransactor: dbtest.NewFakeTransactor()}
	customerTx := &dbtest.FakeGlobalTransactor{}
	limiter := &fedLimiter{allow: true}
	clock := shared.NewClock(func() time.Time { return now })

	// Custom customer provider "corp_sso" + neutral staff "oidc" provider registered via SPI!
	custProvider := &stubIdentityProvider{
		name:               "corp_sso",
		plane:              iamspi.IdentityPlaneCustomer,
		authoritativeEmail: true,
		allowsAutoLink:     true,
		exchangeIdentity: iamspi.ExternalAuthIdentity{
			Issuer:             "https://idp.example.com",
			Subject:            "corp-sub-1",
			Email:              "alice@example.com",
			EmailVerified:      true,
			AuthoritativeEmail: true,
		},
	}
	staffProvider := &stubIdentityProvider{
		name:  federation.StaffOIDCProviderName,
		plane: iamspi.IdentityPlaneStaff,
		exchangeIdentity: iamspi.ExternalAuthIdentity{
			Issuer:        "https://idp.example.com",
			Subject:       "staff-sub-1",
			Email:         "ops@example.com",
			DisplayName:   "Support Ops",
			EmailVerified: true,
			Groups:        []string{"readonly-grp", "support-grp"},
		},
	}
	customStaffProvider := &stubIdentityProvider{
		name:  "corp_staff_sso",
		plane: iamspi.IdentityPlaneStaff,
		exchangeIdentity: iamspi.ExternalAuthIdentity{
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

	// Register custom SUPPORT staff role via SPI PermissionContributor (P0-06).
	_ = app.RolePermissionSet{}
	policy := shared.NewPolicy([]iamspi.PermissionContributor{supportRoleContributor{}}, public.EnvLive)
	security := shared.NewSecurityRecorder(users, nil, nil, nil, nil, clock)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{PublicPerIP: 10})
	custSettings := shared.CustomerSettings{FactorChallengeTTL: 5 * time.Minute, SessionTTL: time.Hour}
	sessions := shared.NewSessionHelper(customerTx, ports.Repositories{Users: users, Credentials: fakeFedCreds{}, Ceremonies: ceremonies}, security, nil, rates, clock, custSettings)
	pendingStore := &memPendingOAuthLinks{}
	factorSvc := factor.New(factor.Deps{
		Users:             users,
		Ceremonies:        ceremonies,
		PendingOAuthLinks: pendingStore,
		Sessions:          sessions,
		Security:          security,
		Rates:             rates,
		Clock:             clock,
		Settings:          custSettings,
	})

	bgSecret := "emergency-secret-token-123456"
	bgDigest := sha256.Sum256([]byte(bgSecret))
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	svc := federation.New(federation.Deps{
		AdminWriter:      adminWriter,
		Ceremonies:       ceremonies,
		Providers:        reg,
		FactorSvc:        factorSvc,
		Sessions:         sessions,
		Security:         security,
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
			},
		},
	})

	// 1. P0-14: Polymorphic customer OAuth auto-link on MFA user defers CreateOAuthIdentity until MFA passes!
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
		t.Fatalf("P0-14: expected MFA_REQUIRED on auto-link, got out=%+v consumed=%v err=%v", out, consumed, err)
	}
	if ceremonies.oauthCreated != 0 {
		t.Fatalf("P0-14: CreateOAuthIdentity must NOT be called before MFA passes (got %d calls)", ceremonies.oauthCreated)
	}
	digest := crypto.SHA256Sum(out.MFATicket)
	pending, found, err := pendingStore.Load(t.Context(), digest[:])
	if err != nil || !found || pending.Provider != "corp_sso" || pending.Subject != "corp-sub-1" {
		t.Fatalf("P0-14: expected PendingOAuthLink saved in store, got (%+v, found=%v, err=%v)", pending, found, err)
	}

	// 2. P0-06 & P0-10: Staff OIDC runs on AdminWriter and picks highest-priority SPI role ("SUPPORT" > "READONLY").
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
		t.Fatalf("P0-06: expected highest-priority SPI role SUPPORT, got login=%+v consumed=%v err=%v", staffLogin, staffConsumed, err)
	}
	if adminWriter.calls < 3 {
		t.Fatalf("P0-10: expected staff OIDC writes to execute on AdminWriter, got %d calls", adminWriter.calls)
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

	// 3. BreakGlassLogin emits structured WARN log ("staff_break_glass_login") and executes on AdminWriter.
	bgLogin, err := svc.BreakGlassLogin(t.Context(), public.BreakGlassInput{
		Email:          "breakglass@example.com",
		EmergencyToken: bgSecret,
		Reason:         "incident-999",
		ClientIP:       "198.51.100.5",
	})
	if err != nil || bgLogin.Staff.Role != public.StaffSuperadmin {
		t.Fatalf("BreakGlassLogin failed: %+v, %v", bgLogin, err)
	}
	if !strings.Contains(logBuf.String(), `"msg":"staff_break_glass_login"`) || !strings.Contains(logBuf.String(), `"level":"WARN"`) {
		t.Fatalf("expected WARN staff_break_glass_login log, got %s", logBuf.String())
	}

	// 3b. Raw provider.Exchange error maps to CodeOAuthInvalidIdentity (403), while existing *apperr.Error is preserved.
	staffProvider.exchangeErr = errors.New("invalid ID token subject or nonce")
	badStart, err := svc.StartStaffOIDC(t.Context(), "198.51.100.2")
	if err != nil {
		t.Fatalf("StartStaffOIDC(badNonce): %v", err)
	}
	_, badState, _ := strings.Cut(badStart.AuthorizeURL, "state=")
	if _, _, exchErr := svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          badState,
		Code:           "bad-code",
		BrowserBinding: badStart.BrowserBinding,
		ClientIP:       "198.51.100.2",
	}); exchErr == nil {
		t.Fatal("expected FinishStaffOIDC raw exchange error to fail")
	} else if ae, ok := errors.AsType[*apperr.Error](exchErr); !ok || ae.Kind != apperr.KindPermissionDenied || ae.Code != public.CodeOAuthInvalidIdentity {
		t.Fatalf("FinishStaffOIDC raw exchange error = %v, want KindPermissionDenied / %s", exchErr, public.CodeOAuthInvalidIdentity)
	}
	staffProvider.exchangeErr = apperr.New(apperr.KindDependency, public.CodeOAuthUnavailable, "upstream unavailable")
	unavailStart, err := svc.StartStaffOIDC(t.Context(), "198.51.100.3")
	if err != nil {
		t.Fatalf("StartStaffOIDC(unavail): %v", err)
	}
	_, unavailState, _ := strings.Cut(unavailStart.AuthorizeURL, "state=")
	if _, _, exchErr := svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          unavailState,
		Code:           "unavail-code",
		BrowserBinding: unavailStart.BrowserBinding,
		ClientIP:       "198.51.100.3",
	}); exchErr == nil {
		t.Fatal("expected FinishStaffOIDC apperr error to fail")
	} else if ae, ok := errors.AsType[*apperr.Error](exchErr); !ok || ae.Kind != apperr.KindDependency || ae.Code != public.CodeOAuthUnavailable {
		t.Fatalf("FinishStaffOIDC apperr error = %v, want KindDependency / %s", exchErr, public.CodeOAuthUnavailable)
	}
	staffProvider.exchangeErr = nil

	// 3c. Unknown/forged OAuth state normalizes store KindNotFound to KindPermissionDenied (no existence oracle).
	if _, _, stateErr := svc.FinishOAuth(t.Context(), public.OAuthCallbackInput{
		Provider:       "corp_sso",
		State:          "forged-unknown-state",
		Code:           "auth-code",
		BrowserBinding: "some-binding",
		ClientIP:       "198.51.100.4",
	}); stateErr == nil {
		t.Fatal("expected FinishOAuth unknown state to fail")
	} else if ae, ok := errors.AsType[*apperr.Error](stateErr); !ok || ae.Kind != apperr.KindPermissionDenied || ae.Code != public.CodeOAuthInvalidState {
		t.Fatalf("FinishOAuth unknown state = %v, want KindPermissionDenied / %s", stateErr, public.CodeOAuthInvalidState)
	}
	if _, _, stateErr := svc.FinishStaffOIDC(t.Context(), public.OAuthCallbackInput{
		State:          "forged-unknown-staff-state",
		Code:           "staff-code",
		BrowserBinding: "some-binding",
		ClientIP:       "198.51.100.4",
	}); stateErr == nil {
		t.Fatal("expected FinishStaffOIDC unknown state to fail")
	} else if ae, ok := errors.AsType[*apperr.Error](stateErr); !ok || ae.Kind != apperr.KindPermissionDenied || ae.Code != public.CodeOAuthInvalidState {
		t.Fatalf("FinishStaffOIDC unknown state = %v, want KindPermissionDenied / %s", stateErr, public.CodeOAuthInvalidState)
	}

	// 4. P1-12: StartStaffOIDC and PollDeviceToken enforce rate limits before DB tx.
	limiter.allow = false
	if _, limErr := svc.StartStaffOIDC(t.Context(), "198.51.100.7"); limErr == nil {
		t.Fatal("P1-12: expected StartStaffOIDC rate limit error")
	}
	_, err = svc.PollDeviceToken(t.Context(), "mc_dev_abc", "198.51.100.7")
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindRateLimited {
		t.Fatalf("P1-12: expected PollDeviceToken rate limit error, got %v", err)
	}
}
