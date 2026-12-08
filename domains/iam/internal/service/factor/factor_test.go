package factor_test

import (
	"context"
	"encoding/json/v2"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"
	"go.opentelemetry.io/otel/attribute"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/factor"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/config"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/redis/redistest"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

func TestUnifiedPasskeyMFARecoveryDeferredOAuthLinkAndRateLimit(t *testing.T) {
	t.Parallel()

	now := iamtest.DefaultNow()
	user := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized = "passkey-only@example.com", "passkey-only@example.com"
	})
	sess := iamtest.NewTestSession(user.ID, func(s *public.Session) {
		s.ExpiresAt = now.Add(time.Hour)
		s.AAL = shared.AAL2
		s.StepUpVerifiedAt = &now
	})

	// Pure-Passkey user (no TOTP) to verify unified MFA, recovery codes, and deferred OAuth auto-link.
	st := iamtest.NewMemStore()
	st.Users.Seed(user)
	st.Passkeys.Seed(ports.Passkey{ID: uuid.NewV7(), UserID: user.ID})
	st.Sessions.Seed(sess)

	pub := &eventstest.FakePublisher{}
	limiter := redistest.NewFakeRateLimiter(true)
	clock := shared.NewClock(func() time.Time { return now })
	settings := shared.CustomerSettings{
		OTPPepper:          config.NewSecret("super-secret-pepper-for-tests-123456"),
		StepUpWindow:       5 * time.Minute,
		SessionTTL:         time.Hour,
		FactorChallengeTTL: 5 * time.Minute,
	}
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{PublicPerIP: 10})
	globalTx := &dbtest.FakeGlobalTransactor{}
	sessions := shared.NewSessionHelper(globalTx, st.Repositories(), security, nil, rates, clock, settings)
	pendingStore := iamtest.NewMemPendingOAuthLinks()

	svc := factor.New(factor.Deps{
		Passkeys:           st.Passkeys,
		MFA:                st.MFA,
		SessionRepo:        st.Sessions,
		OTP:                st.OTP,
		WebAuthnChallenges: st.WebAuthnChallenges,
		MFAChallenges:      st.MFAChallenges,
		OAuth:              st.OAuth,
		PendingOAuthLinks:  pendingStore,
		Sessions:           sessions,
		Security:           security,
		Rates:              rates,
		Clock:              clock,
		Settings:           settings,
	})

	// 1. Pure-Passkey user can generate recovery codes (not blocked by a TOTP-only check).
	codes, err := svc.RegenerateRecoveryCodes(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID})
	if err != nil || len(codes) == 0 {
		t.Fatalf("pure-Passkey user RegenerateRecoveryCodes failed: len=%d err=%v", len(codes), err)
	}

	// 2. Pure-Passkey user is gated on primary login rather than silently bypassed.
	var mfaRes public.LoginResult
	if txErr := globalTx.WithinGlobalTx(t.Context(), nil, func(txCtx context.Context, tx db.GlobalTx) error {
		var gateErr error
		mfaRes, gateErr = svc.GatePrimaryLogin(txCtx, tx, user, "OAUTH", public.LoginClient{ClientIP: "198.51.100.1"})
		return gateErr
	}); txErr != nil {
		t.Fatalf("GatePrimaryLogin failed: %v", txErr)
	}
	if mfaRes.Outcome != public.LoginMFARequired || mfaRes.MFATicket == "" {
		t.Fatalf("expected pure-Passkey user to require MFA, got %+v", mfaRes)
	}

	// 3. Save deferred OAuth link outside DB tx; link must not exist before MFA passes.
	if saveErr := svc.SavePendingOAuthLink(t.Context(), mfaRes.MFATicket, ports.PendingOAuthLink{
		UserID:        user.ID,
		Provider:      "google",
		Subject:       "sub-123",
		ProviderEmail: user.EmailNormalized,
		EmailVerified: true,
	}); saveErr != nil {
		t.Fatalf("SavePendingOAuthLink failed: %v", saveErr)
	}
	if len(st.OAuth.Links()) != 0 {
		t.Fatal("OAuth identity must not be persisted before MFA passes")
	}

	// 4. VerifyMFAChallenge using recovery code completes login AND persists the deferred OAuth link + emits alert!
	loginRes, err := svc.VerifyMFAChallenge(t.Context(), public.MFAProof{
		Ticket:       mfaRes.MFATicket,
		RecoveryCode: codes[0],
	}, public.LoginClient{ClientIP: "198.51.100.1"})
	if err != nil || loginRes.Outcome != public.LoginAuthenticated {
		t.Fatalf("VerifyMFAChallenge with recovery code on pure-Passkey user failed: res=%+v err=%v", loginRes, err)
	}
	links := st.OAuth.Links()
	if len(links) != 1 || links[0].Subject != "sub-123" {
		t.Fatalf("expected deferred OAuth link to be persisted upon MFA pass, got %+v", links)
	}
	alertFound := false
	for _, env := range pub.Events {
		if env.Type == public.EventSecurityAlertV1 {
			if alert, ok := env.Data.(public.SecurityAlertV1); ok && alert.AlertKind == public.SecurityAlertOAuthLinked {
				alertFound = true
			}
		}
	}
	if !alertFound {
		t.Fatal("expected SecurityAlertOAuthLinked event after deferred OAuth link completed")
	}

	// 5. FinishPasskeyMFAChallenge enforces rate limit before opening a DB transaction.
	limiter.SetAllow(false)
	_, err = svc.FinishPasskeyMFAChallenge(t.Context(), "any", uuid.NewV4(), "{}", public.LoginClient{ClientIP: "198.51.100.2"})
	_ = apperrtest.RequireError(t, err, apperr.KindRateLimited, "")
}

func TestFinishPasskeyRegistrationRecordsCOSEAlgorithmMetric(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)

	now := iamtest.DefaultNow()
	user := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized = "pqc-passkey@example.com", "pqc-passkey@example.com"
	})
	sess := iamtest.NewTestSession(user.ID, func(s *public.Session) {
		s.CreatedAt = now
		s.ExpiresAt = now.Add(time.Hour)
	})

	st := iamtest.NewMemStore()
	st.Users.Seed(user)
	st.Sessions.Seed(sess)
	st.WebAuthnChallenges.SetFallback(ports.WebAuthnChallenge{
		UserID:    new(user.ID.UUID()),
		ExpiresAt: now.Add(5 * time.Minute),
	})

	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return now })
	rec := metrics.New(prov.MeterProvider, nil, nil, nil)
	settings := shared.CustomerSettings{
		StepUpWindow:       5 * time.Minute,
		FirstFactorWindow:  15 * time.Minute,
		FactorChallengeTTL: 5 * time.Minute,
	}
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, rec, clock)
	globalTx := &dbtest.FakeGlobalTransactor{}
	sessions := shared.NewSessionHelper(globalTx, st.Repositories(), security, nil, nil, clock, settings)

	svc := factor.New(factor.Deps{
		Passkeys:           st.Passkeys,
		MFA:                st.MFA,
		SessionRepo:        st.Sessions,
		WebAuthnChallenges: st.WebAuthnChallenges,
		WebAuthn: &iamtest.FakeWebAuthnProvider{RegistrationResult: ports.WebAuthnRegistrationResult{
			CredentialID:    []byte("cred-1"),
			PublicKey:       []byte("pk-1"),
			COSEAlgorithm:   "ML-DSA-87",
			AttestationType: "none",
		}},
		Sessions: sessions,
		Security: security,
		Metrics:  rec,
		Clock:    clock,
		Settings: settings,
	})

	if _, err := svc.FinishPasskeyRegistration(
		t.Context(),
		public.SessionActor{UserID: user.ID, SessionID: sess.ID},
		uuid.NewV4(),
		"YubiKey PQC",
		"{}",
	); err != nil {
		t.Fatalf("FinishPasskeyRegistration failed: %v", err)
	}

	if got := prov.CounterInt64(t, "iam.webauthn.credential.registrations", attribute.String("cose_alg", "ML-DSA-87")); got != 1 {
		t.Fatalf("iam.webauthn.credential.registrations{cose_alg=ML-DSA-87} = %d, want 1", got)
	}
}

func TestTOTPEnrollmentUsesKeyringAndSurvivesKeyRotation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	user := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized = "totp-rotate@example.com", "totp-rotate@example.com"
	})
	sess := iamtest.NewTestSession(user.ID, func(s *public.Session) {
		s.CreatedAt = now
		s.ExpiresAt = now.Add(time.Hour)
	})

	st := iamtest.NewMemStore()
	st.Users.Seed(user)
	st.Sessions.Seed(sess)

	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return now })
	limiter := redistest.NewFakeRateLimiter(true)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{AuthAction: 10})
	globalTx := &dbtest.FakeGlobalTransactor{}

	keyV1 := "0123456789abcdef0123456789abcdef-totp-v1"
	keyV2 := "fedcba9876543210fedcba9876543210-totp-v2"
	krV1, err := kcrypto.NewKeyringFromSecret("v1", keyV1, nil)
	if err != nil {
		t.Fatal(err)
	}
	krV2, err := kcrypto.NewKeyringFromSecret("v2", keyV2, map[string]string{"v1": keyV1})
	if err != nil {
		t.Fatal(err)
	}

	buildSvc := func(kr *kcrypto.Keyring, legacy ...config.Secret) *factor.Service {
		settings := shared.CustomerSettings{
			OTPPepper:         config.NewSecret("super-secret-pepper-for-tests-123456"),
			TOTPIssuer:        "Memoh",
			TOTPKeyring:       kr,
			LegacyTOTPKeys:    legacy,
			StepUpWindow:      5 * time.Minute,
			FirstFactorWindow: 15 * time.Minute,
		}
		security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
		sessions := shared.NewSessionHelper(globalTx, st.Repositories(), security, nil, rates, clock, settings)
		return factor.New(factor.Deps{
			Passkeys: st.Passkeys, MFA: st.MFA, SessionRepo: st.Sessions,
			Sessions: sessions, Security: security, Rates: rates, Clock: clock, Settings: settings,
		})
	}

	// Enroll under v1 keyring.
	enrollSvc := buildSvc(krV1, config.NewSecret(keyV1))
	enrolled, err := enrollSvc.BeginTOTPEnrollment(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID})
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment failed: %v", err)
	}
	totpFac, _ := st.MFA.TOTP(user.ID)
	var env kcrypto.SealedEnvelope
	if unmarshalErr := json.Unmarshal(totpFac.SecretCiphertext, &env); unmarshalErr != nil || env.V != 1 || env.Kid != "v1" {
		t.Fatalf("expected stored TOTP ciphertext to be SealedEnvelope kid=v1, got env=%+v err=%v", env, unmarshalErr)
	}

	// Confirm enrollment after rotating service keyring to v2 (with v1 in PreviousTOTPKeys).
	code, err := totp.GenerateCode(enrolled.SecretBase32, now)
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	rotatedSvc := buildSvc(krV2, config.NewSecret(keyV2), config.NewSecret(keyV1))
	// Before TOTP is verified and with Mailer == nil, email-only BeginStepUp fails cleanly with CodeEmailDeliveryUnavailable.
	_, stepUpErr := rotatedSvc.BeginStepUp(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}, "198.51.100.1")
	_ = apperrtest.RequireError(t, stepUpErr, apperr.KindPrecondition, public.CodeEmailDeliveryUnavailable)

	codes, err := rotatedSvc.ConfirmTOTPEnrollment(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}, code)
	if err != nil || len(codes) == 0 {
		t.Fatalf("ConfirmTOTPEnrollment after key rotation failed: codes=%d err=%v", len(codes), err)
	}

	// Once TOTP is verified, BeginStepUp succeeds with strong methods even when Mailer == nil.
	opts, err := rotatedSvc.BeginStepUp(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}, "198.51.100.1")
	if err != nil || len(opts.Methods) != 1 || opts.Methods[0] != shared.MethodTOTP {
		t.Fatalf("BeginStepUp with TOTP and nil Mailer = (%+v, %v), want [totp]", opts, err)
	}
}
