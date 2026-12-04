package factor_test

import (
	"context"
	"encoding/json/v2"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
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
	"github.com/felinics/memoh/v2/kernel/redis"
)

type fakeFactorUsers struct {
	ports.UserRepository
	user          public.User
	passkeys      []ports.Passkey
	totp          ports.TOTPFactor
	recoveryCodes []ports.RecoveryCode
}

type fakeFactorTeams struct {
	ports.TeamRepository
}

type fakeFactorCreds struct {
	ports.CredentialRepository
	session public.Session
}

type fakeFactorCeremonies struct {
	ports.CeremonyRepository
	mfaByDigest        map[[32]byte]domain.MFAChallengeRecord
	oauthLinks         []ports.OAuthIdentity
	challengeUserID    uuid.UUID
	challengeExpiresAt time.Time
}

type toggleLimiter struct {
	allow bool
}

type memPendingOAuthLinks struct {
	items map[[32]byte]ports.PendingOAuthLink
}

type stubRegWebAuthn struct {
	ports.WebAuthnProvider
	result ports.WebAuthnRegistrationResult
}

func (s stubRegWebAuthn) FinishRegistration(public.User, []ports.Passkey, []byte, *uuid.UUID, string) (ports.WebAuthnRegistrationResult, error) {
	return s.result, nil
}

func (f *fakeFactorUsers) LockCustomer(context.Context, db.GlobalExec, public.UserID) (public.User, error) {
	return f.user, nil
}

func (f *fakeFactorUsers) ListPasskeys(context.Context, db.GlobalTx, public.UserID) ([]ports.Passkey, error) {
	return f.passkeys, nil
}

func (f *fakeFactorUsers) GetTOTPFactor(context.Context, db.GlobalTx, public.UserID) (ports.TOTPFactor, error) {
	return f.totp, nil
}

func (f *fakeFactorUsers) UpsertPendingTOTP(_ context.Context, _ db.GlobalTx, fac ports.TOTPFactor) error {
	f.totp = fac
	return nil
}

func (f *fakeFactorUsers) RecordTOTPStep(_ context.Context, _ db.GlobalTx, _ public.UserID, step int64, at time.Time) error {
	f.totp.LastUsedStep = step
	f.totp.VerifiedAt = &at
	f.totp.UpdatedAt = at
	return nil
}

func (f *fakeFactorUsers) GetMFAStatus(context.Context, db.GlobalTx, public.UserID) (public.MFAStatus, error) {
	return public.MFAStatus{
		TOTPEnabled:            f.totp.VerifiedAt != nil,
		PasskeyCount:           int32(len(f.passkeys)),
		RecoveryCodesRemaining: int32(len(f.recoveryCodes)),
	}, nil
}

func (f *fakeFactorUsers) DeleteRecoveryCodes(context.Context, db.GlobalTx, public.UserID, bool) error {
	f.recoveryCodes = nil
	return nil
}

func (f *fakeFactorUsers) InsertRecoveryCode(_ context.Context, _ db.GlobalTx, _ public.UserID, c ports.RecoveryCode, _ time.Time) error {
	f.recoveryCodes = append(f.recoveryCodes, c)
	return nil
}

func (f *fakeFactorUsers) ListUnusedRecoveryCodes(context.Context, db.GlobalTx, public.UserID) ([]ports.RecoveryCode, error) {
	return append([]ports.RecoveryCode(nil), f.recoveryCodes...), nil
}

func (f *fakeFactorUsers) UseRecoveryCode(_ context.Context, _ db.GlobalTx, id uuid.UUID, _ time.Time) error {
	for i, c := range f.recoveryCodes {
		if c.ID == id {
			f.recoveryCodes = append(f.recoveryCodes[:i], f.recoveryCodes[i+1:]...)
			return nil
		}
	}
	return nil
}

func (f *fakeFactorUsers) InsertPasskey(_ context.Context, _ db.GlobalTx, key ports.Passkey) (public.Passkey, error) {
	f.passkeys = append(f.passkeys, key)
	return key.Passkey, nil
}

func (f *fakeFactorUsers) InsertAuthSecurityEvent(context.Context, db.GlobalExec, ports.AuthSecurityEvent) error {
	return nil
}

func (fakeFactorTeams) SetActorID(context.Context, db.GlobalTx, public.UserID) error { return nil }

func (fakeFactorTeams) ListUserMemberships(context.Context, db.GlobalTx, public.UserID, []string) ([]public.Membership, error) {
	return nil, nil
}

func (f *fakeFactorCreds) LockCustomerSession(context.Context, db.GlobalTx, uuid.UUID) (public.Session, error) {
	return f.session, nil
}

func (f *fakeFactorCreds) CreateSession(_ context.Context, _ db.GlobalExec, s public.Session, _ []byte) (public.Session, error) {
	return s, nil
}

func (f *fakeFactorCreds) VerifySessionStepUp(context.Context, db.GlobalTx, uuid.UUID, string, time.Time) error {
	return nil
}

func (f *fakeFactorCeremonies) LockWebAuthnChallenge(_ context.Context, _ db.GlobalTx, id uuid.UUID, purpose string) (ports.WebAuthnChallenge, error) {
	return ports.WebAuthnChallenge{
		ID:          id,
		Purpose:     purpose,
		UserID:      new(f.challengeUserID),
		SessionJSON: []byte(`{}`),
		ExpiresAt:   f.challengeExpiresAt,
	}, nil
}

func (f *fakeFactorCeremonies) ConsumeWebAuthnChallenge(context.Context, db.GlobalTx, uuid.UUID, time.Time) error {
	return nil
}

func (f *fakeFactorCeremonies) CreateMFAChallenge(_ context.Context, _ db.GlobalTx, c domain.MFAChallengeRecord, digest []byte) error {
	if f.mfaByDigest == nil {
		f.mfaByDigest = make(map[[32]byte]domain.MFAChallengeRecord)
	}
	f.mfaByDigest[[32]byte(digest)] = c
	return nil
}

func (f *fakeFactorCeremonies) LockMFAChallenge(_ context.Context, _ db.GlobalTx, digest []byte) (domain.MFAChallengeRecord, error) {
	c, ok := f.mfaByDigest[[32]byte(digest)]
	if !ok {
		return domain.MFAChallengeRecord{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid")
	}
	return c, nil
}

func (f *fakeFactorCeremonies) AttemptOrConsumeMFAChallenge(_ context.Context, _ db.GlobalTx, id uuid.UUID, at time.Time, consume bool) error {
	for k, c := range f.mfaByDigest {
		if c.ID == id {
			if consume {
				c.ConsumedAt = &at
			} else {
				c.Attempts++
			}
			f.mfaByDigest[k] = c
		}
	}
	return nil
}

func (f *fakeFactorCeremonies) LockOAuthSubject(context.Context, db.GlobalExec, string, string) error {
	return nil
}

func (f *fakeFactorCeremonies) FindOAuthIdentity(_ context.Context, _ db.GlobalReader, provider, subject string) (ports.OAuthIdentity, error) {
	for _, l := range f.oauthLinks {
		if l.Provider == provider && l.Subject == subject {
			return l, nil
		}
	}
	return ports.OAuthIdentity{}, apperr.New(apperr.KindNotFound, public.CodeOAuthIdentityNotFound, "not found")
}

func (f *fakeFactorCeremonies) CreateOAuthIdentity(_ context.Context, _ db.GlobalExec, link ports.OAuthIdentity) error {
	f.oauthLinks = append(f.oauthLinks, link)
	return nil
}

func (f *fakeFactorCeremonies) RecordOAuthUse(context.Context, db.GlobalExec, uuid.UUID, public.UserID, time.Time) error {
	return nil
}

func (l *toggleLimiter) Allow(context.Context, string, int64, time.Duration) (redis.RateLimitResult, error) {
	return redis.RateLimitResult{Allowed: l.allow, RetryAfter: time.Second}, nil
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

func TestUnifiedPasskeyMFARecoveryDeferredOAuthLinkAndRateLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	sessID := uuid.NewV4()
	user := public.User{ID: userID, Email: "passkey-only@example.com", EmailNormalized: "passkey-only@example.com", Status: public.UserActive, Locale: "en-US"}

	// Pure-Passkey user (NO TOTP!) to verify P0-14 unified MFA + recovery codes + deferred OAuth auto-link.
	users := &fakeFactorUsers{
		user:     user,
		passkeys: []ports.Passkey{{ID: uuid.NewV7(), UserID: userID}},
	}
	creds := &fakeFactorCreds{
		session: public.Session{ID: sessID, UserID: userID, ExpiresAt: now.Add(time.Hour), StepUpVerifiedAt: &now},
	}
	ceremonies := &fakeFactorCeremonies{}
	pub := &eventstest.FakePublisher{}
	limiter := &toggleLimiter{allow: true}
	clock := shared.NewClock(func() time.Time { return now })
	settings := shared.CustomerSettings{
		OTPPepper:          config.NewSecret("super-secret-pepper-for-tests-123456"),
		StepUpWindow:       5 * time.Minute,
		SessionTTL:         time.Hour,
		FactorChallengeTTL: 5 * time.Minute,
	}
	security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{PublicPerIP: 10})
	globalTx := &dbtest.FakeGlobalTransactor{}
	sessions := shared.NewSessionHelper(globalTx, ports.Repositories{
		Users: users, Teams: fakeFactorTeams{}, Credentials: creds, Ceremonies: ceremonies,
	}, security, nil, rates, clock, settings)
	pendingStore := &memPendingOAuthLinks{}

	svc := factor.New(factor.Deps{
		Users:             users,
		Credentials:       creds,
		Ceremonies:        ceremonies,
		PendingOAuthLinks: pendingStore,
		Sessions:          sessions,
		Security:          security,
		Rates:             rates,
		Clock:             clock,
		Settings:          settings,
	})

	// 1. P0-14: Pure-Passkey user CAN generate recovery codes (not blocked by TOTP-only check!).
	codes, err := svc.RegenerateRecoveryCodes(t.Context(), public.SessionActor{UserID: userID, SessionID: sessID})
	if err != nil || len(codes) == 0 {
		t.Fatalf("P0-14: pure-Passkey user RegenerateRecoveryCodes failed: len=%d err=%v", len(codes), err)
	}

	// 2. P0-14: Pure-Passkey user IS gated on primary login (not silently bypassed!).
	var mfaRes public.LoginResult
	if txErr := globalTx.WithinGlobalTx(t.Context(), nil, func(txCtx context.Context, tx db.GlobalTx) error {
		var gateErr error
		mfaRes, gateErr = svc.GatePrimaryLogin(txCtx, tx, user, "OAUTH", public.LoginClient{ClientIP: "198.51.100.1"})
		return gateErr
	}); txErr != nil {
		t.Fatalf("GatePrimaryLogin failed: %v", txErr)
	}
	if mfaRes.Outcome != public.LoginMFARequired || mfaRes.MFATicket == "" {
		t.Fatalf("P0-14: expected pure-Passkey user to require MFA, got %+v", mfaRes)
	}

	// 3. P0-14: Save deferred OAuth link outside DB tx; link must NOT exist before MFA passes!
	if saveErr := svc.SavePendingOAuthLink(t.Context(), mfaRes.MFATicket, ports.PendingOAuthLink{
		UserID:        userID,
		Provider:      "google",
		Subject:       "sub-123",
		ProviderEmail: user.EmailNormalized,
		EmailVerified: true,
	}); saveErr != nil {
		t.Fatalf("SavePendingOAuthLink failed: %v", saveErr)
	}
	if len(ceremonies.oauthLinks) != 0 {
		t.Fatal("P0-14: OAuth identity must NOT be persisted before MFA passes")
	}

	// 4. VerifyMFAChallenge using recovery code completes login AND persists the deferred OAuth link + emits alert!
	loginRes, err := svc.VerifyMFAChallenge(t.Context(), public.MFAProof{
		Ticket:       mfaRes.MFATicket,
		RecoveryCode: codes[0],
	}, public.LoginClient{ClientIP: "198.51.100.1"})
	if err != nil || loginRes.Outcome != public.LoginAuthenticated {
		t.Fatalf("P0-14: VerifyMFAChallenge with recovery code on pure-Passkey user failed: res=%+v err=%v", loginRes, err)
	}
	if len(ceremonies.oauthLinks) != 1 || ceremonies.oauthLinks[0].Subject != "sub-123" {
		t.Fatalf("P0-14: expected deferred OAuth link to be persisted upon MFA pass, got %+v", ceremonies.oauthLinks)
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
		t.Fatal("P0-14: expected SecurityAlertOAuthLinked event after deferred OAuth link completed")
	}

	// 5. P1-12: FinishPasskeyMFAChallenge enforces rate limit before DB tx.
	limiter.allow = false
	_, err = svc.FinishPasskeyMFAChallenge(t.Context(), "any", uuid.NewV4(), "{}", public.LoginClient{ClientIP: "198.51.100.2"})
	_ = apperrtest.RequireError(t, err, apperr.KindRateLimited, "")
}

func TestFinishPasskeyRegistrationRecordsCOSEAlgorithmMetric(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	sessID := uuid.NewV4()
	user := public.User{ID: userID, Email: "pqc-passkey@example.com", EmailNormalized: "pqc-passkey@example.com", Status: public.UserActive, Locale: "en-US"}

	users := &fakeFactorUsers{user: user}
	creds := &fakeFactorCreds{
		session: public.Session{ID: sessID, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	ceremonies := &fakeFactorCeremonies{
		challengeUserID:    userID.UUID(),
		challengeExpiresAt: now.Add(5 * time.Minute),
	}
	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return now })
	rec := metrics.New(mp, nil, nil, nil)
	settings := shared.CustomerSettings{
		StepUpWindow:       5 * time.Minute,
		FirstFactorWindow:  15 * time.Minute,
		FactorChallengeTTL: 5 * time.Minute,
	}
	security := shared.NewSecurityRecorder(users, pub, pub, nil, rec, clock)
	globalTx := &dbtest.FakeGlobalTransactor{}
	sessions := shared.NewSessionHelper(globalTx, ports.Repositories{
		Users: users, Teams: fakeFactorTeams{}, Credentials: creds, Ceremonies: ceremonies,
	}, security, nil, nil, clock, settings)

	svc := factor.New(factor.Deps{
		Users:       users,
		Credentials: creds,
		Ceremonies:  ceremonies,
		WebAuthn: stubRegWebAuthn{result: ports.WebAuthnRegistrationResult{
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
		public.SessionActor{UserID: userID, SessionID: sessID},
		uuid.NewV4(),
		"YubiKey PQC",
		"{}",
	); err != nil {
		t.Fatalf("FinishPasskeyRegistration failed: %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var gotAlg string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "iam.webauthn.credential.registrations" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						if v, exists := dp.Attributes.Value("cose_alg"); exists && dp.Value == 1 {
							gotAlg = v.AsString()
						}
					}
				}
			}
		}
	}
	if gotAlg != "ML-DSA-87" {
		t.Fatalf("iam.webauthn.credential.registrations cose_alg = %q, want %q", gotAlg, "ML-DSA-87")
	}
}

func TestTOTPEnrollmentUsesKeyringAndSurvivesKeyRotation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	sessID := uuid.NewV4()
	user := public.User{ID: userID, Email: "totp-rotate@example.com", EmailNormalized: "totp-rotate@example.com", Status: public.UserActive, Locale: "en-US"}

	users := &fakeFactorUsers{user: user}
	creds := &fakeFactorCreds{
		session: public.Session{ID: sessID, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	ceremonies := &fakeFactorCeremonies{}
	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return now })
	limiter := &toggleLimiter{allow: true}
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
		security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
		sessions := shared.NewSessionHelper(globalTx, ports.Repositories{
			Users: users, Teams: fakeFactorTeams{}, Credentials: creds, Ceremonies: ceremonies,
		}, security, nil, rates, clock, settings)
		return factor.New(factor.Deps{
			Users: users, Credentials: creds, Ceremonies: ceremonies,
			Sessions: sessions, Security: security, Rates: rates, Clock: clock, Settings: settings,
		})
	}

	// Enroll under v1 keyring.
	enrollSvc := buildSvc(krV1, config.NewSecret(keyV1))
	enrolled, err := enrollSvc.BeginTOTPEnrollment(t.Context(), public.SessionActor{UserID: userID, SessionID: sessID})
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment failed: %v", err)
	}
	var env kcrypto.SealedEnvelope
	if unmarshalErr := json.Unmarshal(users.totp.SecretCiphertext, &env); unmarshalErr != nil || env.V != 1 || env.Kid != "v1" {
		t.Fatalf("expected stored TOTP ciphertext to be SealedEnvelope kid=v1, got env=%+v err=%v", env, unmarshalErr)
	}

	// Confirm enrollment after rotating service keyring to v2 (with v1 in PreviousTOTPKeys).
	code, err := totp.GenerateCode(enrolled.SecretBase32, now)
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	rotatedSvc := buildSvc(krV2, config.NewSecret(keyV2), config.NewSecret(keyV1))
	codes, err := rotatedSvc.ConfirmTOTPEnrollment(t.Context(), public.SessionActor{UserID: userID, SessionID: sessID}, code)
	if err != nil || len(codes) == 0 {
		t.Fatalf("ConfirmTOTPEnrollment after key rotation failed: codes=%d err=%v", len(codes), err)
	}
}
