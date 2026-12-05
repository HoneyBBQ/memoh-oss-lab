package factor

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
)

const (
	stepUpPurpose          = "STEP_UP"
	rateLimitStepUpSend    = "step_up.send"
	stepUpCodeDigits       = 6
	stepUpDedupPrefix      = "iam.step_up:"
	rateLimitStepUpTOTPUsr = "iam:step_up.totp:user"
	stepUpHMACDomain       = "STEP_UP\x00"
)

// BeginStepUp advertises strong methods when available, otherwise sends a session-bound email challenge.
// All Redis rate-limit calls execute strictly OUTSIDE PG FOR UPDATE transactions (P1-12).
func (s *Service) BeginStepUp(ctx context.Context, actor public.SessionActor, clientIP string) (public.StepUpOptions, error) {
	strongMethods, userEmail, err := s.checkStepUpPreconditions(ctx, actor)
	if err != nil {
		return public.StepUpOptions{}, err
	}
	if len(strongMethods) > 0 {
		return public.StepUpOptions{Methods: strongMethods}, nil
	}
	// Phase 2: charge email step-up rate limiter OUTSIDE any PG transaction (P1-12).
	if limitErr := s.rates.LimitPublicRequest(ctx, rateLimitStepUpSend, clientIP, userEmail); limitErr != nil {
		return public.StepUpOptions{}, limitErr
	}
	// Phase 3: re-verify factors & persist the session-bound email OTP challenge atomically.
	var (
		out      public.StepUpOptions
		deferred []notif.CriticalMessage
	)
	err = s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		out, deferred = public.StepUpOptions{}, nil
		return s.issueEmailStepUpTx(txCtx, tx, user, session, clientIP, &out, &deferred)
	})
	if err != nil {
		return public.StepUpOptions{}, err
	}
	if flushErr := s.mailer.FlushDeferred(ctx, deferred); flushErr != nil {
		return public.StepUpOptions{}, flushErr
	}
	return out, nil
}

// VerifyStepUp verifies either a strong TOTP proof or, only without a strong factor, the session's email OTP challenge.
func (s *Service) VerifyStepUp(ctx context.Context, actor public.SessionActor, proof public.StepUpProof) error {
	err := s.verifyStepUp(ctx, actor, proof)
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodStepUp, public.LoginAuthenticated, err)
	return err
}

func (s *Service) verifyStepUp(ctx context.Context, actor public.SessionActor, proof public.StepUpProof) error {
	if proof.TOTPCode != "" && (proof.OTPCode != "" || proof.ChallengeID != uuid.Nil()) {
		return domain.Invalid("provide exactly one step-up proof")
	}
	if proof.TOTPCode != "" {
		if err := s.rates.AllowBucket(ctx, rateLimitStepUpTOTPUsr, actor.UserID.String(), s.rates.AuthActionLimit()); err != nil {
			return err
		}
	}
	var denied bool
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		denied = false
		return s.verifyStepUpTx(txCtx, tx, user, session, proof, &denied)
	})
	if err == nil && denied {
		return domain.OTPInvalid()
	}
	return err
}

func (s *Service) verifyStepUpTx(
	txCtx context.Context,
	tx db.GlobalTx,
	user public.User,
	session public.Session,
	proof public.StepUpProof,
	denied *bool,
) error {
	keys, factor, facErr := s.customerFactors(txCtx, tx, user.ID)
	if facErr != nil {
		return facErr
	}
	now := s.clock.Now()
	if proof.TOTPCode != "" {
		return s.verifyStepUpTOTP(txCtx, tx, factor, session.ID, proof.TOTPCode, now)
	}
	if len(keys) > 0 || factor.VerifiedAt != nil {
		return apperr.New(apperr.KindPermissionDenied, public.CodeStepUpRequired, "step-up requires a passkey or verified TOTP")
	}
	if !s.sessions.EmailLoginAvailable(user) {
		return shared.NotConfigured("email step-up verification")
	}
	ok, verErr := s.verifyStepUpEmail(txCtx, tx, user, session, proof, now)
	if verErr != nil {
		return verErr
	}
	*denied = !ok
	if *denied {
		return nil
	}
	if s.sessionRepo == nil {
		return shared.NotConfigured("session repository")
	}
	return s.sessionRepo.VerifySessionStepUp(txCtx, tx, session.ID, shared.AAL1, now)
}

// RequireStepUp locks the live session and checks its current assurance timestamp.
func (s *Service) RequireStepUp(ctx context.Context, tx db.GlobalTx, sessionID uuid.UUID) error {
	if s.sessionRepo == nil {
		return shared.NotConfigured("factor database ports")
	}
	session, err := s.sessions.LockLiveSession(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	return domain.CheckStepUp(session.StepUpVerifiedAt, s.settings.StepUpWindow, s.clock.Now())
}

func (s *Service) verifyStepUpTOTP(ctx context.Context, tx db.GlobalTx, factor ports.TOTPFactor, sessionID uuid.UUID, code string, now time.Time) error {
	if factor.VerifiedAt == nil {
		return domain.OTPInvalid()
	}
	ok, err := s.verifyTOTP(ctx, tx, factor, code, now)
	if err != nil {
		return err
	}
	if !ok {
		return domain.OTPInvalid()
	}
	if s.sessionRepo == nil {
		return shared.NotConfigured("session repository")
	}
	return s.sessionRepo.VerifySessionStepUp(ctx, tx, sessionID, shared.AAL2, now)
}

func (s *Service) verifyStepUpEmail(ctx context.Context, tx db.GlobalTx, user public.User, session public.Session, proof public.StepUpProof, now time.Time) (bool, error) {
	if s.otp == nil {
		return false, shared.NotConfigured("OTP repository")
	}
	row, err := s.otp.LockStepUpOTP(ctx, tx, proof.ChallengeID)
	if shared.HasCode(err, public.CodeOTPChallengeNotFound) {
		return false, domain.OTPInvalid()
	}
	if err != nil {
		return false, err
	}
	challenge := domain.RehydrateOTPChallenge(row)
	if !challenge.IsUsable(stepUpPurpose, user.EmailNormalized, now) {
		return false, domain.OTPInvalid()
	}
	digest := s.stepUpHMAC(row.ID, session.ID, user.EmailNormalized, proof.OTPCode)
	ok := len(proof.OTPCode) == stepUpCodeDigits && crypto.ConstantTimeEqual(row.CodeHMAC, digest)
	updated, err := s.otp.AttemptOrConsumeOTPChallenge(ctx, tx, row.ID, now, ok)
	return ok && updated, err
}

func (s *Service) stepUpHMAC(id, sessionID uuid.UUID, email, code string) []byte {
	return crypto.HMACSHA256([]byte(s.settings.OTPPepper.ExposeSecret()), stepUpHMACDomain+id.String()+"\x00"+sessionID.String()+"\x00"+email+"\x00"+code)
}

func (s *Service) checkStepUpPreconditions(ctx context.Context, actor public.SessionActor) ([]string, string, error) {
	var (
		strongMethods []string
		userEmail     string
	)
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, _ public.Session) error {
		methods, facErr := s.enrolledStrongMethods(txCtx, tx, user.ID)
		if facErr != nil {
			return facErr
		}
		if len(methods) > 0 {
			strongMethods = methods
			return nil
		}
		if !s.sessions.EmailLoginAvailable(user) {
			return shared.NotConfigured("email step-up delivery")
		}
		userEmail = user.EmailNormalized
		return nil
	})
	return strongMethods, userEmail, err
}

func (s *Service) enrolledStrongMethods(ctx context.Context, tx db.GlobalTx, userID public.UserID) ([]string, error) {
	keys, factor, err := s.customerFactors(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	var methods []string
	if len(keys) > 0 {
		methods = append(methods, shared.MethodPasskey)
	}
	if factor.VerifiedAt != nil {
		methods = append(methods, shared.MethodTOTP)
	}
	return methods, nil
}

func (s *Service) issueEmailStepUpTx(
	txCtx context.Context,
	tx db.GlobalTx,
	user public.User,
	session public.Session,
	clientIP string,
	out *public.StepUpOptions,
	deferred *[]notif.CriticalMessage,
) error {
	methods, facErr := s.enrolledStrongMethods(txCtx, tx, user.ID)
	if facErr != nil {
		return facErr
	}
	if len(methods) > 0 {
		out.Methods = methods
		return nil
	}
	if !s.sessions.EmailLoginAvailable(user) {
		return shared.NotConfigured("email step-up delivery")
	}
	code, codeErr := crypto.RandomDigits(stepUpCodeDigits)
	if codeErr != nil {
		return apperr.Wrap(codeErr, apperr.KindInternal, public.CodeStoreFailed, "failed to generate step-up OTP")
	}
	now := s.clock.Now()
	challenge := public.SendEmailOTPResult{ChallengeID: uuid.NewV4(), ExpiresAt: now.Add(s.settings.OTPTTL)}
	otpAgg, aggErr := domain.NewOTPChallenge(
		challenge.ChallengeID, user.EmailNormalized, stepUpPurpose,
		s.stepUpHMAC(challenge.ChallengeID, session.ID, user.EmailNormalized, code),
		s.settings.OTPMaxAttempts, s.settings.OTPTTL,
		domain.MaskIP(clientIP), s.locale.Normalize(user.Locale), now,
	)
	if aggErr != nil {
		return aggErr
	}
	if s.otp == nil {
		return shared.NotConfigured("OTP repository")
	}
	if createErr := s.otp.CreateOTPChallenge(txCtx, tx, otpAgg.Record); createErr != nil {
		return createErr
	}
	if enqErr := s.mailer.EnqueueInTx(txCtx, tx, notif.CriticalMessage{
		DedupKey:  stepUpDedupPrefix + challenge.ChallengeID.String(),
		ToEmail:   user.Email,
		Locale:    s.locale.Normalize(user.Locale),
		ExpiresAt: challenge.ExpiresAt,
		Payload:   notif.AuthOTPPayload{Code: crypto.NewBearer(code), ValidMinutes: int(s.settings.OTPTTL / time.Minute)},
	}, deferred); enqErr != nil {
		return enqErr
	}
	out.Methods = []string{shared.MethodEmailOTP}
	out.EmailChallenge = &challenge
	return nil
}
