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
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
)

const (
	mfaTicketPrefix          = "mc_mfa"
	mfaTicketRandomLen       = 32
	rateLimitTOTPConfirmUser = "iam:totp.confirm:user"
	rateLimitMFAVerifyIP     = "iam:mfa.verify:ip"
	rateLimitMFAVerifyTicket = "iam:mfa.verify:ticket"
)

// BeginTOTPEnrollment replaces only an unverified factor and returns its secret once.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, actor public.SessionActor) (public.TOTPEnrollment, error) {
	var out public.TOTPEnrollment
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		keys, factor, facErr := s.customerFactors(txCtx, tx, user.ID)
		if facErr != nil {
			return facErr
		}
		now := s.clock.Now()
		if enrollErr := domain.CheckEnrollmentForAssurance(
			session.CreatedAt, session.AAL, session.StepUpVerifiedAt,
			len(keys) > 0 || factor.VerifiedAt != nil,
			s.settings.FirstFactorWindowOrDefault(), s.settings.StepUpWindow,
			now,
		); enrollErr != nil {
			return enrollErr
		}
		if factor.VerifiedAt != nil {
			return apperr.New(apperr.KindConflict, public.CodeTOTPAlreadyEnabled, "TOTP is already enabled")
		}
		if _, pepErr := s.recoveryCodePepper(); pepErr != nil {
			return pepErr
		}
		secretBase32, otpauthURI, err := domain.GenerateTOTPSecret(s.settings.TOTPIssuer, user.Email)
		if err != nil {
			return err
		}
		ciphertext, err := domain.EncryptTOTPSecret(s.settings.TOTPKeyring, user.ID, secretBase32)
		if err != nil {
			return err
		}
		if err := s.mfa.UpsertPendingTOTP(txCtx, tx, ports.TOTPFactor{
			UserID:           user.ID,
			SecretCiphertext: ciphertext,
			Issuer:           s.settings.TOTPIssuer,
			AccountName:      user.Email,
			UpdatedAt:        now,
		}); err != nil {
			return err
		}
		out = public.TOTPEnrollment{SecretBase32: secretBase32, OTPAuthURI: otpauthURI}
		return nil
	})
	if err != nil {
		return public.TOTPEnrollment{}, err
	}
	return out, nil
}

// ConfirmTOTPEnrollment proves the pending secret and atomically activates TOTP and recovery codes.
func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, actor public.SessionActor, code string) ([]string, error) {
	if err := s.rates.AllowBucket(ctx, rateLimitTOTPConfirmUser, actor.UserID.String(), s.rates.AuthActionLimit()); err != nil {
		return nil, err
	}
	var codes []string
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		keys, factor, facErr := s.customerFactors(txCtx, tx, user.ID)
		if facErr != nil {
			return facErr
		}
		now := s.clock.Now()
		if enrollErr := domain.CheckEnrollmentForAssurance(
			session.CreatedAt, session.AAL, session.StepUpVerifiedAt,
			len(keys) > 0 || factor.VerifiedAt != nil,
			s.settings.FirstFactorWindowOrDefault(), s.settings.StepUpWindow,
			now,
		); enrollErr != nil {
			return enrollErr
		}
		if factor.VerifiedAt != nil {
			return apperr.New(apperr.KindConflict, public.CodeTOTPAlreadyEnabled, "TOTP is already enabled")
		}
		ok, err := s.verifyTOTP(txCtx, tx, factor, code, now)
		if err != nil {
			return err
		}
		if !ok {
			return domain.OTPInvalid()
		}
		codes, err = s.replaceRecoveryCodes(txCtx, tx, user.ID, now)
		if err != nil {
			return err
		}
		if err := s.sessionRepo.VerifySessionStepUp(txCtx, tx, session.ID, shared.AAL2, now); err != nil {
			return err
		}
		if err := s.sessionRepo.ClearOtherSessionsStepUp(txCtx, tx, user.ID, session.ID); err != nil {
			return err
		}
		return s.security.EmitFactorAlert(txCtx, tx, user, shared.AuditTOTPEnable, shared.AuditTargetTOTPFactor, user.ID.UUID(), public.SecurityAlertTOTPEnabled, "", "", now)
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// DisableTOTP removes the TOTP factor after recent step-up, preserving recovery codes if passkeys remain.
func (s *Service) DisableTOTP(ctx context.Context, actor public.SessionActor) error {
	return s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		now := s.clock.Now()
		if err := s.sessions.CheckSessionStepUp(txCtx, tx, user.ID, session, now); err != nil {
			return err
		}
		factors, err := s.sessions.LoadEnrolledFactors(txCtx, tx, user)
		if err != nil {
			return err
		}
		userAgg := domain.RehydrateUser(user, factors)
		if removeErr := userAgg.ValidateFactorRemoval(domain.FactorRef{Kind: domain.FactorTOTP}); removeErr != nil {
			return removeErr
		}
		removed, err := s.mfa.DeleteTOTP(txCtx, tx, user.ID)
		if err != nil || !removed {
			return err
		}
		// Only discard unused recovery codes when no other strong factor (passkey) remains enrolled.
		if len(factors.PasskeyIDs) == 0 {
			if err := s.mfa.DeleteRecoveryCodes(txCtx, tx, user.ID, true); err != nil {
				return err
			}
		}
		return s.security.EmitFactorAlert(txCtx, tx, user, shared.AuditTOTPDisable, shared.AuditTargetTOTPFactor, user.ID.UUID(), public.SecurityAlertTOTPDisabled, "", "", now)
	})
}

// GetMFAStatus returns enabled factor metadata without ever returning secrets.
func (s *Service) GetMFAStatus(ctx context.Context, actor public.SessionActor) (public.MFAStatus, error) {
	if s.mfa == nil {
		return public.MFAStatus{}, shared.NotConfigured("MFA repository")
	}
	var out public.MFAStatus
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, _ public.Session) error {
		var err error
		out, err = s.mfa.GetMFAStatus(txCtx, tx, user.ID)
		return err
	})
	return out, err
}

// RegenerateRecoveryCodes invalidates the previous recovery-code set when issuing new codes
// for any customer with an active strong factor (TOTP or Passkey).
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, actor public.SessionActor) ([]string, error) {
	var codes []string
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		now := s.clock.Now()
		if err := s.sessions.CheckSessionStepUp(txCtx, tx, user.ID, session, now); err != nil {
			return err
		}
		keys, factor, err := s.customerFactors(txCtx, tx, user.ID)
		if err != nil {
			return err
		}
		if len(keys) == 0 && factor.VerifiedAt == nil {
			return apperr.New(apperr.KindPrecondition, public.CodeTOTPNotEnabled, "no strong authentication factor is enabled")
		}
		codes, err = s.replaceRecoveryCodes(txCtx, tx, user.ID, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) verifyTOTP(ctx context.Context, tx db.GlobalTx, factor ports.TOTPFactor, code string, now time.Time) (bool, error) {
	if factor.UserID.IsZero() || len(code) != domain.TOTPCodeDigits {
		return false, nil
	}
	secret, err := domain.DecryptTOTPSecret(s.settings.TOTPKeyring, factor.UserID, factor.SecretCiphertext, s.settings.ExposeLegacyTOTPKeys()...)
	if err != nil {
		return false, err
	}
	step, ok := domain.MatchTOTPStep(secret, code, now)
	if !ok || step <= factor.LastUsedStep {
		return false, nil
	}
	return true, s.mfa.RecordTOTPStep(ctx, tx, factor.UserID, step, now)
}

func (s *Service) recoveryCodePepper() ([]byte, error) {
	if !s.settings.OTPPepper.IsEmpty() {
		return []byte(s.settings.OTPPepper.ExposeSecret()), nil
	}
	if !s.settings.TOTPEncryptionKey.IsEmpty() {
		return domain.DeriveRecoveryCodePepper(s.settings.TOTPEncryptionKey.ExposeSecret())
	}
	return nil, shared.NotConfigured("recovery code pepper")
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, tx db.GlobalTx, user public.UserID, now time.Time) ([]string, error) {
	pepper, err := s.recoveryCodePepper()
	if err != nil {
		return nil, err
	}
	if delErr := s.mfa.DeleteRecoveryCodes(ctx, tx, user, false); delErr != nil {
		return nil, delErr
	}
	pairs, err := domain.GenerateRecoveryCodes(domain.DefaultRecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	codes := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		if err := s.mfa.InsertRecoveryCode(ctx, tx, user, ports.RecoveryCode{
			ID:   uuid.NewV7(),
			HMAC: domain.RecoveryCodeHMAC(pepper, user, pair.Normalized),
		}, now); err != nil {
			return nil, err
		}
		codes = append(codes, pair.Formatted)
	}
	return codes, nil
}

func (s *Service) verifyRecoveryCode(ctx context.Context, tx db.GlobalTx, user public.UserID, code string, now time.Time) (bool, error) {
	pepper, err := s.recoveryCodePepper()
	if err != nil {
		return false, err
	}
	normalized, ok := domain.NormalizeRecoveryCode(code)
	if !ok {
		return false, nil
	}
	rows, err := s.mfa.ListUnusedRecoveryCodes(ctx, tx, user)
	if err != nil {
		return false, err
	}
	digest := domain.RecoveryCodeHMAC(pepper, user, normalized)
	var match uuid.UUID
	for _, row := range rows {
		if crypto.ConstantTimeEqual(row.HMAC, digest) {
			match = row.ID
		}
	}
	if match == uuid.Nil() {
		return false, nil
	}
	return true, s.mfa.UseRecoveryCode(ctx, tx, match, now)
}

// GatePrimaryLogin enforces unified strong-factor MFA (TOTP or Passkey) after a primary proof.
func (s *Service) GatePrimaryLogin(ctx context.Context, tx db.GlobalTx, user public.User, primary string, client public.LoginClient) (public.LoginResult, error) {
	if s == nil || s.mfa == nil || s.mfaChallenges == nil {
		return public.LoginResult{}, nil
	}
	status, err := s.mfa.GetMFAStatus(ctx, tx, user.ID)
	if err != nil || (!status.TOTPEnabled && status.PasskeyCount == 0) {
		return public.LoginResult{}, err
	}
	ticket, _, digest, err := crypto.GenerateStructuredToken(mfaTicketPrefix, mfaTicketRandomLen)
	if err != nil {
		return public.LoginResult{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate MFA ticket")
	}
	now := s.clock.Now()
	mfaAgg, err := domain.NewMFAChallenge(
		uuid.NewV4(), user.ID, primary, s.settings.FactorChallengeTTLOrDefault(),
		domain.MaskIP(client.ClientIP), domain.SummarizeUserAgent(client.UserAgent), now,
	)
	if err != nil {
		return public.LoginResult{}, err
	}
	if err := s.mfaChallenges.CreateMFAChallenge(ctx, tx, mfaAgg.Record, digest[:]); err != nil {
		return public.LoginResult{}, err
	}
	var methods []string
	if status.TOTPEnabled {
		methods = append(methods, shared.MethodTOTP)
	}
	if status.PasskeyCount > 0 {
		methods = append(methods, shared.MethodPasskey)
	}
	if status.RecoveryCodesRemaining > 0 {
		methods = append(methods, shared.MethodRecovery)
	}
	return public.LoginResult{Outcome: public.LoginMFARequired, MFATicket: ticket, MFAMethods: methods}, nil
}

// SavePendingOAuthLink stores an auto-link deferred until MFA completes, outside any DB transaction.
func (s *Service) SavePendingOAuthLink(ctx context.Context, ticket string, link ports.PendingOAuthLink) error {
	if s == nil || s.pendingOAuthLinks == nil || ticket == "" {
		return nil
	}
	digest := crypto.SHA256Sum(ticket)
	return s.pendingOAuthLinks.Save(ctx, digest[:], link, s.settings.FactorChallengeTTLOrDefault())
}

func (s *Service) withPendingMFA(
	ctx context.Context,
	ticket string,
	fn func(context.Context, db.GlobalTx, domain.MFAChallengeRecord, public.User, ports.TOTPFactor, time.Time) error,
) error {
	if s.mfaChallenges == nil {
		return shared.NotConfigured("MFA challenge repository")
	}
	if prefix, ok := crypto.VerifyStructuredTokenCRC32(ticket); !ok || prefix != mfaTicketPrefix {
		return domain.MFAInvalid()
	}
	digest := crypto.SHA256Sum(ticket)
	return s.sessions.WithinFactors(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		challenge, err := s.mfaChallenges.LockMFAChallenge(txCtx, tx, digest[:])
		if shared.HasCode(err, public.CodeMFAInvalid) {
			return domain.MFAInvalid()
		}
		if err != nil {
			return err
		}
		now := s.clock.Now()
		mfaAgg := domain.RehydrateMFAChallenge(challenge)
		if challenge.ConsumedAt != nil || challenge.Attempts >= challenge.MaxAttempts || !challenge.ExpiresAt.After(now) {
			return domain.MFAInvalid()
		}
		user, err := s.sessions.LockActiveCustomer(txCtx, tx, challenge.UserID)
		if shared.HasCode(err, public.CodeUserInactive) {
			return domain.MFAInvalid()
		}
		if err != nil {
			return err
		}
		keys, factor, facErr := s.customerFactors(txCtx, tx, user.ID)
		if facErr != nil {
			return facErr
		}
		hasStrongFactor := factor.VerifiedAt != nil || len(keys) > 0
		if err := mfaAgg.ValidateUsable(hasStrongFactor, now); err != nil {
			return err
		}
		return fn(txCtx, tx, challenge, user, factor, now)
	})
}

// VerifyMFAChallenge consumes one TOTP step or one recovery code before issuing an AAL2 session,
// completing any deferred OAuth auto-link with zero Redis calls inside the PG FOR UPDATE transaction.
func (s *Service) VerifyMFAChallenge(ctx context.Context, proof public.MFAProof, client public.LoginClient) (public.LoginResult, error) {
	method := mfaVerifyMetricMethod(proof)
	if err := s.limitVerifyMFARequest(ctx, proof.Ticket, client.ClientIP); err != nil {
		s.metrics.RecordAuthnResult(ctx, method, "", err)
		return public.LoginResult{}, err
	}
	ticketDigest, pendingLink := s.loadPendingOAuthLink(ctx, proof.Ticket)
	out, denial, err := s.executeVerifyMFAChallenge(ctx, proof, client, pendingLink)
	if err != nil {
		s.metrics.RecordAuthnResult(ctx, method, "", err)
		return public.LoginResult{}, err
	}
	if denial != nil {
		s.metrics.RecordAuthnResult(ctx, method, "", denial)
		return public.LoginResult{}, denial
	}
	if pendingLink != nil && s.pendingOAuthLinks != nil {
		s.pendingOAuthLinks.Delete(ctx, ticketDigest[:])
	}
	s.metrics.RecordAuthnResult(ctx, method, out.Outcome, nil)
	return out, nil
}

func mfaVerifyMetricMethod(proof public.MFAProof) string {
	if proof.RecoveryCode != "" && proof.TOTPCode == "" {
		return metrics.AuthnMethodRecoveryCode
	}
	return metrics.AuthnMethodTOTPMFA
}

func (s *Service) loadPendingOAuthLink(ctx context.Context, ticket string) ([32]byte, *ports.PendingOAuthLink) {
	ticketDigest := crypto.SHA256Sum(ticket)
	if s.pendingOAuthLinks == nil || ticket == "" {
		return ticketDigest, nil
	}
	if link, found, _ := s.pendingOAuthLinks.Load(ctx, ticketDigest[:]); found {
		return ticketDigest, &link
	}
	return ticketDigest, nil
}

func (s *Service) executeVerifyMFAChallenge(
	ctx context.Context,
	proof public.MFAProof,
	client public.LoginClient,
	pendingLink *ports.PendingOAuthLink,
) (public.LoginResult, error, error) {
	var (
		out    public.LoginResult
		denial error
	)
	err := s.withPendingMFA(ctx, proof.Ticket, func(txCtx context.Context, tx db.GlobalTx, challenge domain.MFAChallengeRecord, user public.User, factor ports.TOTPFactor, now time.Time) error {
		denial = nil
		mfaAgg := domain.RehydrateMFAChallenge(challenge)
		if proof.TOTPCode != "" && proof.RecoveryCode == "" {
			if totpErr := mfaAgg.ValidateTOTPUsable(factor.VerifiedAt); totpErr != nil {
				return totpErr
			}
		}
		ok, proofErr := s.verifyMFAProof(txCtx, tx, user.ID, factor, proof, now)
		if proofErr != nil {
			return proofErr
		}
		denial = mfaAgg.RecordVerification(ok, now)
		if mfaErr := s.mfaChallenges.AttemptOrConsumeMFAChallenge(txCtx, tx, challenge.ID, now, denial == nil); mfaErr != nil || denial != nil {
			return mfaErr
		}
		if linkErr := s.completePendingOAuthLinkTx(txCtx, tx, user, pendingLink, now); linkErr != nil {
			return linkErr
		}
		var loginErr error
		out, loginErr = s.sessions.CompleteSessionLogin(txCtx, tx, user, client, true)
		return loginErr
	})
	return out, denial, err
}

func (s *Service) limitVerifyMFARequest(ctx context.Context, ticket, clientIP string) error {
	if err := s.rates.AllowBucket(ctx, rateLimitMFAVerifyIP, domain.RateIPKey(clientIP), s.rates.PublicIPLimit()); err != nil {
		return err
	}
	if ticket != "" {
		return s.rates.AllowBucket(ctx, rateLimitMFAVerifyTicket, ticket, s.rates.AuthActionLimit())
	}
	return nil
}

func (s *Service) verifyMFAProof(ctx context.Context, tx db.GlobalTx, userID public.UserID, factor ports.TOTPFactor, proof public.MFAProof, now time.Time) (bool, error) {
	switch {
	case proof.TOTPCode != "" && proof.RecoveryCode == "":
		return s.verifyTOTP(ctx, tx, factor, proof.TOTPCode, now)
	case proof.RecoveryCode != "" && proof.TOTPCode == "":
		return s.verifyRecoveryCode(ctx, tx, userID, proof.RecoveryCode, now)
	default:
		return false, nil
	}
}
