package factor

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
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
	passkeyRegister       = "REGISTER"
	passkeyLogin          = "LOGIN"
	passkeyMFA            = "MFA"
	passkeyStepUp         = "STEP_UP"
	rateLimitPasskeyBegin = "passkey.begin"
	rateLimitPasskeyFin   = "passkey.finish"
	//nolint:gosec // G101: rate-limit bucket key, not a credential.
	rateLimitPasskeyMFATicket = "iam:mfa.passkey:ticket"
	//nolint:gosec // G101: rate-limit bucket key, not a credential.
	rateLimitPasskeyMFAIP     = "iam:mfa.passkey:ip"
	passkeyMFATicketRateLimit = 10
	maxPasskeyNicknameLen     = 256
)

func (s *Service) saveWebAuthn(
	ctx context.Context,
	tx db.GlobalTx,
	purpose string,
	userID, mfaID *uuid.UUID,
	optionsJSON string,
	stateJSON []byte,
) (public.WebAuthnOptions, error) {
	if s.webauthnChallenges == nil {
		return public.WebAuthnOptions{}, shared.NotConfigured("WebAuthn challenge repository")
	}
	now := s.clock.Now()
	id := uuid.NewV4()
	if err := s.webauthnChallenges.CreateWebAuthnChallenge(ctx, tx, ports.WebAuthnChallenge{
		ID:             id,
		Purpose:        purpose,
		UserID:         userID,
		MFAChallengeID: mfaID,
		SessionJSON:    stateJSON,
		ExpiresAt:      now.Add(s.settings.FactorChallengeTTLOrDefault()),
		CreatedAt:      now,
	}); err != nil {
		return public.WebAuthnOptions{}, err
	}
	return public.WebAuthnOptions{ChallengeID: id, OptionsJSON: optionsJSON}, nil
}

func (s *Service) loadWebAuthnState(
	ctx context.Context,
	tx db.GlobalTx,
	id uuid.UUID,
	purpose string,
	userID, mfaID *uuid.UUID,
) ([]byte, error) {
	if s.webauthnChallenges == nil {
		return nil, shared.NotConfigured("WebAuthn challenge repository")
	}
	c, err := s.webauthnChallenges.LockWebAuthnChallenge(ctx, tx, id, purpose)
	if shared.HasCode(err, public.CodePasskeyInvalid) {
		return nil, domain.PasskeyInvalid()
	}
	if err != nil {
		return nil, err
	}
	if c.ConsumedAt != nil || !c.ExpiresAt.After(s.clock.Now()) || !sameOptionalID(userID, c.UserID) || !sameOptionalID(mfaID, c.MFAChallengeID) {
		return nil, domain.PasskeyInvalid()
	}
	return c.SessionJSON, nil
}

func sameOptionalID(a, b *uuid.UUID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// BeginPasskeyRegistration checks enrollment authority and returns WebAuthn creation options.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, actor public.SessionActor) (public.WebAuthnOptions, error) {
	if s.wa == nil {
		return public.WebAuthnOptions{}, shared.NotConfigured("WebAuthn relying party")
	}
	var out public.WebAuthnOptions
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		keys, factor, facErr := s.customerFactors(txCtx, tx, user.ID)
		if facErr != nil {
			return facErr
		}
		if enrollErr := domain.CheckEnrollmentForAssurance(
			session.CreatedAt, session.AAL, session.StepUpVerifiedAt,
			len(keys) > 0 || factor.VerifiedAt != nil,
			s.settings.FirstFactorWindowOrDefault(), s.settings.StepUpWindow,
			s.clock.Now(),
		); enrollErr != nil {
			return enrollErr
		}
		optionsJSON, stateJSON, regErr := s.wa.BeginRegistration(user, keys, &session.ID)
		if regErr != nil {
			return regErr
		}
		out, regErr = s.saveWebAuthn(txCtx, tx, passkeyRegister, new(user.ID.UUID()), nil, optionsJSON, stateJSON)
		return regErr
	})
	if err != nil {
		return public.WebAuthnOptions{}, err
	}
	return out, nil
}

// FinishPasskeyRegistration verifies the browser response and saves the key, session upgrade, security event, and alert.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, actor public.SessionActor, id uuid.UUID, nickname, rawJSON string) (public.Passkey, error) {
	if s.wa == nil {
		return public.Passkey{}, shared.NotConfigured("WebAuthn relying party")
	}
	nickname, err := s.passkeyNickname(nickname)
	if err != nil {
		return public.Passkey{}, err
	}
	var (
		out     public.Passkey
		coseAlg string
	)
	err = s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		var regErr error
		out, coseAlg, regErr = s.finishPasskeyRegistrationTx(txCtx, tx, user, session, id, nickname, rawJSON)
		return regErr
	})
	if err != nil {
		return public.Passkey{}, err
	}
	s.metrics.RecordWebAuthnRegistration(ctx, coseAlg)
	return out, nil
}

func (s *Service) finishPasskeyRegistrationTx(
	ctx context.Context,
	tx db.GlobalTx,
	user public.User,
	session public.Session,
	id uuid.UUID,
	nickname, rawJSON string,
) (public.Passkey, string, error) {
	keys, factor, err := s.customerFactors(ctx, tx, user.ID)
	if err != nil {
		return public.Passkey{}, "", err
	}
	now := s.clock.Now()
	if enrollErr := domain.CheckEnrollmentForAssurance(
		session.CreatedAt, session.AAL, session.StepUpVerifiedAt,
		len(keys) > 0 || factor.VerifiedAt != nil,
		s.settings.FirstFactorWindowOrDefault(), s.settings.StepUpWindow,
		now,
	); enrollErr != nil {
		return public.Passkey{}, "", enrollErr
	}
	stateJSON, err := s.loadWebAuthnState(ctx, tx, id, passkeyRegister, new(user.ID.UUID()), nil)
	if err != nil {
		return public.Passkey{}, "", err
	}
	cred, err := s.wa.FinishRegistration(user, keys, stateJSON, &session.ID, rawJSON)
	if err != nil {
		return public.Passkey{}, "", err
	}
	metadata := public.Passkey{
		ID: uuid.NewV7(), Nickname: nickname, CreatedAt: now,
		BackupEligible: cred.BackupEligible, BackupState: cred.BackupState,
	}
	out, err := s.passkeys.InsertPasskey(ctx, tx, ports.Passkey{
		Passkey: metadata, UserID: user.ID, CredentialID: cred.CredentialID, PublicKey: cred.PublicKey,
		AttestationType: cred.AttestationType, AAGUID: cred.AAGUID, SignCount: cred.SignCount, Transports: cred.Transports,
	})
	if err != nil {
		return public.Passkey{}, "", err
	}
	if err := s.webauthnChallenges.ConsumeWebAuthnChallenge(ctx, tx, id, now); err != nil {
		return public.Passkey{}, "", err
	}
	if err := s.sessionRepo.VerifySessionStepUp(ctx, tx, session.ID, shared.AAL2, now); err != nil {
		return public.Passkey{}, "", err
	}
	if err := s.sessionRepo.ClearOtherSessionsStepUp(ctx, tx, user.ID, session.ID); err != nil {
		return public.Passkey{}, "", err
	}
	return out, cred.COSEAlgorithm, s.security.EmitFactorAlert(ctx, tx, user, shared.AuditPasskeyRegister, shared.AuditTargetPasskey, out.ID, public.SecurityAlertPasskeyAdded, "", "", now)
}

// BeginPasskeyLogin starts a discoverable assertion without selecting a user.
func (s *Service) BeginPasskeyLogin(ctx context.Context, clientIP string) (public.WebAuthnOptions, error) {
	if s.wa == nil {
		return public.WebAuthnOptions{}, shared.NotConfigured("WebAuthn relying party")
	}
	if err := s.rates.LimitPublicRequest(ctx, rateLimitPasskeyBegin, clientIP, ""); err != nil {
		return public.WebAuthnOptions{}, err
	}
	var out public.WebAuthnOptions
	err := s.sessions.WithinFactors(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		optionsJSON, stateJSON, err := s.wa.BeginDiscoverableLogin()
		if err != nil {
			return err
		}
		out, err = s.saveWebAuthn(txCtx, tx, passkeyLogin, nil, nil, optionsJSON, stateJSON)
		return err
	})
	if err != nil {
		return public.WebAuthnOptions{}, err
	}
	return out, nil
}

// FinishPasskeyLogin verifies a discoverable assertion and issues an AAL2 session directly.
func (s *Service) FinishPasskeyLogin(ctx context.Context, id uuid.UUID, rawJSON string, client public.LoginClient) (public.LoginResult, error) {
	out, err := s.finishPasskeyLogin(ctx, id, rawJSON, client)
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodPasskey, out.Outcome, err)
	return out, err
}

func (s *Service) finishPasskeyLogin(ctx context.Context, id uuid.UUID, rawJSON string, client public.LoginClient) (public.LoginResult, error) {
	if s.wa == nil {
		return public.LoginResult{}, shared.NotConfigured("WebAuthn relying party")
	}
	if err := s.rates.LimitPublicRequest(ctx, rateLimitPasskeyFin, client.ClientIP, ""); err != nil {
		return public.LoginResult{}, err
	}
	rawID, err := s.wa.ParseAssertionRawID(rawJSON)
	if err != nil {
		return public.LoginResult{}, err
	}
	var (
		out    public.LoginResult
		denial error
	)
	err = s.sessions.WithinFactors(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		out, denial = s.verifyPasskeyLoginTx(txCtx, tx, id, rawID, rawJSON, client)
		return nilIfCloneDenial(denial)
	})
	if err != nil {
		return public.LoginResult{}, err
	}
	if denial != nil {
		return public.LoginResult{}, denial
	}
	return out, nil
}

func nilIfCloneDenial(err error) error {
	if shared.HasCode(err, public.CodePasskeyCloned) {
		return nil
	}
	return err
}

func (s *Service) verifyPasskeyLoginTx(
	ctx context.Context,
	tx db.GlobalTx,
	id uuid.UUID,
	rawID []byte,
	rawJSON string,
	client public.LoginClient,
) (public.LoginResult, error) {
	stateJSON, loadErr := s.loadWebAuthnState(ctx, tx, id, passkeyLogin, nil, nil)
	if loadErr != nil {
		return public.LoginResult{}, loadErr
	}
	if s.passkeys == nil {
		return public.LoginResult{}, shared.NotConfigured("passkey repository")
	}
	uid, findErr := s.passkeys.FindPasskeyOwner(ctx, tx, rawID)
	if shared.HasCode(findErr, public.CodePasskeyNotFound) {
		return public.LoginResult{}, domain.PasskeyInvalid()
	}
	if findErr != nil {
		return public.LoginResult{}, findErr
	}
	user, lockErr := s.sessions.LockActiveCustomer(ctx, tx, uid)
	if shared.HasCode(lockErr, public.CodeUserInactive) {
		return public.LoginResult{}, domain.PasskeyInvalid()
	}
	if lockErr != nil {
		return public.LoginResult{}, lockErr
	}
	keys, listErr := s.passkeys.ListPasskeys(ctx, tx, user.ID)
	if listErr != nil {
		return public.LoginResult{}, listErr
	}
	res, valErr := s.wa.FinishDiscoverableLogin(user, keys, stateJSON, rawJSON)
	if valErr != nil {
		return public.LoginResult{}, valErr
	}
	if recErr := s.recordPasskeyAssertion(ctx, tx, user.ID, id, keys, res, s.clock.Now(), client); recErr != nil {
		return public.LoginResult{}, recErr
	}
	return s.sessions.CompleteSessionLogin(ctx, tx, user, client, true)
}

func (s *Service) recordPasskeyAssertion(
	ctx context.Context,
	tx db.GlobalTx,
	userID public.UserID,
	challengeID uuid.UUID,
	keys []ports.Passkey,
	res ports.WebAuthnAssertionResult,
	now time.Time,
	client public.LoginClient,
) error {
	for _, key := range keys {
		if !bytes.Equal(key.CredentialID, res.CredentialID) {
			continue
		}
		if !key.BackupEligible && key.SignCount > 0 && int64(res.AssertedCounter) <= key.SignCount {
			if secErr := s.security.RecordEvent(ctx, tx, ports.AuthSecurityEvent{
				ID:               uuid.NewV7(),
				OccurredAt:       now,
				ActorType:        shared.SecurityActorCustomer,
				ActorID:          new(userID.UUID()),
				Action:           shared.AuditPasskeyCloneDetected,
				TargetType:       shared.AuditTargetPasskey,
				TargetID:         key.ID.String(),
				Outcome:          shared.SecurityOutcomeFailure,
				IPMasked:         domain.MaskIP(client.ClientIP),
				UserAgentSummary: domain.SummarizeUserAgent(client.UserAgent),
			}); secErr != nil {
				return secErr
			}
			return apperr.New(apperr.KindPermissionDenied, public.CodePasskeyCloned, "passkey signature counter did not advance")
		}
		key.SignCount, key.BackupState = res.NewSignCount, res.BackupState
		if err := s.passkeys.UsePasskey(ctx, tx, key, now); err != nil {
			return err
		}
		return s.webauthnChallenges.ConsumeWebAuthnChallenge(ctx, tx, challengeID, now)
	}
	return domain.PasskeyInvalid()
}

// ListPasskeys lists only the authenticated customer's credentials.
func (s *Service) ListPasskeys(ctx context.Context, actor public.SessionActor) ([]public.Passkey, error) {
	if s.passkeys == nil {
		return nil, shared.NotConfigured("passkey repository")
	}
	var out []public.Passkey
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, _ public.Session) error {
		keys, err := s.passkeys.ListPasskeys(txCtx, tx, user.ID)
		if err != nil {
			return err
		}
		out = make([]public.Passkey, 0, len(keys))
		for _, key := range keys {
			out = append(out, key.Passkey)
		}
		return nil
	})
	return out, err
}

// RenamePasskey updates a customer-facing label, not credential material.
func (s *Service) RenamePasskey(ctx context.Context, actor public.SessionActor, id uuid.UUID, name string) (public.Passkey, error) {
	name, err := s.passkeyNickname(name)
	if err != nil {
		return public.Passkey{}, err
	}
	if s.passkeys == nil {
		return public.Passkey{}, shared.NotConfigured("passkey repository")
	}
	var out public.Passkey
	err = s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, _ public.Session) error {
		var renameErr error
		out, renameErr = s.passkeys.RenamePasskey(txCtx, tx, user.ID, id, name)
		return renameErr
	})
	return out, err
}

func (s *Service) passkeyNickname(name string) (string, error) {
	name = strings.TrimSpace(name)
	if len(name) > maxPasskeyNicknameLen || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return "", domain.FieldError("nickname", apperr.ViolationInvalidFormat, "invalid passkey nickname")
	}
	if name == "" {
		name = s.settings.PasskeyNicknameOrDefault()
	}
	return name, nil
}

// DeletePasskey removes the credential only when an independent primary login path remains,
// and cleans up unused recovery codes if no strong factor remains.
func (s *Service) DeletePasskey(ctx context.Context, actor public.SessionActor, id uuid.UUID) error {
	return s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		now := s.clock.Now()
		if err := s.sessions.CheckSessionStepUp(txCtx, tx, user.ID, session, now); err != nil {
			return err
		}
		factors, err := s.sessions.LoadEnrolledFactors(txCtx, tx, user)
		if err != nil {
			return err
		}
		if !slices.Contains(factors.PasskeyIDs, id) {
			return domain.PasskeyNotFound()
		}
		userAgg := domain.RehydrateUser(user, factors)
		if err := userAgg.ValidateFactorRemoval(domain.FactorRef{Kind: domain.FactorPasskey, PasskeyID: id}); err != nil {
			return err
		}
		if err := s.passkeys.DeletePasskey(txCtx, tx, user.ID, id); err != nil {
			return err
		}
		// If this was the last strong factor (no remaining passkeys and no verified TOTP), purge recovery codes.
		if len(factors.PasskeyIDs) <= 1 && !factors.HasVerifiedTOTP {
			if err := s.mfa.DeleteRecoveryCodes(txCtx, tx, user.ID, true); err != nil {
				return err
			}
		}
		return s.security.EmitFactorAlert(ctx, tx, user, shared.AuditPasskeyDelete, shared.AuditTargetPasskey, id, public.SecurityAlertPasskeyRemoved, "", "", now)
	})
}

// BeginPasskeyMFAChallenge binds an account-scoped assertion to a pending login ticket.
// Rate-limiting happens before opening any PG FOR UPDATE transaction.
func (s *Service) BeginPasskeyMFAChallenge(ctx context.Context, ticket, clientIP string) (public.WebAuthnOptions, error) {
	if s.wa == nil {
		return public.WebAuthnOptions{}, shared.NotConfigured("WebAuthn relying party")
	}
	if err := s.limitPasskeyMFA(ctx, ticket, clientIP); err != nil {
		return public.WebAuthnOptions{}, err
	}
	var out public.WebAuthnOptions
	err := s.withPendingMFA(ctx, ticket, func(txCtx context.Context, tx db.GlobalTx, challenge domain.MFAChallengeRecord, user public.User, _ ports.TOTPFactor, _ time.Time) error {
		var beginErr error
		out, beginErr = s.beginBoundPasskey(txCtx, tx, user, passkeyMFA, &challenge.ID, nil)
		if shared.HasCode(beginErr, public.CodePasskeyNotFound) {
			return domain.MFAInvalid()
		}
		return beginErr
	})
	if err != nil {
		return public.WebAuthnOptions{}, err
	}
	return out, nil
}

// FinishPasskeyMFAChallenge verifies the assertion, consumes both the ticket and ceremony,
// and completes any deferred OAuth auto-link with rate limiting outside the DB transaction.
func (s *Service) FinishPasskeyMFAChallenge(ctx context.Context, ticket string, id uuid.UUID, assertion string, client public.LoginClient) (public.LoginResult, error) {
	if err := s.limitPasskeyMFA(ctx, ticket, client.ClientIP); err != nil {
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodPasskey, "", err)
		return public.LoginResult{}, err
	}
	if s.wa == nil {
		err := shared.NotConfigured("WebAuthn relying party")
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodPasskey, "", err)
		return public.LoginResult{}, err
	}
	ticketDigest := crypto.SHA256Sum(ticket)
	var pendingLink *ports.PendingOAuthLink
	if s.pendingOAuthLinks != nil {
		if link, found, _ := s.pendingOAuthLinks.Load(ctx, ticketDigest[:]); found {
			pendingLink = &link
		}
	}

	var out public.LoginResult
	var denial error
	err := s.withPendingMFA(ctx, ticket, func(txCtx context.Context, tx db.GlobalTx, challenge domain.MFAChallengeRecord, user public.User, _ ports.TOTPFactor, now time.Time) error {
		denial = nil
		err := s.finishBoundPasskey(txCtx, tx, user, id, passkeyMFA, &challenge.ID, nil, assertion, now, client)
		switch {
		case shared.HasCode(err, public.CodePasskeyInvalid):
			denial = domain.MFAInvalid()
		case shared.HasCode(err, public.CodePasskeyCloned):
			denial = err
		case err != nil:
			return err
		}
		if mfaErr := s.mfaChallenges.AttemptOrConsumeMFAChallenge(txCtx, tx, challenge.ID, now, denial == nil); mfaErr != nil || denial != nil {
			return mfaErr
		}
		if linkErr := s.completePendingOAuthLinkTx(txCtx, tx, user, pendingLink, now); linkErr != nil {
			return linkErr
		}
		out, err = s.sessions.CompleteSessionLogin(txCtx, tx, user, client, true)
		return err
	})
	if err != nil {
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodPasskey, "", err)
		return public.LoginResult{}, err
	}
	if denial != nil {
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodPasskey, "", denial)
		return public.LoginResult{}, denial
	}
	if pendingLink != nil && s.pendingOAuthLinks != nil {
		s.pendingOAuthLinks.Delete(ctx, ticketDigest[:])
	}
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodPasskey, out.Outcome, nil)
	return out, nil
}

func (s *Service) limitPasskeyMFA(ctx context.Context, ticket, clientIP string) error {
	if err := s.rates.AllowBucket(ctx, rateLimitPasskeyMFAIP, domain.RateIPKey(clientIP), s.rates.PublicIPLimit()); err != nil {
		return err
	}
	if ticket != "" {
		return s.rates.AllowBucket(ctx, rateLimitPasskeyMFATicket, ticket, passkeyMFATicketRateLimit)
	}
	return nil
}

// BeginPasskeyStepUp starts a strong assertion for the current session.
func (s *Service) BeginPasskeyStepUp(ctx context.Context, actor public.SessionActor) (public.WebAuthnOptions, error) {
	if s.wa == nil {
		return public.WebAuthnOptions{}, shared.NotConfigured("WebAuthn relying party")
	}
	var out public.WebAuthnOptions
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		var err error
		out, err = s.beginBoundPasskey(txCtx, tx, user, passkeyStepUp, nil, &session.ID)
		return err
	})
	if err != nil {
		return public.WebAuthnOptions{}, err
	}
	return out, nil
}

// FinishPasskeyStepUp upgrades exactly the session that began the ceremony.
func (s *Service) FinishPasskeyStepUp(ctx context.Context, actor public.SessionActor, id uuid.UUID, assertion string) error {
	if s.wa == nil {
		err := shared.NotConfigured("WebAuthn relying party")
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodStepUp, "", err)
		return err
	}
	var denial error
	err := s.sessions.AuthenticatedFactorTx(ctx, actor, func(txCtx context.Context, tx db.GlobalTx, user public.User, session public.Session) error {
		denial = nil
		now := s.clock.Now()
		if finErr := s.finishBoundPasskey(txCtx, tx, user, id, passkeyStepUp, nil, &session.ID, assertion, now, public.LoginClient{}); finErr != nil {
			if shared.HasCode(finErr, public.CodePasskeyCloned) {
				denial = finErr
				return nil
			}
			return finErr
		}
		return s.sessionRepo.VerifySessionStepUp(txCtx, tx, session.ID, shared.AAL2, now)
	})
	if err != nil {
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodStepUp, "", err)
		return err
	}
	if denial != nil {
		s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodStepUp, "", denial)
		return denial
	}
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodStepUp, public.LoginAuthenticated, nil)
	return nil
}

func (s *Service) beginBoundPasskey(ctx context.Context, tx db.GlobalTx, user public.User, purpose string, mfaID, sessionID *uuid.UUID) (public.WebAuthnOptions, error) {
	if s.passkeys == nil {
		return public.WebAuthnOptions{}, shared.NotConfigured("passkey repository")
	}
	keys, err := s.passkeys.ListPasskeys(ctx, tx, user.ID)
	if err != nil {
		return public.WebAuthnOptions{}, err
	}
	if len(keys) == 0 {
		return public.WebAuthnOptions{}, domain.PasskeyNotFound()
	}
	optionsJSON, stateJSON, err := s.wa.BeginUserLogin(user, keys, sessionID)
	if err != nil {
		return public.WebAuthnOptions{}, err
	}
	return s.saveWebAuthn(ctx, tx, purpose, new(user.ID.UUID()), mfaID, optionsJSON, stateJSON)
}

func (s *Service) finishBoundPasskey(
	ctx context.Context,
	tx db.GlobalTx,
	user public.User,
	id uuid.UUID,
	purpose string,
	mfaID, sessionID *uuid.UUID,
	rawJSON string,
	now time.Time,
	client public.LoginClient,
) error {
	stateJSON, err := s.loadWebAuthnState(ctx, tx, id, purpose, new(user.ID.UUID()), mfaID)
	if err != nil {
		return err
	}
	if s.passkeys == nil {
		return shared.NotConfigured("passkey repository")
	}
	keys, err := s.passkeys.ListPasskeys(ctx, tx, user.ID)
	if err != nil {
		return err
	}
	res, err := s.wa.FinishUserLogin(user, keys, stateJSON, sessionID, rawJSON)
	if err != nil {
		return err
	}
	return s.recordPasskeyAssertion(ctx, tx, user.ID, id, keys, res, now, client)
}
