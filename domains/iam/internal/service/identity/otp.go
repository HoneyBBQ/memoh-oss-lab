package identity

import (
	"context"
	"errors"
	"strings"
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
	"github.com/felinics/memoh/v2/kernel/events"
)

const (
	otpPurpose            = "LOGIN"
	rateLimitOTPSend      = "otp.send"
	rateLimitOTPVerify    = "otp.verify"
	otpCodeDigits         = 6
	otpDedupPrefix        = "iam.otp:"
	primaryMethodEmailOTP = "EMAIL_OTP"
)

// Sentinel errors signaling optimistic retry races during concurrent signup provisioning.
var (
	ErrConcurrentSignup = errors.New("iam: email enrolled concurrently")
	ErrAdmissionChanged = errors.New("iam: admission changed during signup")
)

// LoginDecision holds the outcome of verifying a primary login proof prior to provisioning.
type LoginDecision struct {
	Email  string
	Locale string
	Invite public.TeamInvitation
	Result public.LoginResult
}

// VerifiedSignup describes callbacks for atomically provisioning a newly verified customer identity.
type VerifiedSignup struct {
	Client          public.LoginClient
	InvitationToken string
	UserDisplayName string
	TeamDisplayName string
	Validate        func(context.Context, db.Tx, string) error
	Bind            func(context.Context, db.Tx, public.User) error
}

// SendEmailOTP creates a challenge and enqueues critical mail in a single global transaction.
// Suppressed challenges return the same random ID and expiry shape as deliverable challenges.
func (s *Service) SendEmailOTP(ctx context.Context, in public.SendEmailOTPInput, acceptLang string) (public.SendEmailOTPResult, error) {
	email, err := domain.NormalizeIdentityEmail(in.Email)
	if err != nil {
		return public.SendEmailOTPResult{}, err
	}
	if s.settings.OTPPepper.IsEmpty() || !s.mailer.Configured() || s.ceremonies == nil {
		return public.SendEmailOTPResult{}, shared.NotConfigured("email OTP delivery and pepper")
	}
	if limitErr := s.rates.LimitPublicRequest(ctx, rateLimitOTPSend, in.ClientIP, email); limitErr != nil {
		return public.SendEmailOTPResult{}, limitErr
	}
	now := s.clock.Now()
	out := public.SendEmailOTPResult{ChallengeID: uuid.NewV4(), ExpiresAt: now.Add(s.settings.OTPTTL)}
	code, err := crypto.RandomDigits(otpCodeDigits)
	if err != nil {
		return public.SendEmailOTPResult{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate OTP")
	}
	var deferred []notif.CriticalMessage
	err = s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		deferred = nil
		return s.sendEmailOTPTx(txCtx, tx, out, email, code, in, acceptLang, now, &deferred)
	})
	if err != nil {
		return public.SendEmailOTPResult{}, err
	}
	if err := s.mailer.FlushDeferred(ctx, deferred); err != nil {
		return public.SendEmailOTPResult{}, err
	}
	return out, nil
}

func (s *Service) sendEmailOTPTx(
	ctx context.Context,
	tx db.GlobalTx,
	out public.SendEmailOTPResult,
	email, code string,
	in public.SendEmailOTPInput,
	acceptLang string,
	now time.Time,
	deferred *[]notif.CriticalMessage,
) error {
	known, user, err := s.sessions.FindUser(ctx, tx, email)
	if err != nil {
		return err
	}
	locale, suppressed, err := s.resolveSendOTPLocaleAndAdmission(ctx, tx, known, user, email, in, acceptLang, now)
	if err != nil || suppressed {
		return err
	}
	challenge, err := domain.NewOTPChallenge(
		out.ChallengeID, email, otpPurpose,
		s.otpHMAC(out.ChallengeID, email, code),
		s.settings.OTPMaxAttempts, s.settings.OTPTTL,
		domain.MaskIP(in.ClientIP), locale, now,
	)
	if err != nil {
		return err
	}
	if err := s.ceremonies.CreateOTPChallenge(ctx, tx, challenge.Record); err != nil {
		return err
	}
	return s.mailer.EnqueueInTx(ctx, tx, notif.CriticalMessage{
		DedupKey:  otpDedupPrefix + out.ChallengeID.String(),
		ToEmail:   email,
		Locale:    locale,
		ExpiresAt: out.ExpiresAt,
		Payload:   notif.AuthOTPPayload{Code: crypto.NewBearer(code), ValidMinutes: int(s.settings.OTPTTL / time.Minute)},
	}, deferred)
}

func (s *Service) resolveSendOTPLocaleAndAdmission(
	ctx context.Context,
	tx db.GlobalTx,
	known bool,
	user public.User,
	email string,
	in public.SendEmailOTPInput,
	acceptLang string,
	now time.Time,
) (string, bool, error) {
	if known {
		locked, lockErr := s.sessions.ActiveUserForWrite(ctx, tx, user.ID)
		if shared.HasCode(lockErr, public.CodeUserInactive) || (lockErr == nil && locked.EmailNormalized != email) {
			return "", true, nil
		}
		if lockErr != nil {
			return "", false, lockErr
		}
		return s.locale.ResolveForUserRequest(ctx, in.Locale, locked.Locale, acceptLang), false, nil
	}
	locale := s.locale.ResolveForAnonymousRequest(ctx, in.Locale, acceptLang)
	if shared.ResolveAdmissionMode(ctx, s.flags, s.settings.AdmissionMode) == public.AdmissionInviteOnly {
		invite, invErr := s.teamSvc.DiscoverInvitation(ctx, tx, in.InvitationToken, email, now)
		if invErr != nil {
			return "", false, invErr
		}
		if invite.ID == uuid.Nil() {
			approved, wlErr := s.waitlistApproved(ctx, tx, email)
			if wlErr != nil || !approved {
				return "", true, wlErr
			}
		}
	}
	return locale, false, nil
}

// VerifyEmailOTP validates a locked challenge, records failed attempts, and issues a one-time session or MFA ticket.
func (s *Service) VerifyEmailOTP(ctx context.Context, in public.VerifyEmailOTPInput) (public.LoginResult, error) {
	res, err := s.verifyEmailOTP(ctx, in)
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodEmailOTP, res.Outcome, err)
	return res, err
}

func (s *Service) verifyEmailOTP(ctx context.Context, in public.VerifyEmailOTPInput) (public.LoginResult, error) {
	if in.ChallengeID == uuid.Nil() {
		return public.LoginResult{}, domain.OTPInvalid()
	}
	if s.settings.OTPPepper.IsEmpty() {
		return public.LoginResult{}, shared.NotConfigured("email OTP pepper")
	}
	if in.Email != "" {
		email, err := domain.NormalizeIdentityEmail(in.Email)
		if err != nil {
			return public.LoginResult{}, domain.OTPInvalid()
		}
		in.Email = email
	}
	if err := s.rates.LimitPublicRequest(ctx, rateLimitOTPVerify, in.ClientIP, in.Email); err != nil {
		return public.LoginResult{}, err
	}
	for range 2 {
		decision, err := s.verifyLoginChallenge(ctx, in)
		if err != nil || decision.Email == "" {
			return decision.Result, err
		}
		result, err := s.ProvisionVerifiedUser(ctx, s.otpSignup(in), decision)
		if !errors.Is(err, ErrConcurrentSignup) && !errors.Is(err, ErrAdmissionChanged) {
			return result, err
		}
	}
	return public.LoginResult{}, apperr.New(apperr.KindDependency, public.CodeAdmissionDenied, "admission changed; retry verification")
}

func (s *Service) verifyLoginChallenge(ctx context.Context, in public.VerifyEmailOTPInput) (LoginDecision, error) {
	if s.ceremonies == nil || s.users == nil {
		return LoginDecision{}, shared.NotConfigured("customer database ports")
	}
	var out LoginDecision
	var denial error
	err := s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		out, denial = LoginDecision{}, nil
		row, lockErr := s.ceremonies.GetOTPChallengeForUpdate(txCtx, tx, in.ChallengeID)
		if shared.HasCode(lockErr, public.CodeOTPChallengeNotFound) {
			return domain.OTPInvalid()
		}
		if lockErr != nil {
			return lockErr
		}
		now := s.clock.Now()
		challenge := domain.RehydrateOTPChallenge(row)
		if !challenge.IsUsable(otpPurpose, "", now) {
			return domain.OTPInvalid()
		}
		matched := (in.Email == "" || in.Email == row.EmailNormalized) && s.correctOTPCode(row, in.Code)
		if recErr := challenge.RecordVerification(otpPurpose, in.Email, matched, now); recErr != nil {
			denial = recErr
			if _, updErr := s.ceremonies.AttemptOrConsumeOTPChallenge(txCtx, tx, row.ID, now, false); updErr != nil {
				return updErr
			}
			return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
				ID: uuid.NewV7(), OccurredAt: now, ActorType: shared.SecurityActorAnonymous, Action: shared.AuditOTPVerify,
				TargetType: shared.AuditTargetOTPChallenge, TargetID: row.ID.String(),
				Outcome: shared.SecurityOutcomeFailure, IPMasked: domain.MaskIP(in.ClientIP),
			})
		}
		var decideErr error
		out, decideErr = s.decideVerifiedLogin(txCtx, tx, row.EmailNormalized, row.Locale, in)
		return decideErr
	})
	if err != nil {
		return LoginDecision{}, err
	}
	if denial != nil {
		return LoginDecision{}, denial
	}
	return out, nil
}

func (s *Service) decideVerifiedLogin(ctx context.Context, tx db.GlobalTx, email, challengeLocale string, in public.VerifyEmailOTPInput) (LoginDecision, error) {
	if s.waitlist != nil {
		if err := s.waitlist.LockAdmissionEmail(ctx, tx, email); err != nil {
			return LoginDecision{}, err
		}
	}
	known, user, err := s.sessions.FindUser(ctx, tx, email)
	if err != nil {
		return LoginDecision{}, err
	}
	if known {
		return s.completeKnownOTPLogin(ctx, tx, user, email, in)
	}
	decision, err := s.DecideVerifiedSignup(ctx, tx, email, in.InvitationToken, in.UserDisplayName, challengeLocale)
	if err == nil && decision.Email == "" {
		err = s.consumeChallenge(ctx, tx, in.ChallengeID)
	}
	return decision, err
}

func (s *Service) completeKnownOTPLogin(ctx context.Context, tx db.GlobalTx, user public.User, email string, in public.VerifyEmailOTPInput) (LoginDecision, error) {
	if user.Status != public.UserActive {
		return LoginDecision{}, domain.OTPInvalid()
	}
	locked, err := s.sessions.LockActiveCustomer(ctx, tx, user.ID)
	if err != nil {
		if shared.HasCode(err, public.CodeUserInactive) {
			return LoginDecision{}, domain.OTPInvalid()
		}
		return LoginDecision{}, err
	}
	if locked.EmailNormalized != email {
		return LoginDecision{}, domain.OTPInvalid()
	}
	if consumeErr := s.consumeChallenge(ctx, tx, in.ChallengeID); consumeErr != nil {
		return LoginDecision{}, consumeErr
	}
	client := public.LoginClient{ClientIP: in.ClientIP, UserAgent: in.UserAgent}
	result, err := s.factorSvc.GatePrimaryLogin(ctx, tx, locked, primaryMethodEmailOTP, client)
	if err != nil || result.Outcome == public.LoginMFARequired {
		return LoginDecision{Result: result}, err
	}
	result, err = s.sessions.CompleteSessionLogin(ctx, tx, locked, client, false)
	return LoginDecision{Result: result}, err
}

// DecideVerifiedSignup evaluates invitation and admission mode rules for a brand-new verified email.
func (s *Service) DecideVerifiedSignup(ctx context.Context, tx db.GlobalTx, email, token, displayName, locale string) (LoginDecision, error) {
	invite, err := s.teamSvc.DiscoverInvitation(ctx, tx, token, email, s.clock.Now())
	if err != nil {
		return LoginDecision{}, err
	}
	if mode := shared.ResolveAdmissionMode(ctx, s.flags, s.settings.AdmissionMode); invite.ID == uuid.Nil() && mode != public.AdmissionOpen {
		result, blocked, admitErr := s.checkWaitlistAdmission(ctx, tx, mode, displayName, email, locale)
		if admitErr != nil || blocked {
			return LoginDecision{Result: result}, admitErr
		}
	}
	if token != "" && invite.ID == uuid.Nil() {
		return LoginDecision{}, domain.InvitationUnavailable()
	}
	return LoginDecision{Email: email, Locale: locale, Invite: invite}, nil
}

func (s *Service) checkWaitlistAdmission(ctx context.Context, tx db.GlobalTx, mode public.AdmissionMode, displayName, email, locale string) (public.LoginResult, bool, error) {
	if s.waitlist == nil {
		return public.LoginResult{}, false, shared.NotConfigured("waitlist repository")
	}
	entry, err := s.waitlist.GetWaitlistEntryByEmail(ctx, tx, email)
	if err != nil && !shared.HasCode(err, public.CodeWaitlistNotFound) {
		return public.LoginResult{}, false, err
	}
	if entry.Status == public.WaitlistApproved {
		return public.LoginResult{}, false, nil
	}
	outcome := public.LoginInviteRequired
	if mode == public.AdmissionWaitlist {
		if enqErr := s.enqueueVerifiedWaitlist(ctx, tx, displayName, email, locale, entry); enqErr != nil {
			return public.LoginResult{}, false, enqErr
		}
		outcome = public.LoginWaitlistRequired
	}
	return public.LoginResult{Outcome: outcome}, true, nil
}

func (s *Service) enqueueVerifiedWaitlist(ctx context.Context, tx db.GlobalTx, displayName, email, locale string, entry public.WaitlistEntry) error {
	var existing *domain.WaitlistEntry
	if entry.ID != uuid.Nil() {
		existing = domain.RehydrateWaitlistEntry(entry)
	}
	resolvedLoc := s.locale.Normalize(locale)
	if existing != nil {
		if loc, ok := s.locale.MatchTag(locale); ok {
			resolvedLoc = loc
		} else {
			resolvedLoc = existing.Record.Locale
		}
	}
	subName := strings.TrimSpace(displayName)
	subNote := ""
	if existing != nil && existing.Record.ID != uuid.Nil() {
		subName = existing.Record.DisplayName
		subNote = existing.Record.UseCaseNote
	}
	candidate, changed, err := domain.SubmitWaitlist(existing, uuid.NewV7(), email, subName, subNote, resolvedLoc, s.clock.Now())
	if err != nil || !changed {
		return err
	}
	_, err = s.waitlist.UpsertWaitlistEntry(ctx, tx, candidate.Record, candidate.Record.UpdatedAt)
	return err
}

func (s *Service) otpSignup(in public.VerifyEmailOTPInput) VerifiedSignup {
	return VerifiedSignup{
		Client:          public.LoginClient{ClientIP: in.ClientIP, UserAgent: in.UserAgent},
		InvitationToken: in.InvitationToken,
		UserDisplayName: in.UserDisplayName,
		TeamDisplayName: in.TeamDisplayName,
		Validate: func(ctx context.Context, tx db.Tx, email string) error {
			return s.revalidateChallenge(ctx, tx, in, email)
		},
		Bind: func(ctx context.Context, tx db.Tx, _ public.User) error {
			return s.consumeChallenge(ctx, tx, in.ChallengeID)
		},
	}
}

// ProvisionVerifiedUser atomically provisions a new user, initial team (or invite membership), and browser session.
// Passes active tx directly into SPI CreateTeam middlewares (P0-11).
func (s *Service) ProvisionVerifiedUser(ctx context.Context, in VerifiedSignup, decision LoginDecision) (public.LoginResult, error) {
	if s.tx == nil || s.events == nil {
		return public.LoginResult{}, shared.NotConfigured("team database transactor and event publisher")
	}
	userID := public.NewUserID()
	teamID := decision.Invite.TeamID
	if teamID.IsZero() {
		teamID = public.NewTeamID()
	}
	var out public.LoginResult
	provision := func(txCtx context.Context, tx db.Tx) error {
		var err error
		out, err = s.provisionInTeam(txCtx, tx, in, decision, userID, teamID)
		return err
	}
	var err error
	if decision.Invite.ID != uuid.Nil() {
		err = s.tx.WithinTeamTx(ctx, teamID.UUID(), nil, provision)
	} else {
		err = s.provisionNewTeamUser(ctx, userID, teamID, provision)
	}
	if err != nil {
		return public.LoginResult{}, err
	}
	return out, nil
}

func (s *Service) provisionNewTeamUser(
	ctx context.Context,
	userID public.UserID,
	teamID public.TeamID,
	provision func(context.Context, db.Tx) error,
) error {
	return s.tx.WithinTeamTx(ctx, teamID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		var ownedTeamIDs []public.TeamID
		if s.teams != nil {
			if lockErr := s.teams.LockTeamOwner(txCtx, tx, userID); lockErr != nil {
				return lockErr
			}
			if listErr := db.WithActorScope(txCtx, tx, userID.UUID(), func(aCtx context.Context) error {
				var err error
				ownedTeamIDs, err = s.teams.ListOwnedActiveTeamIDsInTx(aCtx, tx, userID, s.policy.OwnerRoles())
				return err
			}); listErr != nil {
				return listErr
			}
		}
		return s.middlewares.RunCreateTeam(txCtx, tx, userID, ownedTeamIDs, func(mwCtx context.Context) error {
			if ctxErr := mwCtx.Err(); ctxErr != nil {
				return ctxErr
			}
			return provision(txCtx, tx)
		})
	})
}

func (s *Service) provisionInTeam(ctx context.Context, tx db.Tx, in VerifiedSignup, decision LoginDecision, userID public.UserID, teamID public.TeamID) (public.LoginResult, error) {
	teamRec, invite, entry, err := s.prepareSignupInTeam(ctx, tx, in, decision, teamID)
	if err != nil {
		return public.LoginResult{}, err
	}
	now := s.clock.Now()
	name := strings.TrimSpace(in.UserDisplayName)
	if name == "" {
		name = strings.TrimSpace(entry.DisplayName)
	}
	userLocale := s.resolveSignupLocale(decision.Locale, entry.Locale)
	userAgg, userCreatedEvt, err := domain.NewUser(userID, decision.Email, name, userLocale, now)
	if err != nil {
		return public.LoginResult{}, err
	}
	user, err := s.users.InsertUser(ctx, tx, userAgg.Record)
	if err != nil {
		return public.LoginResult{}, err
	}
	if bindErr := in.Bind(ctx, tx, user); bindErr != nil {
		return public.LoginResult{}, bindErr
	}
	membership, err := s.joinInitialTeam(ctx, tx, user, teamID, teamRec, invite, in.TeamDisplayName, now)
	if err != nil {
		return public.LoginResult{}, err
	}
	if s.waitlist != nil {
		if _, convErr := s.waitlist.ConvertWaitlistEntry(ctx, tx, decision.Email, now); convErr != nil {
			return public.LoginResult{}, convErr
		}
	}
	if pubErr := s.events.PublishTx(ctx, tx, events.Envelope{
		ID: uuid.NewV7(), Source: public.EventSource, Type: public.EventUserCreatedV1,
		TeamID: teamID.UUID(), Subject: user.ID.String(), Time: now,
		Data: userCreatedEvt,
	}); pubErr != nil {
		return public.LoginResult{}, pubErr
	}
	result, err := s.sessions.IssueBrowserSession(ctx, tx, user, &membership, in.Client, false)
	result.Teams = []public.Membership{membership}
	return result, err
}

func (s *Service) prepareSignupInTeam(
	ctx context.Context,
	tx db.Tx,
	in VerifiedSignup,
	decision LoginDecision,
	teamID public.TeamID,
) (public.Team, public.TeamInvitation, public.WaitlistEntry, error) {
	if err := in.Validate(ctx, tx, decision.Email); err != nil {
		return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, err
	}
	if s.waitlist != nil {
		if err := s.waitlist.LockAdmissionEmail(ctx, tx, decision.Email); err != nil {
			return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, err
		}
	}
	known, _, err := s.sessions.FindUser(ctx, tx, decision.Email)
	if err != nil {
		return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, err
	}
	if known {
		return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, ErrConcurrentSignup
	}
	var teamRec public.Team
	var invite public.TeamInvitation
	if decision.Invite.ID != uuid.Nil() {
		teamRec, invite, err = s.teamSvc.LockInvitation(ctx, tx, teamID, in.InvitationToken, decision.Email)
		if err != nil {
			return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, err
		}
	}
	var entry public.WaitlistEntry
	if s.waitlist != nil {
		entry, err = s.waitlist.GetWaitlistEntryByEmailForUpdateInTeam(ctx, tx, decision.Email)
		if err != nil && !shared.HasCode(err, public.CodeWaitlistNotFound) {
			return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, err
		}
	}
	if invite.ID == uuid.Nil() && shared.ResolveAdmissionMode(ctx, s.flags, s.settings.AdmissionMode) != public.AdmissionOpen && entry.Status != public.WaitlistApproved {
		return public.Team{}, public.TeamInvitation{}, public.WaitlistEntry{}, ErrAdmissionChanged
	}
	return teamRec, invite, entry, nil
}

func (s *Service) resolveSignupLocale(challengeOrStateLocale, waitlistLocale string) string {
	if loc, ok := s.locale.MatchTag(challengeOrStateLocale); ok {
		return loc
	}
	if loc, ok := s.locale.MatchTag(waitlistLocale); ok {
		return loc
	}
	return s.locale.DefaultLocale()
}

func (s *Service) joinInitialTeam(ctx context.Context, tx db.Tx, user public.User, teamID public.TeamID, teamRec public.Team, invite public.TeamInvitation, name string, now time.Time) (public.Membership, error) {
	if invite.ID == uuid.Nil() {
		if name = strings.TrimSpace(name); name == "" {
			name = s.settings.PersonalTeamNameOrDefault()
		}
		teamAgg, createdEvt, err := domain.NewTeam(teamID, teamID.UUID().String(), name, user.ID, now)
		if err != nil {
			return public.Membership{}, err
		}
		return s.teamSvc.PersistNewTeam(ctx, tx, teamAgg, createdEvt)
	}
	member, err := s.teamSvc.AcceptInvitationTx(ctx, tx, teamRec, invite, user.ID, now)
	return public.Membership{Team: teamRec, Member: member}, err
}

func (s *Service) revalidateChallenge(ctx context.Context, tx db.Tx, in public.VerifyEmailOTPInput, email string) error {
	row, err := s.ceremonies.GetOTPChallengeForUpdate(ctx, tx, in.ChallengeID)
	if shared.HasCode(err, public.CodeOTPChallengeNotFound) {
		return domain.OTPInvalid()
	}
	if err != nil {
		return err
	}
	challenge := domain.RehydrateOTPChallenge(row)
	if !challenge.IsUsable(otpPurpose, email, s.clock.Now()) || !s.correctOTPCode(row, in.Code) {
		return domain.OTPInvalid()
	}
	return nil
}

func (s *Service) consumeChallenge(ctx context.Context, tx db.WriteTx, id uuid.UUID) error {
	ok, err := s.ceremonies.AttemptOrConsumeOTPChallenge(ctx, tx, id, s.clock.Now(), true)
	if err != nil {
		return err
	}
	if !ok {
		return domain.OTPInvalid()
	}
	return nil
}

func (s *Service) waitlistApproved(ctx context.Context, r db.GlobalReader, email string) (bool, error) {
	if s.waitlist == nil {
		return false, nil
	}
	entry, err := s.waitlist.GetWaitlistEntryByEmail(ctx, r, email)
	if shared.HasCode(err, public.CodeWaitlistNotFound) {
		return false, nil
	}
	return entry.Status == public.WaitlistApproved, err
}

func (s *Service) otpHMAC(id uuid.UUID, email, code string) []byte {
	return crypto.HMACSHA256([]byte(s.settings.OTPPepper.ExposeSecret()), id.String()+"\x00"+email+"\x00"+code)
}

func (s *Service) correctOTPCode(challenge domain.OTPChallengeRecord, code string) bool {
	if len(code) != otpCodeDigits {
		return false
	}
	return crypto.ConstantTimeEqual(challenge.CodeHMAC, s.otpHMAC(challenge.ID, challenge.EmailNormalized, code))
}
