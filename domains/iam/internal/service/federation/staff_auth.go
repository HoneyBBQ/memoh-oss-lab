package federation

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	rateLimitStaffOIDCStart    = "staff.oidc.start"
	rateLimitStaffBreakGlass   = "staff.break_glass"
	breakGlassIssuer           = "break-glass"
	defaultStaffSessionTTL     = 8 * time.Hour
	breakGlassSessionTTL       = time.Hour
	breakGlassRateLimit        = 3
	breakGlassRateLimitWindow  = 15 * time.Minute
	minBreakGlassReasonRunes   = 10
	maxBreakGlassReasonRunes   = 500
	breakGlassAlertTTL         = 24 * time.Hour
	breakGlassAlertDedupPrefix = "break_glass:"
)

// StartStaffOIDC begins an isolated workforce OIDC ceremony under the neutral "oidc" provider.
func (s *Service) StartStaffOIDC(ctx context.Context, clientIP string) (public.OAuthStart, error) {
	return s.StartStaffAuth(ctx, StaffOIDCProviderName, clientIP)
}

// StartStaffAuth begins an isolated workforce ceremony for any registered staff IdentityProvider.
func (s *Service) StartStaffAuth(ctx context.Context, providerName, clientIP string) (public.OAuthStart, error) {
	if err := s.rates.LimitPublicRequest(ctx, rateLimitStaffOIDCStart, clientIP, ""); err != nil {
		return public.OAuthStart{}, err
	}
	name := strings.ToLower(strings.TrimSpace(providerName))
	if name == "" {
		name = StaffOIDCProviderName
	}
	provider, ok := s.providers.Lookup(iamspi.IdentityPlaneStaff, name)
	if !ok {
		return public.OAuthStart{}, oauthUnavailable()
	}
	stateRow, authURL, binding, err := s.prepareOAuthState(
		ctx, provider, oauthPlaneStaff, oauthIntentLogin,
		nil, nil, "", "/", "",
	)
	if err != nil {
		return public.OAuthStart{}, err
	}
	if s.oauth == nil {
		return public.OAuthStart{}, shared.NotConfigured("oauth repository")
	}
	if err := s.withinAdminWrite(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.oauth.CreateOAuthState(txCtx, tx, stateRow)
	}); err != nil {
		return public.OAuthStart{}, err
	}
	return public.OAuthStart{AuthorizeURL: authURL, BrowserBinding: binding}, nil
}

// FinishStaffOIDC verifies a workforce identity provider callback, resolves the highest-priority SPI staff role,
// and mints an isolated staff session using AdminWriter (role_admin_rw).
func (s *Service) FinishStaffOIDC(ctx context.Context, in public.OAuthCallbackInput) (public.StaffLogin, bool, error) {
	out, consumed, err := s.finishStaffOIDC(ctx, in)
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodWorkforceOIDC, staffAuthnOutcome(err), err)
	return out, consumed, err
}

func (s *Service) finishStaffOIDC(ctx context.Context, in public.OAuthCallbackInput) (public.StaffLogin, bool, error) {
	providerName := strings.ToLower(strings.TrimSpace(in.Provider))
	if providerName == "" {
		providerName = StaffOIDCProviderName
	}
	provider, ok := s.providers.Lookup(iamspi.IdentityPlaneStaff, providerName)
	if !ok {
		return public.StaffLogin{}, false, oauthUnavailable()
	}
	stateRow, err := s.consumeStaffOIDCState(ctx, provider.Name(), in)
	if err != nil {
		return public.StaffLogin{}, false, err
	}
	ext, role, err := s.exchangeStaffIdentity(ctx, provider, stateRow, in)
	if err != nil {
		return public.StaffLogin{}, true, err
	}
	login, err := s.syncStaffAndIssueSession(ctx, ext, role, in.LoginClient)
	return login, true, err
}

// BreakGlassLogin authenticates a pre-configured offline emergency operator and emits a WARN log + audit row.
func (s *Service) BreakGlassLogin(ctx context.Context, in public.BreakGlassInput) (public.StaffLogin, error) {
	out, err := s.breakGlassLogin(ctx, in)
	s.metrics.RecordAuthnResult(ctx, metrics.AuthnMethodBreakGlass, staffAuthnOutcome(err), err)
	return out, err
}

func (s *Service) breakGlassLogin(ctx context.Context, in public.BreakGlassInput) (public.StaffLogin, error) {
	if !s.settings.BreakGlassEnabled || len(s.settings.BreakGlassAccounts) == 0 {
		return public.StaffLogin{}, apperr.New(apperr.KindPermissionDenied, public.CodeBreakGlassUnavailable, "break-glass login is disabled")
	}
	email, err := domain.NormalizeIdentityEmail(in.Email)
	if err != nil {
		return public.StaffLogin{}, breakGlassInvalid()
	}
	if limitErr := s.rates.LimitPublicRequestWith(ctx, rateLimitStaffBreakGlass, in.ClientIP, email, breakGlassRateLimit, breakGlassRateLimitWindow); limitErr != nil {
		return public.StaffLogin{}, limitErr
	}
	reason, err := validateBreakGlassReason(in.Reason)
	if err != nil {
		return public.StaffLogin{}, err
	}
	acct, matched := s.matchBreakGlassAccount(email, in.EmergencyToken)
	if !matched {
		return public.StaffLogin{}, breakGlassInvalid()
	}

	s.logger.WarnContext(ctx, "staff_break_glass_login",
		slog.String("email_masked", domain.MaskEmail(email)),
		slog.String("ip_masked", domain.MaskIP(in.ClientIP)),
		slog.String("reason", reason),
	)

	displayName := strings.TrimSpace(acct.DisplayName)
	if displayName == "" {
		displayName = email
	}
	var (
		login    public.StaffLogin
		deferred []notif.CriticalMessage
	)
	err = s.withinAdminWrite(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		deferred = nil
		var txErr error
		login, txErr = s.completeBreakGlassLoginTx(txCtx, tx, email, displayName, reason, in.LoginClient, &deferred)
		return txErr
	})
	if err != nil {
		return public.StaffLogin{}, err
	}
	if flushErr := s.mailer.FlushDeferred(ctx, deferred); flushErr != nil {
		s.logger.ErrorContext(ctx, "staff_break_glass_alert_flush_failed",
			slog.String("staff_id", public.FormatStaffID(login.Staff.ID)),
			slog.String("error", flushErr.Error()),
		)
	}
	return login, nil
}

func (s *Service) completeBreakGlassLoginTx(
	ctx context.Context,
	tx db.GlobalTx,
	email, displayName, reason string,
	client public.LoginClient,
	deferred *[]notif.CriticalMessage,
) (public.StaffLogin, error) {
	now := s.clock.Now()
	staff, err := s.staff.UpsertStaffUser(ctx, tx, public.StaffUser{
		ID:           uuid.NewV7(),
		Email:        email,
		DisplayName:  displayName,
		Role:         public.StaffSuperadmin,
		Status:       public.StaffStatusActive,
		IsBreakGlass: true,
	}, breakGlassIssuer, email, now)
	if err != nil {
		return public.StaffLogin{}, err
	}
	if staff.Status != public.StaffStatusActive {
		return public.StaffLogin{}, apperr.New(apperr.KindPermissionDenied, public.CodeStaffInactive, "staff account is disabled")
	}
	login, sessionID, err := s.issueStaffSessionTx(ctx, tx, staff, true, client, shared.AuditStaffBreakGlassLogin, reason, now)
	if err != nil {
		return public.StaffLogin{}, err
	}
	if err := s.enqueueBreakGlassAlertsTx(ctx, tx, staff, sessionID, email, reason, now, deferred); err != nil {
		return public.StaffLogin{}, err
	}
	return login, nil
}

// ResolveStaffSession validates an isolated staff cookie credential on AdminWriter
// and resolves permissions through the SPI StaffRoleRegistry.
func (s *Service) ResolveStaffSession(ctx context.Context, token string) (authctx.AuthContext, error) {
	if !public.IsSessionTokenShape(token) {
		return authctx.AuthContext{}, invalidStaffSession()
	}
	digest := crypto.SHA256Sum(token)
	var (
		staffID   uuid.UUID
		sessionID uuid.UUID
		role      string
	)
	if err := s.readStaff(ctx, func(readCtx context.Context, r db.GlobalReader) error {
		var resErr error
		staffID, sessionID, role, resErr = s.staff.ResolveStaffSession(readCtx, r, digest[:], s.clock.Now())
		return resErr
	}); err != nil {
		if ae, ok := errors.AsType[*apperr.Error](err); ok && ae.Kind == apperr.KindNotFound {
			return authctx.AuthContext{}, invalidStaffSession()
		}
		return authctx.AuthContext{}, err
	}
	perms := s.policy.StaffPermissions(role)
	if len(perms) == 0 {
		return authctx.AuthContext{}, invalidStaffSession()
	}
	return authctx.AuthContext{
		Plane:          authctx.PlaneStaff,
		CredentialKind: authctx.CredentialStaffSession,
		ActorID:        staffID,
		SessionID:      sessionID.String(),
		StaffRole:      role,
		Permissions:    perms,
	}, nil
}

// GetStaffMe returns the profile for the authenticated live staff session.
func (s *Service) GetStaffMe(ctx context.Context, staffID, sessionID uuid.UUID) (public.StaffUser, error) {
	if _, err := authctx.RequireStaff(ctx); err != nil {
		return public.StaffUser{}, err
	}
	if staffID == uuid.Nil() || sessionID == uuid.Nil() {
		return public.StaffUser{}, invalidStaffSession()
	}
	telemetry.RecordAdminReadTarget(ctx, shared.AuditTargetUpperStaffUser, public.FormatStaffID(staffID), "")
	var user public.StaffUser
	err := s.readStaff(ctx, func(readCtx context.Context, r db.GlobalReader) error {
		var readErr error
		user, readErr = s.staff.GetLiveStaffUser(readCtx, r, staffID, sessionID, s.clock.Now())
		return readErr
	})
	return user, err
}

// StaffLogout revokes the caller's active staff session via AdminWriter (role_admin_rw).
func (s *Service) StaffLogout(ctx context.Context, staffID, sessionID uuid.UUID) error {
	if staffID == uuid.Nil() || sessionID == uuid.Nil() {
		return invalidStaffSession()
	}
	return s.withinAdminWrite(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		return s.staff.RevokeStaffSession(txCtx, tx, staffID, sessionID, s.clock.Now())
	})
}

func (s *Service) issueStaffSessionTx(
	ctx context.Context,
	tx db.GlobalTx,
	staff public.StaffUser,
	isBreakGlass bool,
	client public.LoginClient,
	auditAction, reason string,
	now time.Time,
) (public.StaffLogin, uuid.UUID, error) {
	token, err := crypto.RandomBase62(public.SessionTokenLength)
	if err != nil {
		return public.StaffLogin{}, uuid.Nil(), apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate staff session")
	}
	digest := crypto.SHA256Sum(token)
	ttl := s.settings.StaffSessionTTL
	if ttl <= 0 {
		ttl = defaultStaffSessionTTL
	}
	if isBreakGlass && ttl > breakGlassSessionTTL {
		ttl = breakGlassSessionTTL
	}
	sess := ports.StaffSession{
		ID:           uuid.NewV4(),
		StaffID:      staff.ID,
		IsBreakGlass: isBreakGlass,
		IPMasked:     domain.MaskIP(client.ClientIP),
		UserAgent:    domain.SummarizeUserAgent(client.UserAgent),
		ExpiresAt:    now.Add(ttl),
	}
	if err := s.staff.CreateStaffSession(ctx, tx, sess, digest[:]); err != nil {
		return public.StaffLogin{}, uuid.Nil(), err
	}
	if err := s.security.RecordEvent(ctx, tx, ports.AuthSecurityEvent{
		ID:               uuid.NewV7(),
		OccurredAt:       now,
		ActorType:        shared.SecurityActorStaff,
		ActorID:          new(staff.ID),
		Action:           auditAction,
		TargetType:       shared.AuditTargetStaffSession,
		TargetID:         sess.ID.String(),
		Outcome:          shared.SecurityOutcomeSuccess,
		IPMasked:         sess.IPMasked,
		UserAgentSummary: sess.UserAgent,
		Reason:           reason,
	}); err != nil {
		return public.StaffLogin{}, uuid.Nil(), err
	}
	return public.StaffLogin{Staff: staff, Token: token, ExpiresAt: sess.ExpiresAt}, sess.ID, nil
}

func validateBreakGlassReason(raw string) (string, error) {
	reason, err := authctx.RequireAuditReason(raw)
	if err != nil {
		return "", err
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return "", apperr.New(apperr.KindInvalidInput, authctx.CodeInvalidAuditReason, "break-glass reason must not contain control characters")
		}
	}
	n := utf8.RuneCountInString(reason)
	if n < minBreakGlassReasonRunes || n > maxBreakGlassReasonRunes {
		return "", apperr.New(apperr.KindInvalidInput, authctx.CodeInvalidAuditReason, "break-glass reason must be between 10 and 500 characters")
	}
	return reason, nil
}

func (s *Service) enqueueBreakGlassAlertsTx(
	ctx context.Context,
	tx db.GlobalTx,
	staff public.StaffUser,
	sessionID uuid.UUID,
	loginEmail, reason string,
	now time.Time,
	deferred *[]notif.CriticalMessage,
) error {
	if s.mailer == nil || !s.mailer.Configured() {
		s.logger.WarnContext(ctx, "staff_break_glass_alert_mailer_unconfigured",
			slog.String("staff_id", public.FormatStaffID(staff.ID)),
		)
		return nil
	}
	locale := s.locale.DefaultLocale()
	operatorID := public.FormatStaffID(staff.ID)
	for _, addr := range s.breakGlassAlertRecipients(loginEmail) {
		msg := notif.CriticalMessage{
			DedupKey:  breakGlassAlertDedupPrefix + sessionID.String() + ":" + crypto.SHA256Hex(addr)[:16],
			ToEmail:   addr,
			Locale:    locale,
			ExpiresAt: now.Add(breakGlassAlertTTL),
			Payload:   notif.BreakGlassAlertPayload{OperatorID: operatorID, Reason: reason},
		}
		if err := s.mailer.EnqueueInTx(ctx, tx, msg, deferred); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) breakGlassAlertRecipients(loginEmail string) []string {
	recipients := make([]string, 0, len(s.settings.BreakGlassAccounts)+1)
	seen := make(map[string]struct{}, len(s.settings.BreakGlassAccounts)+1)
	add := func(raw string) {
		addr, err := domain.NormalizeIdentityEmail(raw)
		if err != nil {
			return
		}
		if _, exists := seen[addr]; exists {
			return
		}
		seen[addr] = struct{}{}
		recipients = append(recipients, addr)
	}
	for _, acct := range s.settings.BreakGlassAccounts {
		add(acct.Email)
	}
	add(loginEmail)
	return recipients
}

func (s *Service) resolveStaffRoleFromGroups(groups []string) public.StaffRole {
	if len(groups) == 0 || len(s.settings.StaffGroupRoles) == 0 {
		return ""
	}
	candidates := make([]string, 0, len(groups))
	for _, group := range groups {
		if mapped, ok := s.settings.StaffGroupRoles[strings.TrimSpace(group)]; ok {
			candidates = append(candidates, strings.ToUpper(strings.TrimSpace(mapped)))
		}
	}
	return s.policy.ResolveHighestStaffRole(candidates)
}

func (s *Service) matchBreakGlassAccount(email, emergencyToken string) (ports.BreakGlassAccount, bool) {
	tokenDigest := crypto.SHA256Sum(emergencyToken)
	var (
		matchedAcct ports.BreakGlassAccount
		matched     bool
	)
	for _, acct := range s.settings.BreakGlassAccounts {
		emailMatch := strings.EqualFold(strings.TrimSpace(acct.Email), email)
		tokenMatch := crypto.ConstantTimeEqual(acct.TokenDigest[:], tokenDigest[:])
		if emailMatch && tokenMatch {
			matchedAcct = acct
			matched = true
		}
	}
	return matchedAcct, matched
}

func breakGlassInvalid() error {
	return apperr.New(apperr.KindUnauthenticated, public.CodeBreakGlassInvalid, "invalid break-glass credentials")
}

func invalidStaffSession() error {
	return apperr.New(apperr.KindUnauthenticated, public.CodeInvalidStaffSession, "invalid or expired staff session")
}

func staffAuthnOutcome(err error) public.LoginOutcome {
	if err == nil {
		return public.LoginAuthenticated
	}
	return ""
}

func (s *Service) consumeStaffOIDCState(ctx context.Context, providerName string, in public.OAuthCallbackInput) (ports.OAuthState, error) {
	if strings.TrimSpace(in.State) == "" || strings.TrimSpace(in.Code) == "" || strings.TrimSpace(in.BrowserBinding) == "" {
		return ports.OAuthState{}, oauthInvalidState()
	}
	if s.oauth == nil {
		return ports.OAuthState{}, shared.NotConfigured("oauth repository")
	}
	stateDigest := crypto.SHA256Sum(in.State)
	bindingDigest := crypto.SHA256Sum(in.BrowserBinding)
	var stateRow ports.OAuthState
	err := s.withinAdminWrite(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		locked, lockErr := s.oauth.LockOAuthState(txCtx, tx, stateDigest[:], oauthPlaneStaff, providerName, now)
		if lockErr != nil {
			if shared.HasCode(lockErr, public.CodeOAuthInvalidState) {
				return oauthInvalidState()
			}
			return lockErr
		}
		if !crypto.ConstantTimeEqual(locked.BrowserBindingSHA256, bindingDigest[:]) {
			return oauthInvalidState()
		}
		if consumeErr := s.oauth.ConsumeOAuthState(txCtx, tx, locked.ID, now); consumeErr != nil {
			return consumeErr
		}
		stateRow = locked
		return nil
	})
	return stateRow, err
}

func wrapOAuthExchangeError(err error) error {
	if _, ok := errors.AsType[*apperr.Error](err); ok {
		return err
	}
	return apperr.Wrap(err, apperr.KindPermissionDenied, public.CodeOAuthInvalidIdentity, "external identity verification failed")
}

func (s *Service) exchangeStaffIdentity(
	ctx context.Context,
	provider iamspi.IdentityProvider,
	stateRow ports.OAuthState,
	in public.OAuthCallbackInput,
) (iamspi.ExternalAuthIdentity, public.StaffRole, error) {
	ext, err := provider.Exchange(ctx, in.Code, stateRow.Verifier, stateRow.Nonce)
	if err != nil {
		return iamspi.ExternalAuthIdentity{}, "", wrapOAuthExchangeError(err)
	}
	ext, err = normalizeExternalIdentity(ext, in.DisplayName)
	if err != nil {
		return iamspi.ExternalAuthIdentity{}, "", err
	}
	if strings.TrimSpace(ext.Issuer) == "" || !ext.EmailVerified || ext.Email == "" {
		return iamspi.ExternalAuthIdentity{}, "", apperr.New(apperr.KindPermissionDenied, public.CodeOAuthInvalidIdentity, "workforce identity requires issuer and verified email")
	}
	role := s.resolveStaffRoleFromGroups(ext.Groups)
	if role == "" {
		return iamspi.ExternalAuthIdentity{}, "", apperr.New(apperr.KindPermissionDenied, public.CodeStaffUnmappedGroup, "no mapped workforce staff role")
	}
	return ext, role, nil
}

func (s *Service) syncStaffAndIssueSession(
	ctx context.Context,
	ext iamspi.ExternalAuthIdentity,
	role public.StaffRole,
	client public.LoginClient,
) (public.StaffLogin, error) {
	displayName := ext.DisplayName
	if displayName == "" {
		displayName = ext.Email
	}
	var login public.StaffLogin
	err := s.withinAdminWrite(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		staff, upsertErr := s.staff.UpsertStaffUser(txCtx, tx, public.StaffUser{
			ID:          uuid.NewV7(),
			Email:       ext.Email,
			DisplayName: displayName,
			Role:        role,
			Status:      public.StaffStatusActive,
		}, strings.TrimSpace(ext.Issuer), ext.Subject, now)
		if upsertErr != nil {
			return upsertErr
		}
		if staff.Status != public.StaffStatusActive {
			return apperr.New(apperr.KindPermissionDenied, public.CodeStaffInactive, "staff account is disabled")
		}
		var issueErr error
		login, _, issueErr = s.issueStaffSessionTx(txCtx, tx, staff, false, client, shared.AuditStaffOIDCLogin, "", now)
		return issueErr
	})
	return login, err
}
