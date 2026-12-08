package credential

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
)

const (
	credentialNegativeTTL = 15 * time.Second
	//nolint:gosec // G101: Redis key prefix, not a credential.
	credentialCacheKeyPrefix = "iam:credential:v1:"
	bearerPrefixLower        = "bearer "
)

func credentialCacheKey(kind authctx.CredentialKind, digest []byte) string {
	return credentialCacheKeyPrefix + string(kind) + ":" + hex.EncodeToString(digest)
}

// ResolveCredential authenticates credentials and resolves current team authorization in a single read path,
// using only a short-lived NegativeCache to shed repeated invalid-token traffic.
func (s *Service) ResolveCredential(ctx context.Context, in public.CredentialRequest) (authctx.AuthContext, error) {
	ac, _, err := s.resolveCredentialWithCache(ctx, in)
	return ac, err
}

func (s *Service) resolveCredentialWithCache(ctx context.Context, in public.CredentialRequest) (authctx.AuthContext, bool, error) {
	if err := s.validateCredentialRequestShape(in); err != nil {
		return authctx.AuthContext{}, false, err
	}
	if s.tx == nil || (s.globalTx == nil && s.globalRead == nil) || !s.hasCredentialPort(in.Kind) {
		return authctx.AuthContext{}, false, shared.NotConfigured("credential database ports")
	}
	digest := crypto.SHA256Sum(in.Token)
	cacheKey := credentialCacheKey(in.Kind, digest[:])
	if s.negCache != nil && s.negCache.IsMissing(ctx, cacheKey) {
		return authctx.AuthContext{}, true, invalidCredential()
	}
	var (
		ac           authctx.AuthContext
		cacheMissing bool
		err          error
	)
	if in.Kind == authctx.CredentialTeamAPIKey {
		ac, cacheMissing, err = s.resolveTeamKey(ctx, in, digest)
	} else {
		ac, cacheMissing, err = s.resolveUserCredential(ctx, in, digest)
	}
	if cacheMissing && s.negCache != nil {
		s.negCache.MarkMissing(ctx, cacheKey, credentialNegativeTTL)
	}
	if mapped := normalizeCredentialResolveError(err); mapped != nil {
		return authctx.AuthContext{}, false, mapped
	}
	return ac, false, nil
}

func (s *Service) validateCredentialRequestShape(in public.CredentialRequest) error {
	switch in.Kind {
	case authctx.CredentialSession:
		if !public.IsSessionTokenShape(in.Token) {
			return invalidCredential()
		}
	case authctx.CredentialPAT, authctx.CredentialTeamAPIKey:
		if public.MachineCredentialKind(in.Token) != in.Kind {
			return invalidCredential()
		}
		// Enforce environment isolation so test credentials can never impersonate live production keys.
		allowedEnv := s.policy.ActiveCredentialEnvironment()
		if env := domain.MachineCredentialEnvironment(in.Token); allowedEnv != "" && env != allowedEnv {
			return invalidCredential()
		}
	default:
		return invalidCredential()
	}
	return nil
}

func normalizeCredentialResolveError(err error) error {
	if err == nil {
		return nil
	}
	if shared.HasCode(err, public.CodeSessionNotFound) || shared.HasCode(err, public.CodeKeyNotFound) ||
		shared.HasCode(err, public.CodeUserNotFound) || shared.HasCode(err, public.CodeUserInactive) || shared.HasCode(err, public.CodeTeamNotFound) {
		return invalidCredential()
	}
	if !shared.HasCode(err, authctx.CodeInvalidToken) {
		return apperr.Wrap(err, apperr.KindDependency, public.CodeStoreFailed, "credential store unavailable").WithRetryable(true)
	}
	return err
}

// ResolveAccess verifies an inbound bearer credential and optional team scope / required permissions
// for trusted :9090 data-plane gateways without exposing raw secrets or permitting confused-deputy team leaks.
func (s *Service) ResolveAccess(ctx context.Context, in ports.ResolveAccessInput) (ports.ResolveAccessResult, error) {
	start := time.Now()
	token, kind, recognized, err := parseAccessTokenKind(in.BearerToken, in.CredentialKind)
	if err != nil {
		s.metrics.RecordAccessResolve(ctx, metrics.LabelUnknown, metrics.AccessOutcomeInvalidToken, metrics.AccessCacheSkipped, time.Since(start))
		return ports.ResolveAccessResult{}, err
	}
	if !recognized {
		s.metrics.RecordAccessResolve(ctx, metrics.LabelUnknown, metrics.AccessOutcomeUnrecognized, metrics.AccessCacheSkipped, time.Since(start))
		return ports.ResolveAccessResult{Valid: false, Allowed: false}, nil
	}

	ac, negativeHit, err := s.resolveCredentialWithCache(ctx, public.CredentialRequest{
		Token:        token,
		Kind:         kind,
		TeamID:       in.TeamID.UUID(),
		TeamSupplied: in.TeamSupplied,
	})
	cachePath := metrics.AccessCacheDBLookup
	if negativeHit {
		cachePath = metrics.AccessCacheNegativeHit
	}
	if err != nil {
		if shared.HasCode(err, authctx.CodeInvalidToken) {
			s.metrics.RecordAccessResolve(ctx, string(kind), metrics.AccessOutcomeInvalidToken, cachePath, time.Since(start))
			return ports.ResolveAccessResult{Valid: false, Allowed: false}, nil
		}
		s.metrics.RecordAccessResolve(ctx, string(kind), metrics.AccessOutcomeError, cachePath, time.Since(start))
		return ports.ResolveAccessResult{}, err
	}
	res := buildResolveAccessResult(ac, in)
	outcome := classifyResolveAccessOutcome(res, ac, in)
	s.metrics.RecordAccessResolve(ctx, string(kind), outcome, cachePath, time.Since(start))
	return res, nil
}

func classifyResolveAccessOutcome(res ports.ResolveAccessResult, ac authctx.AuthContext, in ports.ResolveAccessInput) string {
	if res.Allowed {
		return metrics.AccessOutcomeAllowed
	}
	if in.TeamSupplied {
		if ac.TeamID != in.TeamID.UUID() {
			return metrics.AccessOutcomeTeamMismatch
		}
		if res.TeamStatus != string(public.TeamActive) {
			return metrics.AccessOutcomeTeamSuspended
		}
	}
	return metrics.AccessOutcomePermDenied
}

func parseAccessTokenKind(bearerToken, rawKind string) (string, authctx.CredentialKind, bool, error) {
	token := strings.TrimSpace(bearerToken)
	if len(token) > len(bearerPrefixLower) && strings.EqualFold(token[:len(bearerPrefixLower)], bearerPrefixLower) {
		token = strings.TrimSpace(token[len(bearerPrefixLower):])
	}
	if token == "" {
		return "", "", false, domain.FieldError("bearer_token", apperr.ViolationRequired, "bearer_token is required")
	}
	if trimmed := strings.TrimSpace(rawKind); trimmed != "" {
		switch strings.ToLower(trimmed) {
		case string(authctx.CredentialSession):
			return token, authctx.CredentialSession, true, nil
		case string(authctx.CredentialPAT):
			return token, authctx.CredentialPAT, true, nil
		case string(authctx.CredentialTeamAPIKey):
			return token, authctx.CredentialTeamAPIKey, true, nil
		default:
			return "", "", false, domain.FieldError("credential_kind", apperr.ViolationInvalidEnum, "unsupported credential_kind")
		}
	}
	if k := public.MachineCredentialKind(token); k != "" {
		return token, k, true, nil
	}
	if public.IsSessionTokenShape(token) {
		return token, authctx.CredentialSession, true, nil
	}
	return "", "", false, nil
}

func buildResolveAccessResult(ac authctx.AuthContext, in ports.ResolveAccessInput) ports.ResolveAccessResult {
	perms := make([]string, 0, len(ac.Permissions))
	for _, p := range ac.Permissions {
		perms = append(perms, string(p))
	}
	userStatus, actorID := resolveAccessActorMeta(ac)
	teamID, teamStatus := resolveAccessTeamMeta(ac)
	allowed := accessAllowed(ac, in, teamStatus)

	var ttl int32
	if allowed {
		ttl = int32(credentialNegativeTTL / time.Second)
	}
	return ports.ResolveAccessResult{
		Valid:           true,
		Allowed:         allowed,
		Plane:           ac.Plane,
		CredentialKind:  ac.CredentialKind,
		CredentialID:    ac.CredentialID,
		ActorID:         actorID,
		TeamID:          teamID,
		UserStatus:      userStatus,
		TeamStatus:      teamStatus,
		Permissions:     perms,
		CacheTTLSeconds: ttl,
	}
}

func resolveAccessActorMeta(ac authctx.AuthContext) (string, string) {
	if ac.ActorID == uuid.Nil() {
		return "", ""
	}
	if ac.CredentialKind == authctx.CredentialSession || ac.CredentialKind == authctx.CredentialPAT {
		return string(public.UserActive), public.UserIDFromUUID(ac.ActorID).String()
	}
	return "", ac.ActorID.String()
}

func resolveAccessTeamMeta(ac authctx.AuthContext) (string, string) {
	if ac.TeamID == uuid.Nil() {
		return "", ""
	}
	teamStatus := ac.TeamStatus
	if teamStatus == "" {
		teamStatus = string(public.TeamActive)
	}
	return public.TeamIDFromUUID(ac.TeamID).String(), teamStatus
}

func accessAllowed(ac authctx.AuthContext, in ports.ResolveAccessInput, teamStatus string) bool {
	if in.TeamSupplied && (ac.TeamID != in.TeamID.UUID() || teamStatus != string(public.TeamActive)) {
		return false
	}
	for _, rawPerm := range in.RequiredPermissions {
		p := strings.TrimSpace(rawPerm)
		if p != "" && !slices.Contains(ac.Permissions, authctx.Permission(p)) {
			return false
		}
	}
	return true
}

func (s *Service) resolveTeamKey(ctx context.Context, in public.CredentialRequest, digest [sha256.Size]byte) (authctx.AuthContext, bool, error) {
	now := s.clock.Now()
	var resolved ports.ResolvedTeamAPIKey
	if in.TeamSupplied && in.TeamID != uuid.Nil() {
		teamID := public.TeamIDFromUUID(in.TeamID)
		err := s.tx.WithinTeamRead(ctx, in.TeamID, func(txCtx context.Context, tx db.Reader) error {
			var readErr error
			resolved, readErr = s.teamAPIKeys.ResolveTeamAPIKey(txCtx, tx, teamID, digest[:])
			return readErr
		})
		if err != nil {
			// Do not negative-cache globally when a mismatched team header misses a scoped key.
			return authctx.AuthContext{}, false, err
		}
	} else {
		var key public.TeamAPIKey
		err := s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
			var getErr error
			key, getErr = s.teamAPIKeys.GetTeamAPIKeyByHash(txCtx, tx, digest[:])
			return getErr
		})
		if err != nil {
			return authctx.AuthContext{}, shared.HasCode(err, public.CodeKeyNotFound), err
		}
		var team public.Team
		err = s.tx.WithinTeamRead(ctx, key.TeamID.UUID(), func(txCtx context.Context, tx db.Reader) error {
			var readErr error
			team, readErr = s.teams.GetTeamByID(txCtx, tx, key.TeamID)
			return readErr
		})
		if err != nil {
			return authctx.AuthContext{}, false, err
		}
		resolved = ports.ResolvedTeamAPIKey{Key: key, TeamStatus: team.Status}
	}
	allowedEnv := s.policy.ActiveCredentialEnvironment()
	if (allowedEnv != "" && resolved.Key.Environment != allowedEnv) ||
		resolved.TeamStatus != public.TeamActive ||
		!domain.CredentialLive(now, resolved.Key.ExpiresAt, resolved.Key.GraceEndsAt, resolved.Key.RevokedAt) {
		return authctx.AuthContext{}, false, invalidCredential()
	}
	ac := authctx.AuthContext{
		Plane:          authctx.PlaneMachine,
		CredentialKind: in.Kind,
		CredentialID:   resolved.Key.ID.String(),
		ActorID:        resolved.Key.ID,
		TeamID:         resolved.Key.TeamID.UUID(),
		Permissions:    domain.IntersectPermissions(s.policy.RolePermissions(public.RoleOwner), resolved.Key.Scopes),
	}
	if touchDue(resolved.Key.LastUsedAt, now) && s.lastUsed.allow(digest, now) {
		if touchErr := s.tx.WithinTeamTx(ctx, resolved.Key.TeamID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
			_, err := s.teamAPIKeys.TouchTeamAPIKey(txCtx, tx, resolved.Key.TeamID, resolved.Key.ID, now, now.Add(-credentialTouchWindow))
			return err
		}); touchErr != nil && s.logger != nil {
			s.logger.DebugContext(ctx, "credential_touch_team_api_key_failed",
				slog.String("credential_id", resolved.Key.ID.String()),
				slog.String("team_id", resolved.Key.TeamID.String()),
				slog.String("error", touchErr.Error()),
			)
		}
	}
	return ac, false, nil
}

func (s *Service) resolveUserCredential(ctx context.Context, in public.CredentialRequest, digest [sha256.Size]byte) (authctx.AuthContext, bool, error) {
	now := s.clock.Now()
	teamSupplied := in.TeamSupplied && in.TeamID != uuid.Nil()
	row, err := s.lookupUserCredential(ctx, in, digest, teamSupplied)
	if err != nil {
		missing := shared.HasCode(err, public.CodeSessionNotFound) || shared.HasCode(err, public.CodeKeyNotFound)
		return authctx.AuthContext{}, missing, err
	}
	if row.UserStatus != public.UserActive || !domain.CredentialLive(now, &row.ExpiresAt, row.GraceEndsAt, row.RevokedAt) {
		return authctx.AuthContext{}, false, invalidCredential()
	}

	ac := authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: in.Kind,
		CredentialID:   row.ID.String(),
		ActorID:        row.UserID.UUID(),
	}
	if in.Kind == authctx.CredentialSession {
		ac.SessionID = ac.CredentialID
		// Populate account-level permissions (iam:self:read + SPI ExtraAccountPermissions).
		ac.Permissions = s.policy.AccountPerms()
	} else {
		ac.Plane = authctx.PlaneMachine
		ac.Permissions = domain.IntersectPermissions(s.policy.AccountPerms(), row.Scopes)
	}
	if teamSupplied {
		s.applyTeamScopeToAuthContext(&ac, in, row)
	}
	if touchDue(row.LastUsedAt, now) && s.lastUsed.allow(digest, now) {
		s.touchUserCredential(ctx, in.Kind, row.UserID, row.ID, now)
	}
	return ac, false, nil
}

func (s *Service) lookupUserCredential(ctx context.Context, in public.CredentialRequest, digest [sha256.Size]byte, teamSupplied bool) (ports.ResolvedUserCredential, error) {
	var row ports.ResolvedUserCredential
	if teamSupplied {
		teamID := public.TeamIDFromUUID(in.TeamID)
		err := s.tx.WithinTeamRead(ctx, in.TeamID, func(txCtx context.Context, tx db.Reader) error {
			var readErr error
			if in.Kind == authctx.CredentialSession {
				row, readErr = s.sessionRepo.ResolveSessionWithTeam(txCtx, tx, teamID, digest[:])
			} else {
				row, readErr = s.pats.ResolvePATWithTeam(txCtx, tx, teamID, digest[:])
			}
			return readErr
		})
		return row, err
	}
	err := s.readGlobal(ctx, func(txCtx context.Context, r db.GlobalReader) error {
		var readErr error
		if in.Kind == authctx.CredentialSession {
			row, readErr = s.sessionRepo.ResolveSession(txCtx, r, digest[:])
		} else {
			row, readErr = s.pats.ResolvePAT(txCtx, r, digest[:])
		}
		return readErr
	})
	return row, err
}

func (s *Service) readGlobal(ctx context.Context, fn func(context.Context, db.GlobalReader) error) error {
	if s.globalRead != nil {
		return fn(ctx, s.globalRead)
	}
	return s.sessions.WithinGlobalRead(ctx, fn)
}

func (s *Service) applyTeamScopeToAuthContext(ac *authctx.AuthContext, in public.CredentialRequest, row ports.ResolvedUserCredential) {
	if !s.canBindTeamScope(in, row) {
		return
	}
	ac.TeamID = in.TeamID
	ac.TeamStatus = string(row.TeamStatus)
	perms := s.resolveTeamPermissions(in, row)
	for _, p := range perms {
		if !slices.Contains(ac.Permissions, p) {
			ac.Permissions = append(ac.Permissions, p)
		}
	}
}

func (s *Service) canBindTeamScope(in public.CredentialRequest, row ports.ResolvedUserCredential) bool {
	if row.ScopedTeamID != nil && in.TeamID != row.ScopedTeamID.UUID() {
		return false
	}
	restore := in.RestoreTeam && in.Kind == authctx.CredentialSession
	suspendedLifeline := row.TeamStatus == public.TeamSuspended && in.Kind == authctx.CredentialSession
	teamVisible := row.TeamStatus == public.TeamActive || suspendedLifeline || (restore && row.TeamStatus == public.TeamPendingDeletion)
	return teamVisible && s.policy.ValidTeamRole(row.TeamRole) && (!restore || s.policy.IsOwnerRole(row.TeamRole))
}

func (s *Service) resolveTeamPermissions(in public.CredentialRequest, row ports.ResolvedUserCredential) []authctx.Permission {
	perms := s.policy.RolePermissions(row.TeamRole)
	switch {
	case in.RestoreTeam && in.Kind == authctx.CredentialSession:
		perms = []authctx.Permission{public.PermTeamDelete}
	case row.TeamStatus == public.TeamSuspended && in.Kind == authctx.CredentialSession:
		perms = s.policy.FilterSuspendedLifeline(perms)
	}
	if in.Kind == authctx.CredentialPAT {
		return domain.IntersectPermissions(perms, row.Scopes)
	}
	return perms
}

func (s *Service) currentTeamRole(ctx context.Context, userID public.UserID, teamID public.TeamID) (public.Role, error) {
	if s.tx == nil || s.teams == nil || s.teamMembers == nil {
		return "", shared.NotConfigured("team membership reader")
	}
	var role public.Role
	err := s.tx.WithinTeamRead(ctx, teamID.UUID(), func(txCtx context.Context, tx db.Reader) error {
		team, err := s.teams.GetTeamByID(txCtx, tx, teamID)
		if shared.HasCode(err, public.CodeTeamNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if team.Status != public.TeamActive {
			return nil
		}
		member, err := s.teamMembers.GetTeamMember(txCtx, tx, teamID, userID)
		if shared.HasCode(err, public.CodeMemberNotFound) {
			return nil
		}
		role = member.Role
		return err
	})
	return role, err
}

func (s *Service) touchUserCredential(ctx context.Context, kind authctx.CredentialKind, userID public.UserID, id uuid.UUID, now time.Time) {
	cutoff := now.Add(-credentialTouchWindow)
	touch := func(execCtx context.Context, exec db.GlobalExec) error {
		if kind == authctx.CredentialSession {
			_, err := s.sessionRepo.TouchSession(execCtx, exec, userID, id, now, cutoff)
			return err
		}
		_, err := s.pats.TouchPAT(execCtx, exec, userID, id, now, cutoff)
		return err
	}
	var err error
	if s.globalExec != nil {
		err = touch(ctx, s.globalExec)
	} else {
		err = s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
			return touch(txCtx, tx)
		})
	}
	if err != nil && s.logger != nil {
		s.logger.DebugContext(ctx, "credential_touch_user_failed",
			slog.String("credential_kind", string(kind)),
			slog.String("credential_id", id.String()),
			slog.String("error", err.Error()),
		)
	}
}

func touchDue(lastUsed *time.Time, now time.Time) bool {
	return lastUsed == nil || !lastUsed.After(now.Add(-credentialTouchWindow))
}

func (s *Service) hasCredentialPort(kind authctx.CredentialKind) bool {
	switch kind {
	case authctx.CredentialSession:
		return s.sessionRepo != nil
	case authctx.CredentialPAT:
		return s.pats != nil
	case authctx.CredentialTeamAPIKey:
		return s.teamAPIKeys != nil && s.teams != nil
	default:
		return false
	}
}

func invalidCredential() error {
	return apperr.New(apperr.KindUnauthenticated, authctx.CodeInvalidToken, "invalid or expired credential")
}
