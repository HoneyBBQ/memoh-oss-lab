package credential

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

const (
	credKindTeamKey          = "tk"
	credKindPAT              = "pat"
	structuredTokenAppPrefix = "mc_"
	credStatusActive         = "ACTIVE"
	credStatusRevoked        = "REVOKED"
	credStatusExpired        = "EXPIRED"
)

// CreateTeamAPIKey issues a team-owned key with no permissions beyond the issuing member's
// and restricted to the deployment's active credential environment.
func (s *Service) CreateTeamAPIKey(ctx context.Context, in public.CreateTeamAPIKeyInput) (public.IssuedTeamAPIKey, error) {
	if s.teamAPIKeys == nil {
		return public.IssuedTeamAPIKey{}, shared.NotConfigured("team API key store")
	}
	now := s.clock.Now()
	_, env, err := domain.ValidateCredentialMetadata(in.CreateCredentialInput, now)
	if err != nil {
		return public.IssuedTeamAPIKey{}, err
	}
	if envErr := domain.ValidateAllowedEnvironment(env, s.policy.ActiveCredentialEnvironment()); envErr != nil {
		return public.IssuedTeamAPIKey{}, envErr
	}
	token, prefix, digest, err := mintCredential(credKindTeamKey, env)
	if err != nil {
		return public.IssuedTeamAPIKey{}, err
	}
	var key public.TeamAPIKey
	err = s.withLockedTeam(ctx, in.TeamActor, func(txCtx context.Context, tx db.Tx, team public.Team) error {
		if team.Status != public.TeamActive {
			return domain.TeamForbidden()
		}
		grantable, grantErr := s.authorizedTeamKeyGrantable(txCtx, tx, in.TeamActor)
		if grantErr != nil {
			return grantErr
		}
		keyAgg, aggErr := domain.NewTeamAPIKey(uuid.NewV7(), in.TeamID, in.ActorID, prefix, in, grantable, now)
		if aggErr != nil {
			return aggErr
		}
		var createErr error
		key, createErr = s.teamAPIKeys.CreateTeamAPIKey(txCtx, tx, keyAgg.Record, digest[:])
		if createErr != nil {
			return createErr
		}
		return s.security.RecordTeamAudit(txCtx, tx, in.TeamID, in.ActorID, shared.AuditTeamKeyCreate, shared.AuditTargetTeamAPIKey, key.ID.String(), nil)
	})
	if err != nil {
		return public.IssuedTeamAPIKey{}, err
	}
	return public.IssuedTeamAPIKey{Key: key, Token: token}, nil
}

// ListTeamAPIKeys returns filtered, keyset-paginated key metadata in the selected team.
func (s *Service) ListTeamAPIKeys(ctx context.Context, in public.ListTeamAPIKeysInput) (public.ListTeamAPIKeysResult, error) {
	if s.teamAPIKeys == nil {
		return public.ListTeamAPIKeysResult{}, shared.NotConfigured("team API key store")
	}
	limit, err := pagination.ValidateLimit(in.Limit, defaultCredListLimit, maxCredListLimit)
	if err != nil {
		return public.ListTeamAPIKeysResult{}, err
	}
	statuses, err := normalizeCredentialStatusFilter(in.Statuses)
	if err != nil {
		return public.ListTeamAPIKeysResult{}, err
	}
	env := strings.TrimSpace(in.Environment)
	if env != "" && !public.ValidEnvironment(env) {
		return public.ListTeamAPIKeysResult{}, domain.FieldError("environment", apperr.ViolationInvalidFormat, "invalid environment filter")
	}
	cursorTs, cursorID, err := pagination.DecodeTimeUUID(in.PageToken)
	if err != nil {
		return public.ListTeamAPIKeysResult{}, err
	}
	filter := ports.ListTeamAPIKeysFilter{
		TeamID:      in.TeamID,
		Statuses:    statuses,
		Now:         s.clock.Now(),
		Environment: env,
		QueryLike:   pagination.EscapeLike(strings.TrimSpace(in.Query)),
		CursorTs:    cursorTs,
		CursorID:    cursorID,
		Limit:       limit + 1,
	}

	var rows []public.TeamAPIKey
	err = s.withTeamRead(ctx, in.TeamActor, func(txCtx context.Context, tx db.Reader, _ public.Team) error {
		if permErr := s.requireTeamReadPermission(txCtx, tx, in.TeamActor, public.PermTeamRead); permErr != nil {
			return permErr
		}
		var listErr error
		rows, listErr = s.teamAPIKeys.ListTeamAPIKeys(txCtx, tx, filter)
		return listErr
	})
	if err != nil {
		return public.ListTeamAPIKeysResult{}, err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = pagination.EncodeTimeUUID(last.CreatedAt, last.ID)
	}
	return public.ListTeamAPIKeysResult{Items: items, NextPageToken: nextCursor}, nil
}

// RotateTeamAPIKey issues the single successor and optionally leaves a bounded predecessor overlap.
func (s *Service) RotateTeamAPIKey(ctx context.Context, actor public.TeamActor, in public.RotateCredentialInput) (public.IssuedTeamAPIKey, error) {
	if s.teamAPIKeys == nil {
		return public.IssuedTeamAPIKey{}, shared.NotConfigured("team API key store")
	}
	if in.ID == uuid.Nil() {
		return public.IssuedTeamAPIKey{}, domain.FieldError("key_id", apperr.ViolationRequired, "key_id is required")
	}
	now := s.clock.Now()
	graceEnd, err := domain.ComputeRotationGrace(in.Grace, s.settings.PATRotationGraceOrDefault(), s.settings.PATMaxRotationGraceOrDefault(), now)
	if err != nil {
		return public.IssuedTeamAPIKey{}, err
	}
	var key public.TeamAPIKey
	var oldDigest []byte
	var token string
	err = s.withLockedTeam(ctx, actor, func(txCtx context.Context, tx db.Tx, team public.Team) error {
		if team.Status != public.TeamActive {
			return domain.TeamForbidden()
		}
		grantable, grantErr := s.authorizedTeamKeyGrantable(txCtx, tx, actor)
		if grantErr != nil {
			return grantErr
		}
		old, getErr := s.teamAPIKeys.GetTeamAPIKeyForUpdate(txCtx, tx, actor.TeamID, in.ID)
		if getErr != nil {
			return getErr
		}
		if envErr := domain.ValidateAllowedEnvironment(old.Environment, s.policy.ActiveCredentialEnvironment()); envErr != nil {
			return envErr
		}
		if _, scopeErr := domain.ValidateScopes(old.Scopes, grantable); scopeErr != nil {
			return scopeErr
		}
		raw, prefix, digest, mintErr := mintCredential(credKindTeamKey, old.Environment)
		if mintErr != nil {
			return mintErr
		}
		oldAgg := domain.RehydrateTeamAPIKey(old)
		succ, rotErr := oldAgg.Rotate(uuid.NewV7(), prefix, graceEnd, now)
		if rotErr != nil {
			return rotErr
		}
		key, oldDigest, rotErr = s.teamAPIKeys.RotateTeamAPIKey(txCtx, tx, actor.TeamID, in.ID, actor.ActorID, ports.CredentialRotation{
			NewID: succ.Record.ID, Prefix: prefix, TokenSHA256: digest[:], At: now, GraceEndsAt: graceEnd,
		})
		if rotErr != nil {
			return rotErr
		}
		token = raw
		return s.security.RecordTeamAudit(txCtx, tx, actor.TeamID, actor.ActorID, shared.AuditTeamKeyRotate, shared.AuditTargetTeamAPIKey, key.ID.String(), nil)
	})
	if err != nil {
		return public.IssuedTeamAPIKey{}, err
	}
	s.lastUsed.forget(oldDigest)
	return public.IssuedTeamAPIKey{Key: key, Token: token}, nil
}

// RevokeTeamAPIKey immediately disables a selected team's key.
func (s *Service) RevokeTeamAPIKey(ctx context.Context, actor public.TeamActor, id uuid.UUID) error {
	if s.teamAPIKeys == nil {
		return shared.NotConfigured("team API key store")
	}
	if id == uuid.Nil() {
		return domain.FieldError("key_id", apperr.ViolationRequired, "key_id is required")
	}
	var digest []byte
	err := s.withLockedTeam(ctx, actor, func(txCtx context.Context, tx db.Tx, _ public.Team) error {
		if err := s.requireMemberPermission(txCtx, tx, actor, public.PermTeamKeyManage); err != nil {
			return err
		}
		var err error
		digest, err = s.teamAPIKeys.RevokeTeamAPIKey(txCtx, tx, actor.TeamID, id, s.clock.Now())
		if err != nil {
			return err
		}
		return s.security.RecordTeamAudit(txCtx, tx, actor.TeamID, actor.ActorID, shared.AuditTeamKeyRevoke, shared.AuditTargetTeamAPIKey, id.String(), nil)
	})
	if err == nil {
		s.lastUsed.forget(digest)
	}
	return err
}

func (s *Service) authorizedTeamKeyGrantable(ctx context.Context, tx db.Tx, actor public.TeamActor) ([]authctx.Permission, error) {
	if err := s.policy.CheckMachinePermUpperBound(ctx, public.PermTeamKeyManage); err != nil {
		return nil, err
	}
	member, err := s.teamMembers.GetTeamMember(ctx, tx, actor.TeamID, actor.ActorID)
	if shared.HasCode(err, public.CodeMemberNotFound) {
		return nil, domain.TeamForbidden()
	}
	if err != nil {
		return nil, err
	}
	rolePerms := s.policy.RolePermissions(member.Role)
	if !slices.Contains(rolePerms, public.PermTeamKeyManage) {
		return nil, domain.TeamForbidden()
	}
	return rolePerms, nil
}

// CreatePersonalAccessToken issues an expiring user-owned token. Scoped tokens require current membership.
func (s *Service) CreatePersonalAccessToken(ctx context.Context, in public.CreatePersonalAccessTokenInput) (public.IssuedPersonalAccessToken, error) {
	if s.pats == nil {
		return public.IssuedPersonalAccessToken{}, shared.NotConfigured("personal access token store")
	}
	if in.UserID.IsZero() {
		return public.IssuedPersonalAccessToken{}, domain.FieldError("user_id", apperr.ViolationRequired, "user_id is required")
	}
	now := s.clock.Now()
	_, env, err := domain.ValidateCredentialMetadata(in.CreateCredentialInput, now)
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	if envErr := domain.ValidateAllowedEnvironment(env, s.policy.ActiveCredentialEnvironment()); envErr != nil {
		return public.IssuedPersonalAccessToken{}, envErr
	}
	grantable, err := s.patGrantable(ctx, in)
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	patAgg, err := domain.NewPersonalAccessToken(uuid.NewV7(), in.UserID, "", in, grantable, s.settings.PATDefaultTTL, s.settings.PATMaxTTL, now)
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	var issued public.IssuedPersonalAccessToken
	err = s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		if _, activeErr := s.sessions.ActiveUserForWrite(txCtx, tx, in.UserID); activeErr != nil {
			return activeErr
		}
		var createErr error
		issued, createErr = s.CreatePATTx(txCtx, tx, patAgg.Record)
		return createErr
	})
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	return issued, nil
}

// CreatePATTx mints and persists a Personal Access Token inside an active GlobalTx (reused by device flow).
func (s *Service) CreatePATTx(ctx context.Context, tx db.GlobalTx, pat public.PersonalAccessToken) (public.IssuedPersonalAccessToken, error) {
	if s.pats == nil {
		return public.IssuedPersonalAccessToken{}, shared.NotConfigured("personal access token store")
	}
	if pat.Environment == "" {
		pat.Environment = s.policy.ActiveCredentialEnvironment()
	}
	if err := domain.ValidateAllowedEnvironment(pat.Environment, s.policy.ActiveCredentialEnvironment()); err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	token, prefix, digest, err := mintCredential(credKindPAT, pat.Environment)
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	pat.ID, pat.TokenPrefix = uuid.NewV7(), prefix
	pat, err = s.pats.CreatePAT(ctx, tx, pat, digest[:])
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	if err := s.recordPAT(ctx, tx, pat.UserID, pat.ID, shared.AuditPATCreate, pat.CreatedAt); err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	return public.IssuedPersonalAccessToken{PAT: pat, Token: token}, nil
}

func (s *Service) patGrantable(ctx context.Context, in public.CreatePersonalAccessTokenInput) ([]authctx.Permission, error) {
	role := public.RoleOwner
	if in.ScopedTeamID != nil {
		if in.ScopedTeamID.IsZero() {
			return nil, domain.FieldError("scoped_team_id", apperr.ViolationInvalidFormat, "valid scoped_team_id is required")
		}
		var err error
		role, err = s.currentTeamRole(ctx, in.UserID, *in.ScopedTeamID)
		if err != nil {
			return nil, err
		}
		if !s.policy.ValidTeamRole(role) {
			return nil, domain.TeamForbidden()
		}
	}
	perms := slices.Clone(s.policy.RolePermissions(role))
	for _, p := range s.policy.AccountPerms() {
		if !slices.Contains(perms, p) {
			perms = append(perms, p)
		}
	}
	return perms, nil
}

// ListPersonalAccessTokens returns filtered, keyset-paginated PAT metadata for the authenticated user.
func (s *Service) ListPersonalAccessTokens(ctx context.Context, in public.ListPersonalAccessTokensInput) (public.ListPersonalAccessTokensResult, error) {
	if s.pats == nil {
		return public.ListPersonalAccessTokensResult{}, shared.NotConfigured("personal access token store")
	}
	if in.UserID.IsZero() {
		return public.ListPersonalAccessTokensResult{}, domain.FieldError("user_id", apperr.ViolationRequired, "user_id is required")
	}
	limit, err := pagination.ValidateLimit(in.Limit, defaultCredListLimit, maxCredListLimit)
	if err != nil {
		return public.ListPersonalAccessTokensResult{}, err
	}
	filter, err := s.buildPATListFilter(in, limit)
	if err != nil {
		return public.ListPersonalAccessTokensResult{}, err
	}
	var rows []public.PersonalAccessToken
	err = s.sessions.WithinGlobalRead(ctx, func(txCtx context.Context, r db.GlobalReader) error {
		if _, userErr := s.sessions.ActiveUser(txCtx, r, in.UserID); userErr != nil {
			return userErr
		}
		var listErr error
		rows, listErr = s.pats.ListPATs(txCtx, r, filter)
		return listErr
	})
	if err != nil {
		return public.ListPersonalAccessTokensResult{}, err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = pagination.EncodeTimeUUID(last.CreatedAt, last.ID)
	}
	return public.ListPersonalAccessTokensResult{Items: items, NextPageToken: nextCursor}, nil
}

// RotatePersonalAccessToken issues one successor without changing scope or extending expiry.
func (s *Service) RotatePersonalAccessToken(ctx context.Context, user public.UserID, in public.RotateCredentialInput) (public.IssuedPersonalAccessToken, error) {
	if s.pats == nil {
		return public.IssuedPersonalAccessToken{}, shared.NotConfigured("personal access token store")
	}
	if in.ID == uuid.Nil() {
		return public.IssuedPersonalAccessToken{}, domain.FieldError("token_id", apperr.ViolationRequired, "token_id is required")
	}
	now := s.clock.Now()
	graceEnd, err := domain.ComputeRotationGrace(in.Grace, s.settings.PATRotationGraceOrDefault(), s.settings.PATMaxRotationGraceOrDefault(), now)
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	var pat public.PersonalAccessToken
	var oldDigest []byte
	var token string
	err = s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		if _, activeErr := s.sessions.ActiveUserForWrite(txCtx, tx, user); activeErr != nil {
			return activeErr
		}
		old, getErr := s.pats.GetPATForUpdate(txCtx, tx, user, in.ID)
		if getErr != nil {
			return getErr
		}
		if envErr := domain.ValidateAllowedEnvironment(old.Environment, s.policy.ActiveCredentialEnvironment()); envErr != nil {
			return envErr
		}
		raw, prefix, digest, mintErr := mintCredential(credKindPAT, old.Environment)
		if mintErr != nil {
			return mintErr
		}
		oldAgg := domain.RehydratePersonalAccessToken(old)
		succ, rotErr := oldAgg.Rotate(uuid.NewV7(), prefix, graceEnd, now)
		if rotErr != nil {
			return rotErr
		}
		pat, oldDigest, rotErr = s.pats.RotatePAT(txCtx, tx, user, in.ID, ports.CredentialRotation{
			NewID: succ.Record.ID, Prefix: prefix, TokenSHA256: digest[:], At: now, GraceEndsAt: graceEnd,
		})
		if rotErr != nil {
			return rotErr
		}
		token = raw
		return s.recordPAT(txCtx, tx, user, pat.ID, shared.AuditPATRotate, now)
	})
	if err != nil {
		return public.IssuedPersonalAccessToken{}, err
	}
	s.lastUsed.forget(oldDigest)
	return public.IssuedPersonalAccessToken{PAT: pat, Token: token}, nil
}

// RevokePersonalAccessToken immediately disables a token owned by the authenticated user.
func (s *Service) RevokePersonalAccessToken(ctx context.Context, user public.UserID, id uuid.UUID) error {
	if s.pats == nil {
		return shared.NotConfigured("personal access token store")
	}
	if user.IsZero() {
		return domain.FieldError("user_id", apperr.ViolationRequired, "user_id is required")
	}
	if id == uuid.Nil() {
		return domain.FieldError("token_id", apperr.ViolationRequired, "token_id is required")
	}
	var digest []byte
	err := s.sessions.WithinGlobal(ctx, func(txCtx context.Context, tx db.GlobalTx) error {
		if _, err := s.sessions.ActiveUser(txCtx, tx, user); err != nil {
			return err
		}
		now := s.clock.Now()
		var err error
		digest, err = s.pats.RevokePAT(txCtx, tx, user, id, now)
		if err != nil {
			return err
		}
		return s.recordPAT(txCtx, tx, user, id, shared.AuditPATRevoke, now)
	})
	if err == nil {
		s.lastUsed.forget(digest)
	}
	return err
}

func (s *Service) recordPAT(ctx context.Context, tx db.GlobalTx, user public.UserID, id uuid.UUID, action string, now time.Time) error {
	return s.security.RecordEvent(ctx, tx, ports.AuthSecurityEvent{
		ID: uuid.NewV7(), OccurredAt: now, ActorType: shared.SecurityActorCustomer, ActorID: new(user.UUID()),
		Action: action, TargetType: shared.AuditTargetPAT, TargetID: id.String(), Outcome: shared.SecurityOutcomeSuccess,
	})
}

func (s *Service) checkTeamActor(in public.TeamActor) error {
	if in.TeamID.IsZero() {
		return domain.FieldError("team_id", apperr.ViolationRequired, "team_id is required")
	}
	if in.ActorID.IsZero() {
		return domain.FieldError("actor_id", apperr.ViolationRequired, "actor_id is required")
	}
	if s.tx == nil || s.teams == nil || s.teamMembers == nil {
		return shared.NotConfigured("team database ports")
	}
	return nil
}

func (s *Service) withLockedTeam(ctx context.Context, in public.TeamActor, fn func(context.Context, db.Tx, public.Team) error) error {
	if err := s.checkTeamActor(in); err != nil {
		return err
	}
	return s.tx.WithinTeamTx(ctx, in.TeamID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		team, err := s.teams.GetTeamForUpdate(txCtx, tx, in.TeamID)
		if err != nil {
			return err
		}
		if !domain.RehydrateTeam(team, nil).IsVisible() {
			return domain.TeamNotFound()
		}
		return fn(txCtx, tx, team)
	})
}

func (s *Service) withTeamRead(ctx context.Context, in public.TeamActor, fn func(context.Context, db.Reader, public.Team) error) error {
	if err := s.checkTeamActor(in); err != nil {
		return err
	}
	return s.tx.WithinTeamRead(ctx, in.TeamID.UUID(), func(txCtx context.Context, tx db.Reader) error {
		team, err := s.teams.GetTeamByID(txCtx, tx, in.TeamID)
		if err != nil {
			return err
		}
		if !domain.RehydrateTeam(team, nil).IsReadableInLifeline() {
			return domain.TeamNotFound()
		}
		return fn(txCtx, tx, team)
	})
}

func (s *Service) requireTeamReadPermission(ctx context.Context, tx db.Reader, in public.TeamActor, perm authctx.Permission) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, perm); err != nil {
		return err
	}
	if ac, ok := authctx.FromContext(ctx); ok && ac.CredentialKind == authctx.CredentialTeamAPIKey {
		if ac.Plane != authctx.PlaneMachine || ac.TeamID != in.TeamID.UUID() || !slices.Contains(ac.Permissions, perm) {
			return domain.TeamForbidden()
		}
		return nil
	}
	return s.requireMemberPermission(ctx, tx, in, perm)
}

func (s *Service) requireMemberPermission(ctx context.Context, tx db.Reader, in public.TeamActor, perm authctx.Permission) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, perm); err != nil {
		return err
	}
	member, err := s.teamMembers.GetTeamMember(ctx, tx, in.TeamID, in.ActorID)
	if err != nil && !shared.HasCode(err, public.CodeMemberNotFound) {
		return err
	}
	if err != nil || !slices.Contains(s.policy.RolePermissions(member.Role), perm) {
		return domain.TeamForbidden()
	}
	return nil
}

func mintCredential(kind, environment string) (string, string, [sha256.Size]byte, error) {
	token, prefix, digest, err := crypto.GenerateStructuredToken(structuredTokenAppPrefix+kind+"_"+environment, 0)
	if err != nil {
		return "", "", [sha256.Size]byte{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate credential")
	}
	return token, prefix, digest, nil
}

func normalizeCredentialStatusFilter(statuses []string) ([]string, error) {
	if len(statuses) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(statuses))
	for _, st := range statuses {
		val := strings.ToUpper(strings.TrimSpace(st))
		switch val {
		case credStatusActive, credStatusRevoked, credStatusExpired:
			if !slices.Contains(out, val) {
				out = append(out, val)
			}
		default:
			return nil, domain.FieldError("statuses", apperr.ViolationInvalidEnum, "invalid credential status filter")
		}
	}
	return out, nil
}

func (s *Service) buildPATListFilter(in public.ListPersonalAccessTokensInput, limit int32) (ports.ListPATsFilter, error) {
	statuses, err := normalizeCredentialStatusFilter(in.Statuses)
	if err != nil {
		return ports.ListPATsFilter{}, err
	}
	env := strings.TrimSpace(in.Environment)
	if env != "" && !public.ValidEnvironment(env) {
		return ports.ListPATsFilter{}, domain.FieldError("environment", apperr.ViolationInvalidFormat, "invalid environment filter")
	}
	var scopedTeam *uuid.UUID
	if in.ScopedTeamID != nil {
		if in.ScopedTeamID.IsZero() {
			return ports.ListPATsFilter{}, domain.FieldError("scoped_team_id", apperr.ViolationInvalidFormat, "valid scoped_team_id is required")
		}
		scopedTeam = new(in.ScopedTeamID.UUID())
	}
	cursorTs, cursorID, err := pagination.DecodeTimeUUID(in.PageToken)
	if err != nil {
		return ports.ListPATsFilter{}, err
	}
	return ports.ListPATsFilter{
		UserID:       in.UserID,
		Statuses:     statuses,
		Now:          s.clock.Now(),
		Environment:  env,
		ScopedTeamID: scopedTeam,
		QueryLike:    pagination.EscapeLike(strings.TrimSpace(in.Query)),
		CursorTs:     cursorTs,
		CursorID:     cursorID,
		Limit:        limit + 1,
	}, nil
}
