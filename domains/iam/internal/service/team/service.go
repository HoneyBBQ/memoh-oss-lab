// Package team implements IAM team lifecycle, membership management, and team invitations.
package team

import (
	"context"
	"slices"
	"strings"
	"time"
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
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

const (
	metricTeamActionCreate = "create"
	defaultTeamListLimit   = 50
	maxTeamListLimit       = 200
)

// Deps bundles the narrow dependencies required by the team service.
type Deps struct {
	Tx           db.TeamTransactor
	SystemReader db.SystemReadRunner
	AdminReader  db.GlobalReader
	Users        ports.UserRepository
	Teams        ports.TeamRepository
	Invitations  ports.InvitationRepository
	Events       events.Publisher
	Jobs         jobs.Enqueuer
	Flags        flags.Evaluator
	DefaultMail  notif.DefaultDispatcher
	Middlewares  iamspi.TeamAdmissionMiddlewares
	Sessions     *shared.SessionHelper
	Security     *shared.SecurityRecorder
	Rates        *shared.RateGuard
	Policy       *shared.Policy
	Metrics      *metrics.Recorder
	Locale       *i18n.Matcher
	Clock        shared.Clock
	Settings     shared.CustomerSettings
}

// Service orchestrates team creation, queries, membership management, invitations, and team deletion lifecycle.
type Service struct {
	tx          db.TeamTransactor
	crossRead   db.CrossTenantReader
	users       ports.UserRepository
	teams       ports.TeamRepository
	invitations ports.InvitationRepository
	events      events.Publisher
	jobs        jobs.Enqueuer
	flags       flags.Evaluator
	defaultMail notif.DefaultDispatcher
	middlewares iamspi.TeamAdmissionMiddlewares
	sessions    *shared.SessionHelper
	security    *shared.SecurityRecorder
	rates       *shared.RateGuard
	policy      *shared.Policy
	metrics     *metrics.Recorder
	locale      *i18n.Matcher
	clock       shared.Clock
	settings    shared.CustomerSettings
}

// New constructs a team Service.
func New(d Deps) *Service {
	loc := d.Locale
	if loc == nil {
		loc = i18n.DefaultMatcher()
	}
	var crossRead db.CrossTenantReader
	switch {
	case d.SystemReader != nil:
		crossRead = db.SystemCrossTenantReader(d.SystemReader)
	case d.AdminReader != nil:
		crossRead = db.DirectCrossTenantReader(d.AdminReader)
	}
	return &Service{
		tx:          d.Tx,
		crossRead:   crossRead,
		users:       d.Users,
		teams:       d.Teams,
		invitations: d.Invitations,
		events:      d.Events,
		jobs:        d.Jobs,
		flags:       d.Flags,
		defaultMail: d.DefaultMail,
		middlewares: d.Middlewares,
		sessions:    d.Sessions,
		security:    d.Security,
		rates:       d.Rates,
		policy:      d.Policy,
		metrics:     d.Metrics,
		locale:      loc,
		clock:       d.Clock,
		settings:    d.Settings,
	}
}

// CreateTeam creates a new team for an existing active user, executing SPI admission guards on the active tx (P0-11).
func (s *Service) CreateTeam(ctx context.Context, in public.CreateTeamInput) (public.Membership, error) {
	if in.OwnerID.IsZero() {
		return public.Membership{}, domain.Invalid("owner and display_name are required")
	}
	if s.flags != nil && s.flags.Bool(ctx, public.FlagTeamCreationPaused, uuid.Nil(), false) {
		s.metrics.RecordTeamLifecycle(ctx, metricTeamActionCreate, metrics.OutcomeDenied)
		return public.Membership{}, apperr.New(apperr.KindPermissionDenied, public.CodeRegistrationDisabled, "team registration is temporarily disabled")
	}
	id := public.NewTeamID()
	now := s.clock.Now()
	teamAgg, createdEvt, err := domain.NewTeam(id, in.Slug, in.DisplayName, in.OwnerID, now)
	if err != nil {
		return public.Membership{}, err
	}
	if s.tx == nil || s.teams == nil {
		return public.Membership{}, shared.NotConfigured("team database transactor")
	}

	var out public.Membership
	err = s.tx.WithinTeamTx(ctx, id.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		if lockErr := s.teams.LockTeamOwner(txCtx, tx, in.OwnerID); lockErr != nil {
			return lockErr
		}
		if _, activeErr := s.sessions.ActiveUserForWrite(txCtx, tx, in.OwnerID); activeErr != nil {
			return activeErr
		}
		var ownedTeamIDs []public.TeamID
		if listErr := db.WithActorScope(txCtx, tx, in.OwnerID.UUID(), func(aCtx context.Context) error {
			var qErr error
			ownedTeamIDs, qErr = s.teams.ListOwnedActiveTeamIDsInTx(aCtx, tx, in.OwnerID, s.policy.OwnerRoles())
			return qErr
		}); listErr != nil {
			return listErr
		}
		if s.settings.MaxTeamsPerUser > 0 && len(ownedTeamIDs) >= s.settings.MaxTeamsPerUser {
			return apperr.New(apperr.KindPermissionDenied, public.CodeTeamForbidden, "maximum owned teams limit reached")
		}
		return s.middlewares.RunCreateTeam(txCtx, tx, in.OwnerID, ownedTeamIDs, func(mwCtx context.Context) error {
			if ctxErr := mwCtx.Err(); ctxErr != nil {
				return ctxErr
			}
			var persistErr error
			out, persistErr = s.PersistNewTeam(txCtx, tx, teamAgg, createdEvt)
			return persistErr
		})
	})
	if err != nil {
		s.metrics.RecordTeamLifecycle(ctx, metricTeamActionCreate, metrics.OutcomeError)
		return public.Membership{}, err
	}
	s.metrics.RecordTeamLifecycle(ctx, metricTeamActionCreate, metrics.OutcomeSuccess)
	return out, nil
}

// PersistNewTeam inserts the Team, initial OWNER membership, and TeamCreatedV1 outbox event in tx.
func (s *Service) PersistNewTeam(ctx context.Context, tx db.Tx, teamAgg *domain.Team, evt public.TeamCreatedV1) (public.Membership, error) {
	team, err := s.teams.InsertTeam(ctx, tx, teamAgg.Record)
	if err != nil {
		return public.Membership{}, err
	}
	member, err := s.teams.InsertTeamMember(ctx, tx, teamAgg.Members[0])
	if err != nil {
		return public.Membership{}, err
	}
	if s.events != nil {
		if err := s.events.PublishTx(ctx, tx, events.Envelope{
			ID: uuid.NewV7(), Source: public.EventSource, Type: public.EventTeamCreatedV1,
			TeamID: team.ID.UUID(), Subject: team.ID.String(), Time: evt.CreatedAt,
			Data: evt,
		}); err != nil {
			return public.Membership{}, err
		}
	}
	return public.Membership{Team: team, Member: member}, nil
}

// GetCurrentTeam retrieves the active or suspended Team and caller's team role inside a FORCE RLS read-only transaction.
func (s *Service) GetCurrentTeam(ctx context.Context, teamID public.TeamID) (public.Team, public.Role, error) {
	if teamID.IsZero() {
		return public.Team{}, "", domain.Invalid("team_id is required")
	}
	if s.tx == nil || s.teams == nil {
		return public.Team{}, "", shared.NotConfigured("database transactor")
	}
	ac, hasAuth := authctx.FromContext(ctx)
	var (
		out  public.Team
		role public.Role
	)
	err := s.tx.WithinTeamRead(ctx, teamID.UUID(), func(txCtx context.Context, r db.Reader) error {
		team, readErr := s.teams.GetTeamByID(txCtx, r, teamID)
		if readErr != nil {
			return readErr
		}
		if !domain.RehydrateTeam(team, nil).IsReadableInLifeline() {
			return domain.TeamNotFound()
		}
		out = team
		if hasAuth && ac.CredentialKind != authctx.CredentialTeamAPIKey && ac.ActorID != uuid.Nil() {
			member, memErr := s.teams.GetTeamMember(txCtx, r, teamID, public.UserIDFromUUID(ac.ActorID))
			if memErr != nil && !shared.HasCode(memErr, public.CodeMemberNotFound) {
				return memErr
			}
			if memErr == nil {
				role = member.Role
			}
		}
		return nil
	})
	if err != nil {
		return public.Team{}, "", err
	}
	return out, role, nil
}

// GetTeamByIDGlobal reads any team by ID (preferring team-scoped read tx when available).
func (s *Service) GetTeamByIDGlobal(ctx context.Context, teamID public.TeamID) (public.Team, error) {
	if teamID.IsZero() {
		return public.Team{}, domain.Invalid("team_id is required")
	}
	if s.teams == nil {
		return public.Team{}, shared.NotConfigured("team repository")
	}
	if s.tx != nil {
		var out public.Team
		err := s.tx.WithinTeamRead(ctx, teamID.UUID(), func(txCtx context.Context, r db.Reader) error {
			var readErr error
			out, readErr = s.teams.GetTeamByID(txCtx, r, teamID)
			return readErr
		})
		return out, err
	}
	if s.crossRead != nil {
		var out public.Team
		err := s.crossRead.WithinCrossTenantRead(ctx, func(txCtx context.Context, r db.GlobalReader) error {
			var readErr error
			out, readErr = s.teams.GetTeamByIDGlobal(txCtx, r, teamID)
			return readErr
		})
		return out, err
	}
	return public.Team{}, shared.NotConfigured("team database reader")
}

// ListTeamsByIDsGlobal batch-fetches teams by ID on role_system_ro (or adminReader fallback) without N+1 queries.
func (s *Service) ListTeamsByIDsGlobal(ctx context.Context, teamIDs []public.TeamID) (map[public.TeamID]public.Team, error) {
	if s.teams == nil {
		return nil, shared.NotConfigured("team repository")
	}
	deduped := dedupeTeamIDs(teamIDs)
	if len(deduped) == 0 {
		return map[public.TeamID]public.Team{}, nil
	}
	rows, err := s.fetchTeamsByIDsGlobal(ctx, deduped)
	if err != nil {
		return nil, err
	}
	out := make(map[public.TeamID]public.Team, len(rows))
	for _, row := range rows {
		out[row.ID] = row
	}
	return out, nil
}

func dedupeTeamIDs(teamIDs []public.TeamID) []public.TeamID {
	deduped := make([]public.TeamID, 0, len(teamIDs))
	seen := make(map[public.TeamID]struct{}, len(teamIDs))
	for _, id := range teamIDs {
		if id.IsZero() {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		deduped = append(deduped, id)
	}
	return deduped
}

// GetTeamSummary reads both the team record and its primary OWNER inside a single team-scoped FORCE RLS read tx.
func (s *Service) GetTeamSummary(ctx context.Context, teamID public.TeamID) (public.TeamSummary, error) {
	if teamID.IsZero() {
		return public.TeamSummary{}, domain.Invalid("team_id is required")
	}
	if s.tx == nil || s.teams == nil {
		return public.TeamSummary{}, shared.NotConfigured("team database transactor")
	}
	var out public.TeamSummary
	err := s.tx.WithinTeamRead(ctx, teamID.UUID(), func(txCtx context.Context, r db.Reader) error {
		team, readErr := s.teams.GetTeamByID(txCtx, r, teamID)
		if readErr != nil {
			return readErr
		}
		members, listErr := s.teams.ListTeamMembers(txCtx, r, teamID)
		if listErr != nil {
			return listErr
		}
		owner, ownerErr := domain.RehydrateTeam(team, members).PrimaryOwner()
		if ownerErr != nil {
			return ownerErr
		}
		out = public.TeamSummary{Team: team, PrimaryOwner: owner}
		return nil
	})
	if err != nil {
		return public.TeamSummary{}, err
	}
	return out, nil
}

// GetTeamPrimaryOwner returns the primary OWNER user ID for teamID inside a team-scoped FORCE RLS read tx.
func (s *Service) GetTeamPrimaryOwner(ctx context.Context, teamID public.TeamID) (public.UserID, error) {
	summary, err := s.GetTeamSummary(ctx, teamID)
	if err != nil {
		return public.UserID{}, err
	}
	return summary.PrimaryOwner, nil
}

// IsTeamActiveTx reads teamID on a peer domain's already-scoped team transaction reader r
// (e.g. immediately after acquiring the team lifecycle advisory lock) and reports whether
// the team is ACTIVE with no scheduled deletion timestamp.
func (s *Service) IsTeamActiveTx(ctx context.Context, r db.Reader, teamID public.TeamID) (bool, error) {
	if teamID.IsZero() {
		return false, domain.Invalid("team_id is required")
	}
	if s.teams == nil {
		return false, shared.NotConfigured("team repository")
	}
	team, err := s.teams.GetTeamByID(ctx, r, teamID)
	if err != nil {
		if shared.HasCode(err, public.CodeTeamNotFound) {
			return false, nil
		}
		return false, err
	}
	return team.Status == public.TeamActive && team.DeleteAfter == nil, nil
}

// ListOwnedActiveTeams returns all non-deleted teams owned by ownerUserID using actor-scoped RLS.
func (s *Service) ListOwnedActiveTeams(ctx context.Context, ownerUserID public.UserID) ([]public.Team, error) {
	if ownerUserID.IsZero() {
		return nil, domain.Invalid("owner_user_id is required")
	}
	if s.teams == nil {
		return nil, shared.NotConfigured("team repository")
	}
	var teams []public.Team
	err := s.sessions.WithinActorRead(ctx, ownerUserID, func(txCtx context.Context, r db.GlobalReader) error {
		memberships, err := s.teams.ListUserMemberships(txCtx, r, ownerUserID, nil)
		if err != nil {
			return err
		}
		teams = make([]public.Team, 0, len(memberships))
		for _, m := range memberships {
			if s.policy.IsOwnerRole(m.Member.Role) && m.Team.Status != public.TeamDeleted {
				teams = append(teams, m.Team)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return teams, nil
}

// ListMyTeams lists the customer's own visible/restorable team memberships, optionally filtered by team statuses.
func (s *Service) ListMyTeams(ctx context.Context, actor public.UserID, statuses []public.TeamStatus) ([]public.Membership, error) {
	if actor.IsZero() {
		return nil, domain.Invalid("user_id is required")
	}
	if s.teams == nil {
		return nil, shared.NotConfigured("team repository")
	}
	statusStrings, err := normalizeTeamStatusFilter(statuses)
	if err != nil {
		return nil, err
	}
	var memberships []public.Membership
	err = s.sessions.WithinActorRead(ctx, actor, func(txCtx context.Context, r db.GlobalReader) error {
		if _, userErr := s.sessions.ActiveUser(txCtx, r, actor); userErr != nil {
			return userErr
		}
		var listErr error
		memberships, listErr = s.teams.ListUserMemberships(txCtx, r, actor, statusStrings)
		return listErr
	})
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(memberships, func(m public.Membership) bool {
		agg := domain.RehydrateTeam(m.Team, nil)
		return !agg.IsReadableInLifeline() && !agg.CanRestore(m.Member.Role)
	}), nil
}

// GetTeamMembership explicitly looks up the customer's membership in the requested team.
func (s *Service) GetTeamMembership(ctx context.Context, in public.TeamActor) (public.Membership, error) {
	var out public.Membership
	err := s.withTeamRead(ctx, in, func(txCtx context.Context, tx db.Reader, team public.Team) error {
		member, err := s.teams.GetTeamMember(txCtx, tx, in.TeamID, in.ActorID)
		out = public.Membership{Team: team, Member: member}
		return err
	})
	if err != nil {
		return public.Membership{}, err
	}
	return out, nil
}

// ListTeamMembers returns a filtered, keyset-paginated page of team members to a caller with PermMemberRead.
func (s *Service) ListTeamMembers(ctx context.Context, in public.ListTeamMembersInput) (public.ListTeamMembersResult, error) {
	limit, err := pagination.ValidateLimit(in.Limit, defaultTeamListLimit, maxTeamListLimit)
	if err != nil {
		return public.ListTeamMembersResult{}, err
	}
	roleStrings, err := normalizeRoleFilter(in.Roles)
	if err != nil {
		return public.ListTeamMembersResult{}, err
	}
	var cursorTs *time.Time
	var cursorUserID *uuid.UUID
	if strings.TrimSpace(in.PageToken) != "" {
		ts, uid, decErr := pagination.DecodeTimeUUID(in.PageToken)
		if decErr != nil {
			return public.ListTeamMembersResult{}, decErr
		}
		cursorTs = ts
		cursorUserID = uid
	}
	filter := ports.ListTeamMembersFilter{
		TeamID:       in.TeamID,
		Roles:        roleStrings,
		QueryLike:    pagination.EscapeLike(in.Query),
		CursorTs:     cursorTs,
		CursorUserID: cursorUserID,
		Limit:        limit + 1,
	}

	var rows []public.TeamMember
	err = s.withTeamRead(ctx, in.TeamActor, func(txCtx context.Context, tx db.Reader, _ public.Team) error {
		if permErr := s.RequireTeamReadPermission(txCtx, tx, in.TeamActor, public.PermMemberRead); permErr != nil {
			return permErr
		}
		var listErr error
		rows, listErr = s.teams.ListTeamMembersPaginated(txCtx, tx, filter)
		return listErr
	})
	if err != nil {
		return public.ListTeamMembersResult{}, err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = pagination.EncodeTimeUUID(last.JoinedAt, last.UserID.UUID())
	}
	return public.ListTeamMembersResult{Items: items, NextPageToken: nextCursor}, nil
}

// UpdateTeam updates mutable profile fields (display_name and/or slug) on a visible team.
func (s *Service) UpdateTeam(ctx context.Context, in public.UpdateTeamInput) (public.Team, error) {
	if err := s.checkTeamActor(in.TeamActor); err != nil {
		return public.Team{}, err
	}
	var updated public.Team
	err := s.withLockedTeam(ctx, in.TeamActor, func(txCtx context.Context, tx db.Tx, team public.Team) error {
		if permErr := s.RequireMemberPermission(txCtx, tx, in.TeamActor, public.PermTeamWrite); permErr != nil {
			return permErr
		}
		now := s.clock.Now()
		teamAgg := domain.RehydrateTeam(team, nil)
		if updErr := teamAgg.UpdateProfile(in.DisplayName, in.Slug, now); updErr != nil {
			return updErr
		}
		var saveErr error
		updated, saveErr = s.teams.UpdateTeamProfile(txCtx, tx, in.TeamID, teamAgg.Record.DisplayName, teamAgg.Record.Slug, now)
		if saveErr != nil {
			return saveErr
		}
		return s.security.RecordTeamAudit(txCtx, tx, in.TeamID, in.ActorID, shared.AuditTeamUpdate, shared.AuditTargetTeam, in.TeamID.String(), map[string]any{
			"old_display_name": team.DisplayName,
			"new_display_name": updated.DisplayName,
			"old_slug":         team.Slug,
			"new_slug":         updated.Slug,
		})
	})
	if err != nil {
		return public.Team{}, err
	}
	return updated, nil
}

// UpdateMemberRole changes an ordinary member's role via SPI TeamRolePolicy (P1-06) with PAT scope check (P0-12).
func (s *Service) UpdateMemberRole(ctx context.Context, in public.UpdateMemberRoleInput) (public.TeamMember, error) {
	if in.UserID.IsZero() || !s.policy.ValidOrdinaryTeamRole(in.Role) {
		return public.TeamMember{}, domain.Invalid("user_id and a valid non-OWNER team role are required")
	}
	var changed public.TeamMember
	err := s.withLockedTeam(ctx, in.TeamActor, func(txCtx context.Context, tx db.Tx, team public.Team) error {
		teamAgg, err := s.loadTeamAggregate(txCtx, tx, team)
		if err != nil {
			return err
		}
		if permErr := s.requireMemberPermissionOnAgg(txCtx, teamAgg, in.ActorID, public.PermMemberManage); permErr != nil {
			return permErr
		}
		existing, ok := teamAgg.Member(in.UserID)
		if ok && existing.Role == in.Role {
			changed = existing
			return nil
		}
		updated, err := teamAgg.ChangeMemberRole(in.UserID, in.Role)
		if err != nil {
			return err
		}
		changed, err = s.teams.UpdateTeamMemberRole(txCtx, tx, in.TeamID, in.UserID, updated.Role)
		if err != nil {
			return err
		}
		return s.security.RecordTeamAudit(txCtx, tx, in.TeamID, in.ActorID, shared.AuditMemberUpdateRole, shared.AuditTargetUser, in.UserID.String(), map[string]any{
			"old_role": existing.Role,
			"new_role": in.Role,
		})
	})
	if err != nil {
		return public.TeamMember{}, err
	}
	return changed, nil
}

// RemoveMember removes an ordinary member with current PermMemberManage permission (enforcing PAT scope upper bound).
func (s *Service) RemoveMember(ctx context.Context, in public.TeamMemberInput) error {
	if in.UserID.IsZero() {
		return domain.Invalid("user_id is required")
	}
	return s.withLockedTeam(ctx, in.TeamActor, func(txCtx context.Context, tx db.Tx, team public.Team) error {
		teamAgg, err := s.loadTeamAggregate(txCtx, tx, team)
		if err != nil {
			return err
		}
		if permErr := s.requireMemberPermissionOnAgg(txCtx, teamAgg, in.ActorID, public.PermMemberManage); permErr != nil {
			return permErr
		}
		if _, err := teamAgg.RemoveMember(in.UserID); err != nil {
			return err
		}
		return s.RemoveMemberTx(txCtx, tx, in.TeamActor, in.UserID, shared.AuditMemberRemove)
	})
}

// LeaveTeam removes the caller's own membership unless they are the last owner.
func (s *Service) LeaveTeam(ctx context.Context, in public.TeamActor) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, public.PermTeamRead); err != nil {
		return err
	}
	return s.withLockedTeam(ctx, in, func(txCtx context.Context, tx db.Tx, team public.Team) error {
		teamAgg, err := s.loadTeamAggregate(txCtx, tx, team)
		if err != nil {
			return err
		}
		if _, err := teamAgg.Leave(in.ActorID); err != nil {
			return err
		}
		return s.RemoveMemberTx(txCtx, tx, in, in.ActorID, shared.AuditMemberLeave)
	})
}

// RemoveMemberTx deletes a team membership and emits a team audit event inside tx.
func (s *Service) RemoveMemberTx(ctx context.Context, tx db.Tx, in public.TeamActor, id public.UserID, action string) error {
	if _, err := s.teams.DeleteTeamMember(ctx, tx, in.TeamID, id); err != nil {
		return err
	}
	return s.security.RecordTeamAudit(ctx, tx, in.TeamID, in.ActorID, action, shared.AuditTargetUser, id.String(), nil)
}

// TransferOwnership swaps member roles inside the locked team transaction, passing active tx to SPI guards (P0-11).
func (s *Service) TransferOwnership(ctx context.Context, in public.TeamMemberInput) (public.TeamMember, error) {
	if in.UserID.IsZero() || in.UserID == in.ActorID {
		return public.TeamMember{}, domain.Invalid("a different new owner is required")
	}
	if err := s.checkTeamActor(in.TeamActor); err != nil {
		return public.TeamMember{}, err
	}
	if err := s.policy.CheckMachinePermUpperBound(ctx, public.PermTeamTransfer); err != nil {
		return public.TeamMember{}, err
	}

	var owner public.TeamMember
	preLock := func(txCtx context.Context, tx db.WriteTx) error {
		return s.lockTeamOwnerPair(txCtx, tx, in.ActorID, in.UserID)
	}
	err := s.withSteppedUpTeamTx(ctx, in.TeamActor, preLock, func(txCtx context.Context, tx db.Tx) error {
		var txErr error
		owner, txErr = s.transferOwnershipTx(txCtx, tx, in)
		return txErr
	})
	if err != nil {
		return public.TeamMember{}, err
	}
	return owner, nil
}

// RequireTeamReadPermission authorizes team-scoped reads for browser sessions, PATs, and Team API Keys (P0-12).
func (s *Service) RequireTeamReadPermission(ctx context.Context, tx db.Reader, in public.TeamActor, perm authctx.Permission) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, perm); err != nil {
		return err
	}
	if ac, ok := authctx.FromContext(ctx); ok && ac.CredentialKind == authctx.CredentialTeamAPIKey {
		if ac.Plane != authctx.PlaneMachine || ac.TeamID != in.TeamID.UUID() || !slices.Contains(ac.Permissions, perm) {
			return domain.TeamForbidden()
		}
		return nil
	}
	return s.RequireMemberPermission(ctx, tx, in, perm)
}

// RequireMemberPermission enforces both DB team role permissions (via SPI TeamRolePolicy)
// and machine credential scope upper bounds (P0-12).
func (s *Service) RequireMemberPermission(ctx context.Context, tx db.Reader, in public.TeamActor, perm authctx.Permission) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, perm); err != nil {
		return err
	}
	member, err := s.teams.GetTeamMember(ctx, tx, in.TeamID, in.ActorID)
	if err != nil && !shared.HasCode(err, public.CodeMemberNotFound) {
		return err
	}
	if err != nil || !slices.Contains(s.policy.RolePermissions(member.Role), perm) {
		return domain.TeamForbidden()
	}
	return nil
}

func (s *Service) fetchTeamsByIDsGlobal(ctx context.Context, deduped []public.TeamID) ([]public.Team, error) {
	switch {
	case s.crossRead != nil:
		var rows []public.Team
		err := s.crossRead.WithinCrossTenantRead(ctx, func(txCtx context.Context, r db.GlobalReader) error {
			var listErr error
			rows, listErr = s.teams.ListTeamsByIDs(txCtx, r, deduped)
			return listErr
		})
		return rows, err
	case s.tx != nil:
		rows := make([]public.Team, 0, len(deduped))
		for _, id := range deduped {
			team, getErr := s.GetTeamByIDGlobal(ctx, id)
			if shared.HasCode(getErr, public.CodeTeamNotFound) {
				continue
			}
			if getErr != nil {
				return nil, getErr
			}
			rows = append(rows, team)
		}
		return rows, nil
	default:
		return nil, shared.NotConfigured("team global reader")
	}
}

func (s *Service) transferOwnershipTx(txCtx context.Context, tx db.Tx, in public.TeamMemberInput) (public.TeamMember, error) {
	if lockErr := s.teams.LockTeamLifecycle(txCtx, tx, in.TeamID); lockErr != nil {
		return public.TeamMember{}, lockErr
	}
	team, err := s.lockTeam(txCtx, tx, in.TeamID)
	if err != nil {
		return public.TeamMember{}, err
	}
	teamAgg, err := s.loadTeamAggregate(txCtx, tx, team)
	if err != nil {
		return public.TeamMember{}, err
	}
	if permErr := s.requireMemberPermissionOnAgg(txCtx, teamAgg, in.ActorID, public.PermTeamTransfer); permErr != nil {
		return public.TeamMember{}, permErr
	}
	if _, activeErr := s.sessions.ActiveUserForWrite(txCtx, tx, in.UserID); activeErr != nil {
		return public.TeamMember{}, activeErr
	}
	demoted, promoted, evt, err := teamAgg.TransferOwnership(in.ActorID, in.UserID, s.clock.Now())
	if err != nil {
		return public.TeamMember{}, err
	}
	var toOwnerTeamIDs []public.TeamID
	if listErr := db.WithActorScope(txCtx, tx, in.UserID.UUID(), func(aCtx context.Context) error {
		var qErr error
		toOwnerTeamIDs, qErr = s.teams.ListOwnedActiveTeamIDsInTx(aCtx, tx, in.UserID, s.policy.OwnerRoles())
		return qErr
	}); listErr != nil {
		return public.TeamMember{}, listErr
	}
	var owner public.TeamMember
	err = s.middlewares.RunTransferOwnership(txCtx, tx, in.TeamID, in.ActorID, in.UserID, toOwnerTeamIDs, func(mwCtx context.Context) error {
		if ctxErr := mwCtx.Err(); ctxErr != nil {
			return ctxErr
		}
		var updErr error
		owner, updErr = s.teams.UpdateTeamMemberRole(txCtx, tx, in.TeamID, promoted.UserID, promoted.Role)
		if updErr != nil {
			return updErr
		}
		if _, demoteErr := s.teams.UpdateTeamMemberRole(txCtx, tx, in.TeamID, demoted.UserID, demoted.Role); demoteErr != nil {
			return demoteErr
		}
		if s.events != nil {
			if pubErr := s.events.PublishTx(txCtx, tx, events.Envelope{
				ID: uuid.NewV7(), Source: public.EventSource, Type: public.EventTeamOwnershipTransferredV1,
				TeamID: in.TeamID.UUID(), Subject: in.TeamID.String(), Time: evt.TransferredAt,
				Data: evt,
			}); pubErr != nil {
				return pubErr
			}
		}
		return s.security.RecordTeamAudit(txCtx, tx, in.TeamID, in.ActorID, shared.AuditTeamTransferOwnership, shared.AuditTargetUser, in.UserID.String(), nil)
	})
	return owner, err
}

func (s *Service) persistAddedMember(ctx context.Context, tx db.Tx, in public.TeamMember, evt public.TeamMemberAddedV1) (public.TeamMember, error) {
	member, err := s.teams.InsertTeamMember(ctx, tx, in)
	if err != nil || s.events == nil {
		return member, err
	}
	return member, s.events.PublishTx(ctx, tx, events.Envelope{
		ID: uuid.NewV7(), Source: public.EventSource, Type: public.EventTeamMemberAddedV1,
		TeamID: member.TeamID.UUID(), Subject: member.UserID.String(), Time: evt.JoinedAt,
		Data: evt,
	})
}

func (s *Service) checkTeamActor(in public.TeamActor) error {
	if in.TeamID.IsZero() || in.ActorID.IsZero() {
		return domain.Invalid("team_id and actor_id are required")
	}
	if s.tx == nil || s.teams == nil {
		return shared.NotConfigured("team database ports")
	}
	return nil
}

func (s *Service) withLockedTeam(ctx context.Context, in public.TeamActor, fn func(context.Context, db.Tx, public.Team) error) error {
	if err := s.checkTeamActor(in); err != nil {
		return err
	}
	return s.tx.WithinTeamTx(ctx, in.TeamID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		team, err := s.lockTeam(txCtx, tx, in.TeamID)
		if err != nil {
			return err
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

func (s *Service) lockTeam(ctx context.Context, tx db.Tx, teamID public.TeamID) (public.Team, error) {
	team, err := s.teams.GetTeamForUpdate(ctx, tx, teamID)
	if err != nil {
		return public.Team{}, err
	}
	if !domain.RehydrateTeam(team, nil).IsVisible() {
		return public.Team{}, domain.TeamNotFound()
	}
	return team, nil
}

func (s *Service) loadTeamAggregate(ctx context.Context, tx db.Reader, team public.Team) (*domain.Team, error) {
	members, err := s.teams.ListTeamMembers(ctx, tx, team.ID)
	if err != nil {
		return nil, err
	}
	return domain.RehydrateTeam(team, members), nil
}

func (s *Service) requireMemberPermissionOnAgg(ctx context.Context, agg *domain.Team, actor public.UserID, perm authctx.Permission) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, perm); err != nil {
		return err
	}
	member, ok := agg.Member(actor)
	if !ok || !slices.Contains(s.policy.RolePermissions(member.Role), perm) {
		return domain.TeamForbidden()
	}
	return nil
}

func (s *Service) requireOwnerPermission(ctx context.Context, tx db.Tx, in public.TeamActor, perm authctx.Permission) error {
	if err := s.policy.CheckMachinePermUpperBound(ctx, perm); err != nil {
		return err
	}
	member, err := s.teams.GetTeamMember(ctx, tx, in.TeamID, in.ActorID)
	if err != nil && !shared.HasCode(err, public.CodeMemberNotFound) {
		return err
	}
	if err != nil || !s.policy.IsOwnerRole(member.Role) || !slices.Contains(s.policy.RolePermissions(member.Role), perm) {
		return domain.TeamForbidden()
	}
	return nil
}

func (s *Service) lockTeamOwnerPair(ctx context.Context, tx db.WriteTx, a, b public.UserID) error {
	if a == b {
		return s.teams.LockTeamOwner(ctx, tx, a)
	}
	first, second := a, b
	if b.String() < a.String() {
		first, second = b, a
	}
	if err := s.teams.LockTeamOwner(ctx, tx, first); err != nil {
		return err
	}
	return s.teams.LockTeamOwner(ctx, tx, second)
}

func normalizeTeamStatusFilter(statuses []public.TeamStatus) ([]string, error) {
	if len(statuses) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(statuses))
	for _, st := range statuses {
		val := public.TeamStatus(strings.ToUpper(strings.TrimSpace(string(st))))
		switch val {
		case public.TeamActive, public.TeamSuspended, public.TeamPendingDeletion, public.TeamDeleted:
			if !slices.Contains(out, string(val)) {
				out = append(out, string(val))
			}
		default:
			return nil, domain.Invalid("invalid team status filter")
		}
	}
	return out, nil
}

func normalizeRoleFilter(roles []public.Role) ([]string, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		val := public.Role(strings.ToUpper(strings.TrimSpace(string(r))))
		if !val.Valid() {
			return nil, domain.Invalid("invalid role filter")
		}
		if !slices.Contains(out, string(val)) {
			out = append(out, string(val))
		}
	}
	return out, nil
}
