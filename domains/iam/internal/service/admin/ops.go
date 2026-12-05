package admin

import (
	"context"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type adminListFilter struct {
	statuses    []string
	trimmed     string
	queryLike   string
	createdFrom *time.Time
	createdTo   *time.Time
	cursorTs    *time.Time
	cursorID    *uuid.UUID
	limit       int32
}

type adminTimeUUIDListQuery[T any] struct {
	rawStatuses       []string
	normalizeStatuses func([]string) ([]string, error)
	rawQuery          string
	createdFrom       *time.Time
	createdTo         *time.Time
	cursor            string
	limit             int32
	action            string
	targetType        string
	reason            string
	queryFn           func(context.Context, adminListFilter) ([]T, error)
	cursorOf          func(T) (time.Time, uuid.UUID)
}

func (f adminListFilter) toUsersFilter() ports.ListUsersFilter {
	return ports.ListUsersFilter{
		Statuses:    f.statuses,
		QueryLike:   f.queryLike,
		QueryID:     parseOptionalUserUUID(f.trimmed),
		CreatedFrom: f.createdFrom,
		CreatedTo:   f.createdTo,
		CursorTs:    f.cursorTs,
		CursorID:    f.cursorID,
		Limit:       f.limit,
	}
}

func (f adminListFilter) toTeamsFilter() ports.ListTeamsFilter {
	return ports.ListTeamsFilter{
		Statuses:    f.statuses,
		QueryLike:   f.queryLike,
		QueryID:     parseOptionalTeamUUID(f.trimmed),
		CreatedFrom: f.createdFrom,
		CreatedTo:   f.createdTo,
		CursorTs:    f.cursorTs,
		CursorID:    f.cursorID,
		Limit:       f.limit,
	}
}

func (s *Service) fetchAdminUsers(ctx context.Context, f adminListFilter) ([]public.User, error) {
	return s.users.ListUsers(ctx, s.adminReader, f.toUsersFilter())
}

func (s *Service) fetchAdminTeams(ctx context.Context, f adminListFilter) ([]public.Team, error) {
	return s.teams.SearchTeamsAdmin(ctx, s.adminReader, f.toTeamsFilter())
}

func userCreatedCursor(u public.User) (time.Time, uuid.UUID) { return u.CreatedAt, u.ID.UUID() }
func teamUpdatedCursor(t public.Team) (time.Time, uuid.UUID) { return t.UpdatedAt, t.ID.UUID() }

// ListUsers returns a filtered, keyset-paginated page of customer users on the isolated staff plane.
func (s *Service) ListUsers(ctx context.Context, in ports.AdminListUsersInput) (ports.AdminListUsersResult, error) {
	if s.users == nil {
		return ports.AdminListUsersResult{}, shared.NotConfigured("user repository")
	}
	q := adminTimeUUIDListQuery[public.User]{
		rawStatuses: in.Statuses, normalizeStatuses: normalizeUserStatuses, rawQuery: in.Query,
		createdFrom: in.CreatedFrom, createdTo: in.CreatedTo, cursor: in.Cursor, limit: in.Limit,
		action: shared.AuditStaffUsersList, targetType: shared.AuditTargetUpperUser, reason: in.Reason,
		queryFn: s.fetchAdminUsers, cursorOf: userCreatedCursor,
	}
	items, next, err := runAuditedTimeUUIDList(ctx, s, q)
	return ports.AdminListUsersResult{Users: items, NextCursor: next}, err
}

// GetUser fetches a single customer user by mutually exclusive user_id or email.
func (s *Service) GetUser(ctx context.Context, in ports.AdminGetUserInput) (public.User, error) {
	if err := s.requireAdminRead(); err != nil {
		return public.User{}, err
	}
	if s.users == nil {
		return public.User{}, shared.NotConfigured("user repository")
	}
	hasID := in.UserID != nil && !in.UserID.IsZero()
	rawEmail := strings.TrimSpace(in.Email)
	if hasID == (rawEmail != "") {
		return public.User{}, domain.Invalid("exactly one of user_id or email is required")
	}
	var (
		email    string
		targetID string
	)
	if hasID {
		targetID = in.UserID.String()
	} else {
		var normErr error
		email, normErr = domain.NormalizeIdentityEmail(rawEmail)
		if normErr != nil {
			return public.User{}, normErr
		}
		targetID = domain.MaskEmail(email)
	}

	var user public.User
	err := shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserGet,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   targetID,
		Reason:     in.Reason,
	}, func(auditCtx context.Context) error {
		var getErr error
		if hasID {
			user, getErr = s.users.GetUserByID(auditCtx, s.adminReader, *in.UserID)
		} else {
			user, getErr = s.users.GetUserByNormalizedEmail(auditCtx, s.adminReader, email)
		}
		return getErr
	})
	return user, err
}

// ListTeams returns a filtered, keyset-paginated page of teams ordered by (updated_at DESC, id DESC).
func (s *Service) ListTeams(ctx context.Context, in ports.AdminListTeamsInput) (ports.AdminListTeamsResult, error) {
	if s.teams == nil {
		return ports.AdminListTeamsResult{}, shared.NotConfigured("team repository")
	}
	items, next, err := runAuditedTimeUUIDList(ctx, s, adminTimeUUIDListQuery[public.Team]{
		rawStatuses: in.Statuses, normalizeStatuses: normalizeTeamStatuses, rawQuery: in.Query,
		createdFrom: in.CreatedFrom, createdTo: in.CreatedTo, cursor: in.Cursor, limit: in.Limit,
		action: shared.AuditStaffTeamsList, targetType: shared.AuditTargetUpperTeam, reason: in.Reason,
		queryFn: s.fetchAdminTeams, cursorOf: teamUpdatedCursor,
	})
	return ports.AdminListTeamsResult{Teams: items, NextCursor: next}, err
}

// GetTeam inspects a team and its membership list on the isolated staff plane.
func (s *Service) GetTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, []public.TeamMember, error) {
	if err := s.requireAdminRead(); err != nil {
		return public.Team{}, nil, err
	}
	if s.teams == nil || s.teamMembers == nil {
		return public.Team{}, nil, shared.NotConfigured("team repository")
	}
	if teamID.IsZero() {
		return public.Team{}, nil, domain.Invalid("team_id is required")
	}
	var (
		team    public.Team
		members []public.TeamMember
	)
	err := shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:       shared.AuditStaffTeamGet,
		TargetType:   shared.AuditTargetUpperTeam,
		TargetID:     teamID.String(),
		TargetTeamID: new(teamID.UUID()),
		Reason:       reason,
	}, func(auditCtx context.Context) error {
		var getErr error
		team, getErr = s.teams.GetTeamByIDGlobal(auditCtx, s.adminReader, teamID)
		if getErr != nil {
			return getErr
		}
		members, getErr = s.teamMembers.ListTeamMembersGlobal(auditCtx, s.adminReader, teamID)
		return getErr
	})
	return team, members, err
}

// SuspendTeam transitions an active team to SUSPENDED using AdminWriter (role_admin_rw — P0-10).
func (s *Service) SuspendTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, error) {
	return s.transitionTeamStatus(ctx, teamID, reason, true)
}

// UnsuspendTeam transitions a suspended team back to ACTIVE using AdminWriter (role_admin_rw — P0-10).
func (s *Service) UnsuspendTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, error) {
	return s.transitionTeamStatus(ctx, teamID, reason, false)
}

func (s *Service) transitionTeamStatus(ctx context.Context, teamID public.TeamID, reason string, suspend bool) (public.Team, error) {
	if s.teams == nil {
		return public.Team{}, shared.NotConfigured("team repository")
	}
	if teamID.IsZero() {
		return public.Team{}, domain.Invalid("team_id is required")
	}
	action := shared.AuditStaffTeamUnsuspend
	if suspend {
		action = shared.AuditStaffTeamSuspend
	}
	ac, _ := authctx.FromContext(ctx)
	var updated public.Team
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:       action,
		TargetType:   shared.AuditTargetUpperTeam,
		TargetID:     teamID.String(),
		TargetTeamID: new(teamID.UUID()),
		Reason:       reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		if err := db.WithTeamScope(txCtx, tx, teamID.UUID(), func(teamCtx context.Context, teamTx db.Tx) error {
			team, err := s.teams.GetTeamForUpdate(teamCtx, teamTx, teamID)
			if err != nil {
				return err
			}
			agg := domain.RehydrateTeam(team, nil)
			if suspend {
				if transErr := agg.Suspend(now); transErr != nil {
					return transErr
				}
			} else {
				if transErr := agg.Unsuspend(now); transErr != nil {
					return transErr
				}
			}
			updated, err = s.teams.UpdateTeamStatus(teamCtx, teamTx, teamID, agg.Record.Status, agg.Record.DeleteAfter, now)
			return err
		}); err != nil {
			return err
		}
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:            uuid.NewV7(),
			OccurredAt:    now,
			ActorType:     shared.SecurityActorStaff,
			ActorID:       optionalActorUUID(ac.ActorID),
			ContextTeamID: new(teamID.UUID()),
			Action:        action,
			TargetType:    shared.AuditTargetTeam,
			TargetID:      teamID.String(),
			Outcome:       shared.SecurityOutcomeSuccess,
			Reason:        strings.TrimSpace(reason),
		})
	})
	return updated, err
}

// SuspendUser suspends an active customer account and revokes all active browser sessions on AdminWriter (P0-10).
func (s *Service) SuspendUser(ctx context.Context, userID public.UserID, reason string) (public.User, int32, error) {
	if s.users == nil || s.sessionRepo == nil {
		return public.User{}, 0, shared.NotConfigured("user and session repositories")
	}
	if userID.IsZero() {
		return public.User{}, 0, domain.Invalid("user_id is required")
	}
	ac, _ := authctx.FromContext(ctx)
	var (
		updated public.User
		revoked int32
	)
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserSuspend,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   userID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		user, err := s.users.LockCustomer(txCtx, tx, userID)
		if err != nil {
			return err
		}
		agg := domain.RehydrateUser(user, domain.EnrolledFactors{})
		if suspErr := agg.Suspend(now); suspErr != nil {
			return suspErr
		}
		updated, err = s.users.UpdateUserStatus(txCtx, tx, userID, agg.Record.Status, now)
		if err != nil {
			return err
		}
		digests, err := s.sessionRepo.RevokeOtherSessions(txCtx, tx, userID, uuid.Nil(), now)
		if err != nil {
			return err
		}
		revoked = clampCountInt32(len(digests))
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    optionalActorUUID(ac.ActorID),
			Action:     shared.AuditStaffUserSuspend,
			TargetType: shared.AuditTargetUser,
			TargetID:   userID.String(),
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     strings.TrimSpace(reason),
		})
	})
	return updated, revoked, err
}

// UnsuspendUser restores a suspended customer account back to ACTIVE on AdminWriter (P0-10).
func (s *Service) UnsuspendUser(ctx context.Context, userID public.UserID, reason string) (public.User, error) {
	if s.users == nil {
		return public.User{}, shared.NotConfigured("user repository")
	}
	if userID.IsZero() {
		return public.User{}, domain.Invalid("user_id is required")
	}
	ac, _ := authctx.FromContext(ctx)
	var updated public.User
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserUnsuspend,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   userID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		user, err := s.users.LockCustomer(txCtx, tx, userID)
		if err != nil {
			return err
		}
		agg := domain.RehydrateUser(user, domain.EnrolledFactors{})
		if unsuspErr := agg.Unsuspend(now); unsuspErr != nil {
			return unsuspErr
		}
		updated, err = s.users.UpdateUserStatus(txCtx, tx, userID, agg.Record.Status, now)
		if err != nil {
			return err
		}
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    optionalActorUUID(ac.ActorID),
			Action:     shared.AuditStaffUserUnsuspend,
			TargetType: shared.AuditTargetUser,
			TargetID:   userID.String(),
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     strings.TrimSpace(reason),
		})
	})
	return updated, err
}

// RevokeUserSessions revokes every live browser session for userID on AdminWriter (P0-10).
func (s *Service) RevokeUserSessions(ctx context.Context, userID public.UserID, reason string) (int32, error) {
	if s.users == nil || s.sessionRepo == nil {
		return 0, shared.NotConfigured("user and session repositories")
	}
	if userID.IsZero() {
		return 0, domain.Invalid("user_id is required")
	}
	ac, _ := authctx.FromContext(ctx)
	var revoked int32
	err := s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUserRevokeSessions,
		TargetType: shared.AuditTargetUpperUser,
		TargetID:   userID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		now := s.clock.Now()
		if _, err := s.users.LockCustomer(txCtx, tx, userID); err != nil {
			return err
		}
		digests, err := s.sessionRepo.RevokeOtherSessions(txCtx, tx, userID, uuid.Nil(), now)
		if err != nil {
			return err
		}
		revoked = clampCountInt32(len(digests))
		return s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
			ID:         uuid.NewV7(),
			OccurredAt: now,
			ActorType:  shared.SecurityActorStaff,
			ActorID:    optionalActorUUID(ac.ActorID),
			Action:     shared.AuditStaffUserRevokeSessions,
			TargetType: shared.AuditTargetUser,
			TargetID:   userID.String(),
			Outcome:    shared.SecurityOutcomeSuccess,
			Reason:     strings.TrimSpace(reason),
		})
	})
	return revoked, err
}

// ListWaitlistEntries returns a filtered, keyset-paginated page of waitlist entries ordered by (created_at DESC, id DESC).
func (s *Service) ListWaitlistEntries(ctx context.Context, in public.ListWaitlistInput) (public.ListWaitlistResult, error) {
	if err := s.requireAdminRead(); err != nil {
		return public.ListWaitlistResult{}, err
	}
	if s.waitlist == nil {
		return public.ListWaitlistResult{}, shared.NotConfigured("waitlist repository")
	}
	if in.Offset != 0 {
		return public.ListWaitlistResult{}, domain.Invalid("offset pagination is not supported; use page_token")
	}
	limit, err := pagination.ValidateLimit(in.Limit, defaultAdminListLimit, maxAdminListLimit)
	if err != nil {
		return public.ListWaitlistResult{}, err
	}
	statuses, err := normalizeWaitlistStatuses(in.Statuses, in.Status)
	if err != nil {
		return public.ListWaitlistResult{}, err
	}
	if rangeErr := pagination.ValidateTimeRange(in.CreatedFrom, in.CreatedTo); rangeErr != nil {
		return public.ListWaitlistResult{}, rangeErr
	}
	cursorTs, cursorID, err := decodeCursor(in.PageToken)
	if err != nil {
		return public.ListWaitlistResult{}, err
	}
	filter := ports.ListWaitlistFilter{
		Statuses:    statuses,
		QueryLike:   pagination.EscapeLike(in.Query),
		CreatedFrom: in.CreatedFrom,
		CreatedTo:   in.CreatedTo,
		CursorTs:    cursorTs,
		CursorID:    cursorID,
		Limit:       limit + 1,
	}

	var rows []public.WaitlistEntry
	err = shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     shared.AuditStaffWaitlistList,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   shared.AuditTargetWildcard,
		Reason:     in.Reason,
		Metadata:   map[string]any{shared.AuditMetaLimit: limit},
	}, func(auditCtx context.Context) error {
		var listErr error
		rows, listErr = s.waitlist.ListWaitlistEntries(auditCtx, s.adminReader, filter)
		return listErr
	})
	if err != nil {
		return public.ListWaitlistResult{}, err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = pagination.EncodeTimeUUID(last.CreatedAt, last.ID)
	}
	return public.ListWaitlistResult{Items: items, NextPageToken: nextCursor}, nil
}

// DecideWaitlistEntry records an audited staff approval or rejection on AdminWriter (P0-10, P1-13)
// and emits a zero-PII WaitlistApprovedV1 event on approval (P1-09).
func (s *Service) DecideWaitlistEntry(ctx context.Context, in public.DecideWaitlistInput) (public.WaitlistEntry, error) {
	if s.waitlist == nil {
		return public.WaitlistEntry{}, shared.NotConfigured("waitlist repository")
	}
	if in.EntryID == uuid.Nil() || in.StaffID == uuid.Nil() {
		return public.WaitlistEntry{}, domain.Invalid("entry_id and staff_id are required")
	}
	reason, err := authctx.RequireAuditReason(in.Reason)
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	if in.Approved && s.globalEvents == nil {
		return public.WaitlistEntry{}, shared.NotConfigured("waitlist event publisher")
	}
	action := shared.AuditStaffWaitlistReject
	if in.Approved {
		action = shared.AuditStaffWaitlistApprove
	}
	var entry public.WaitlistEntry
	err = s.withinAuditedAdminWrite(ctx, authctx.AdminAuditInput{
		Action:     action,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   in.EntryID.String(),
		Reason:     reason,
	}, func(txCtx context.Context, tx db.GlobalTx) error {
		var decErr error
		entry, decErr = s.decideWaitlistEntryTx(txCtx, tx, in, reason, action)
		return decErr
	})
	return entry, err
}

// ListAuthSecurityEvents returns a filtered, keyset-paginated page of immutable auth security events.
func (s *Service) ListAuthSecurityEvents(ctx context.Context, in ports.AdminListAuthSecurityEventsInput) (ports.AdminListAuthSecurityEventsResult, error) {
	if err := s.requireAdminRead(); err != nil {
		return ports.AdminListAuthSecurityEventsResult{}, err
	}
	if s.securityEvents == nil {
		return ports.AdminListAuthSecurityEventsResult{}, shared.NotConfigured("security event repository")
	}
	filter, limit, err := buildAuthSecurityEventsFilter(in)
	if err != nil {
		return ports.AdminListAuthSecurityEventsResult{}, err
	}

	var rows []ports.AuthSecurityEvent
	err = shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     shared.AuditStaffSecurityEventsList,
		TargetType: shared.AuditTargetUpperSecEvents,
		TargetID:   shared.AuditTargetWildcard,
		Reason:     in.Reason,
		Metadata:   map[string]any{shared.AuditMetaLimit: limit},
	}, func(auditCtx context.Context) error {
		var listErr error
		rows, listErr = s.securityEvents.ListAuthSecurityEvents(auditCtx, s.adminReader, filter)
		return listErr
	})
	if err != nil {
		return ports.AdminListAuthSecurityEventsResult{}, err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = pagination.EncodeTimeUUID(last.OccurredAt, last.ID)
	}
	return ports.AdminListAuthSecurityEventsResult{Events: items, NextCursor: nextCursor}, nil
}

// ListStaffUsers returns a filtered, keyset-paginated page of workforce staff accounts.
func (s *Service) ListStaffUsers(ctx context.Context, in ports.AdminListStaffUsersInput) (ports.AdminListStaffUsersResult, error) {
	if err := s.requireAdminRead(); err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	if s.staff == nil {
		return ports.AdminListStaffUsersResult{}, shared.NotConfigured("staff repository")
	}
	limit, err := pagination.ValidateLimit(in.Limit, defaultAdminListLimit, maxAdminListLimit)
	if err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	statuses, err := normalizeStaffStatuses(in.Statuses)
	if err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	roles, err := s.normalizeStaffRoles(in.Roles)
	if err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	cursorTs, cursorID, err := decodeCursor(in.Cursor)
	if err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	trimmed := strings.TrimSpace(in.Query)
	filter := ports.ListStaffUsersFilter{
		Statuses:  statuses,
		Roles:     roles,
		QueryLike: pagination.EscapeLike(trimmed),
		QueryID:   parseOptionalStaffUUID(trimmed),
		CursorTs:  cursorTs,
		CursorID:  cursorID,
		Limit:     limit + 1,
	}

	var rows []public.StaffUser
	err = shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     shared.AuditStaffUsersDirectoryList,
		TargetType: shared.AuditTargetUpperStaffUser,
		TargetID:   shared.AuditTargetWildcard,
		Reason:     in.Reason,
		Metadata:   map[string]any{shared.AuditMetaLimit: limit},
	}, func(auditCtx context.Context) error {
		var listErr error
		rows, listErr = s.staff.ListStaffUsers(auditCtx, s.adminReader, filter)
		return listErr
	})
	if err != nil {
		return ports.AdminListStaffUsersResult{}, err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = pagination.EncodeTimeUUID(last.CreatedAt, last.ID)
	}
	return ports.AdminListStaffUsersResult{StaffUsers: items, NextCursor: nextCursor}, nil
}

func buildAuthSecurityEventsFilter(in ports.AdminListAuthSecurityEventsInput) (ports.ListAuthSecurityEventsFilter, int32, error) {
	limit, err := pagination.ValidateLimit(in.Limit, defaultAdminListLimit, maxAdminListLimit)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, 0, err
	}
	if rangeErr := pagination.ValidateTimeRange(in.OccurredFrom, in.OccurredTo); rangeErr != nil {
		return ports.ListAuthSecurityEventsFilter{}, 0, rangeErr
	}
	actorType, err := normalizeActorType(in.ActorType)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, 0, err
	}
	outcomes, err := normalizeOutcomes(in.Outcomes)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, 0, err
	}
	cursorTs, cursorID, err := decodeCursor(in.Cursor)
	if err != nil {
		return ports.ListAuthSecurityEventsFilter{}, 0, err
	}
	return ports.ListAuthSecurityEventsFilter{
		ActorType:     actorType,
		ActorID:       in.ActorID,
		ContextTeamID: in.ContextTeamID,
		Actions:       normalizeNonEmptyTrimmed(in.Actions),
		Outcomes:      outcomes,
		TargetType:    strings.TrimSpace(in.TargetType),
		TargetID:      strings.TrimSpace(in.TargetID),
		OccurredFrom:  in.OccurredFrom,
		OccurredTo:    in.OccurredTo,
		CursorTs:      cursorTs,
		CursorID:      cursorID,
		Limit:         limit + 1,
	}, limit, nil
}

func decodeCursor(token string) (*time.Time, *uuid.UUID, error) {
	if strings.TrimSpace(token) == "" {
		return nil, nil, nil
	}
	return pagination.DecodeTimeUUID(token)
}

func normalizeUserStatuses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		v := strings.ToUpper(strings.TrimSpace(s))
		if v == "DELETED" {
			v = string(public.UserDeletedTombstone)
		}
		switch public.UserStatus(v) {
		case public.UserActive, public.UserSuspended, public.UserDeletedTombstone:
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		default:
			return nil, domain.Invalid("invalid user status filter")
		}
	}
	return out, nil
}

func normalizeTeamStatuses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		v := strings.ToUpper(strings.TrimSpace(s))
		switch public.TeamStatus(v) {
		case public.TeamActive, public.TeamSuspended, public.TeamPendingDeletion, public.TeamDeleted:
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		default:
			return nil, domain.Invalid("invalid team status filter")
		}
	}
	return out, nil
}

func normalizeWaitlistStatuses(list []public.WaitlistStatus, single public.WaitlistStatus) ([]string, error) {
	combined := make([]public.WaitlistStatus, 0, len(list)+1)
	combined = append(combined, list...)
	if strings.TrimSpace(string(single)) != "" {
		combined = append(combined, single)
	}
	if len(combined) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(combined))
	for _, s := range combined {
		v := strings.ToUpper(strings.TrimSpace(string(s)))
		switch public.WaitlistStatus(v) {
		case public.WaitlistWaiting, public.WaitlistApproved, public.WaitlistConverted, public.WaitlistRejected:
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		default:
			return nil, domain.Invalid("invalid waitlist status filter")
		}
	}
	return out, nil
}

func normalizeStaffStatuses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		v := strings.ToUpper(strings.TrimSpace(s))
		if v != public.StaffStatusActive && v != public.StaffStatusDisabled {
			return nil, domain.Invalid("invalid staff status filter")
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (s *Service) normalizeStaffRoles(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		v := strings.ToUpper(strings.TrimSpace(r))
		if !s.policy.ValidStaffRole(v) {
			return nil, domain.Invalid("invalid staff role filter")
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

func normalizeActorType(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", shared.SecurityActorCustomer, shared.SecurityActorStaff, shared.SecurityActorAnonymous:
		return v, nil
	default:
		return "", domain.Invalid("invalid actor_type filter")
	}
}

func normalizeOutcomes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, o := range raw {
		v := strings.ToLower(strings.TrimSpace(o))
		if v != shared.SecurityOutcomeSuccess && v != shared.SecurityOutcomeFailure {
			return nil, domain.Invalid("invalid outcome filter")
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

func normalizeNonEmptyTrimmed(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if trimmed := strings.TrimSpace(item); trimmed != "" && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseOptionalUserUUID(raw string) *uuid.UUID {
	if raw == "" {
		return nil
	}
	if id, err := public.ParseUserUUID(raw); err == nil && id != uuid.Nil() {
		return &id
	}
	return nil
}

func parseOptionalTeamUUID(raw string) *uuid.UUID {
	if raw == "" {
		return nil
	}
	if id, err := public.ParseTeamUUID(raw); err == nil && id != uuid.Nil() {
		return &id
	}
	return nil
}

func parseOptionalStaffUUID(raw string) *uuid.UUID {
	if raw == "" {
		return nil
	}
	if id, err := public.ParseStaffUUID(raw); err == nil && id != uuid.Nil() {
		return &id
	}
	return nil
}

func optionalActorUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil() {
		return nil
	}
	return &id
}

func clampCountInt32(n int) int32 {
	const maxCount = 1<<31 - 1
	if n <= 0 {
		return 0
	}
	if n > maxCount {
		return maxCount
	}
	// #nosec G115 -- n is bounded to [1, math.MaxInt32].
	return int32(n)
}

func (s *Service) decideWaitlistEntryTx(
	txCtx context.Context,
	tx db.GlobalTx,
	in public.DecideWaitlistInput,
	reason, action string,
) (public.WaitlistEntry, error) {
	now := s.clock.Now()
	var cooldown *time.Time
	if !in.Approved {
		cooldown = new(now.Add(s.settings.WaitlistCooldownOrDefault()))
	}
	entry, err := s.waitlist.DecideWaitlistEntry(txCtx, tx, ports.WaitlistDecision{
		EntryID:       in.EntryID,
		StaffID:       in.StaffID,
		Approved:      in.Approved,
		Reason:        reason,
		CooldownUntil: cooldown,
		At:            now,
	})
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	if in.Approved {
		if pubErr := s.globalEvents.PublishGlobalTx(txCtx, tx, events.Envelope{
			ID:      uuid.NewV7(),
			Source:  public.EventSource,
			Type:    public.EventWaitlistApprovedV1,
			Subject: entry.ID.String(),
			Time:    now,
			Data: public.WaitlistApprovedV1{
				EntryID:    entry.ID,
				Locale:     s.locale.Normalize(entry.Locale),
				ActionPath: s.settings.LoginPathOrDefault(),
				ApprovedAt: now,
			},
		}); pubErr != nil {
			return public.WaitlistEntry{}, pubErr
		}
	}
	if secErr := s.security.RecordEvent(txCtx, tx, ports.AuthSecurityEvent{
		ID:         uuid.NewV7(),
		OccurredAt: now,
		ActorType:  shared.SecurityActorStaff,
		ActorID:    new(in.StaffID),
		Action:     action,
		TargetType: shared.AuditTargetUpperWaitlistEntry,
		TargetID:   entry.ID.String(),
		Outcome:    shared.SecurityOutcomeSuccess,
		Reason:     reason,
	}); secErr != nil {
		return public.WaitlistEntry{}, secErr
	}
	return entry, nil
}

func runAuditedTimeUUIDList[T any](ctx context.Context, s *Service, q adminTimeUUIDListQuery[T]) ([]T, string, error) {
	if err := s.requireAdminRead(); err != nil {
		return nil, "", err
	}
	limit, err := pagination.ValidateLimit(q.limit, defaultAdminListLimit, maxAdminListLimit)
	if err != nil {
		return nil, "", err
	}
	statuses, err := q.normalizeStatuses(q.rawStatuses)
	if err != nil {
		return nil, "", err
	}
	if rangeErr := pagination.ValidateTimeRange(q.createdFrom, q.createdTo); rangeErr != nil {
		return nil, "", rangeErr
	}
	cursorTs, cursorID, err := decodeCursor(q.cursor)
	if err != nil {
		return nil, "", err
	}
	trimmed := strings.TrimSpace(q.rawQuery)
	filter := adminListFilter{
		statuses:    statuses,
		trimmed:     trimmed,
		queryLike:   pagination.EscapeLike(trimmed),
		createdFrom: q.createdFrom,
		createdTo:   q.createdTo,
		cursorTs:    cursorTs,
		cursorID:    cursorID,
		limit:       limit + 1,
	}
	var rows []T
	err = shared.RunAudited(ctx, s.auditor, authctx.AdminAuditInput{
		Action:     q.action,
		TargetType: q.targetType,
		TargetID:   shared.AuditTargetWildcard,
		Reason:     q.reason,
		Metadata:   map[string]any{shared.AuditMetaLimit: limit},
	}, func(auditCtx context.Context) error {
		var listErr error
		rows, listErr = q.queryFn(auditCtx, filter)
		return listErr
	})
	if err != nil {
		return nil, "", err
	}
	items, hasMore := pagination.TrimPage(rows, limit)
	var nextCursor string
	if hasMore && len(items) > 0 {
		ts, id := q.cursorOf(items[len(items)-1])
		nextCursor = pagination.EncodeTimeUUID(ts, id)
	}
	return items, nextCursor, nil
}
