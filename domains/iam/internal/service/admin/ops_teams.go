package admin

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// ListTeams returns a filtered, keyset-paginated page of teams ordered by (updated_at DESC, id DESC).
func (s *Service) ListTeams(ctx context.Context, in ports.AdminListTeamsInput) (ports.AdminListTeamsResult, error) {
	if s.teams == nil {
		return ports.AdminListTeamsResult{}, shared.NotConfigured("team repository")
	}
	items, next, err := runAdminSearchList(ctx, s, adminSearchListSpec[public.Team]{
		rawStatuses:       in.Statuses,
		normalizeStatuses: normalizeTeamStatuses,
		rawQuery:          in.Query,
		parseQueryID:      public.ParseTeamUUID,
		createdFrom:       in.CreatedFrom,
		createdTo:         in.CreatedTo,
		cursor:            in.Cursor,
		limit:             in.Limit,
		targetType:        shared.AuditTargetUpperTeam,
		fetch:             s.fetchAdminTeams,
		cursorOf:          teamUpdatedCursor,
	})
	return ports.AdminListTeamsResult{Teams: items, NextCursor: next}, err
}

// GetTeam inspects a team on the isolated staff plane.
func (s *Service) GetTeam(ctx context.Context, teamID public.TeamID) (public.Team, error) {
	if _, err := authctx.RequireStaff(ctx); err != nil {
		return public.Team{}, err
	}
	if err := s.requireAdminRead(); err != nil {
		return public.Team{}, err
	}
	if s.teams == nil {
		return public.Team{}, shared.NotConfigured("team repository")
	}
	if teamID.IsZero() {
		return public.Team{}, domain.FieldError("team_id", apperr.ViolationRequired, "team_id is required")
	}
	telemetry.RecordAdminReadTarget(ctx, shared.AuditTargetUpperTeam, teamID.String(), teamID.UUID().String())
	return s.teams.GetTeamByIDGlobal(ctx, s.adminReader, teamID)
}

// ListTeamMembers returns a filtered, keyset-paginated page of members for a team on the isolated staff plane.
func (s *Service) ListTeamMembers(ctx context.Context, in ports.AdminListTeamMembersInput) (ports.AdminListTeamMembersResult, error) {
	if s.teams == nil || s.teamMembers == nil {
		return ports.AdminListTeamMembersResult{}, shared.NotConfigured("team repository")
	}
	if in.TeamID.IsZero() {
		return ports.AdminListTeamMembersResult{}, domain.FieldError("team_id", apperr.ViolationRequired, "team_id is required")
	}
	items, next, err := runAdminTimeUUIDList(ctx, s, adminTimeUUIDListSpec[public.TeamMember, ports.ListTeamMembersFilter]{
		limit:        in.Limit,
		cursor:       in.PageToken,
		targetType:   shared.AuditTargetUpperTeam,
		targetID:     in.TeamID.String(),
		targetTeamID: in.TeamID.UUID().String(),
		buildFilter: func(page adminPageParams) (ports.ListTeamMembersFilter, error) {
			roles, err := normalizeFilterList(in.Roles, func(r public.Role) (string, error) {
				v := public.Role(strings.ToUpper(strings.TrimSpace(string(r))))
				if !v.Valid() {
					return "", domain.FieldError("roles", apperr.ViolationInvalidEnum, "invalid role filter")
				}
				return string(v), nil
			})
			if err != nil {
				return ports.ListTeamMembersFilter{}, err
			}
			return ports.ListTeamMembersFilter{
				TeamID:       in.TeamID,
				Roles:        roles,
				QueryLike:    pagination.EscapeLike(strings.TrimSpace(in.Query)),
				CursorTs:     page.cursorTs,
				CursorUserID: page.cursorID,
				Limit:        page.limit,
			}, nil
		},
		fetch: func(readCtx context.Context, filter ports.ListTeamMembersFilter) ([]public.TeamMember, error) {
			if _, getErr := s.teams.GetTeamByIDGlobal(readCtx, s.adminReader, in.TeamID); getErr != nil {
				return nil, getErr
			}
			return s.teamMembers.ListTeamMembersPaginatedGlobal(readCtx, s.adminReader, filter)
		},
		cursorOf: teamMemberJoinedCursor,
	})
	return ports.AdminListTeamMembersResult{Items: items, NextPageToken: next}, err
}

// SuspendTeam transitions an active team to SUSPENDED using AdminWriter (role_admin_rw).
func (s *Service) SuspendTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, error) {
	return s.transitionTeamStatus(ctx, teamID, reason, true)
}

// UnsuspendTeam transitions a suspended team back to ACTIVE using AdminWriter (role_admin_rw).
func (s *Service) UnsuspendTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, error) {
	return s.transitionTeamStatus(ctx, teamID, reason, false)
}

func (s *Service) transitionTeamStatus(ctx context.Context, teamID public.TeamID, reason string, suspend bool) (public.Team, error) {
	if s.teams == nil {
		return public.Team{}, shared.NotConfigured("team repository")
	}
	if teamID.IsZero() {
		return public.Team{}, domain.FieldError("team_id", apperr.ViolationRequired, "team_id is required")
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

func (s *Service) fetchAdminTeams(ctx context.Context, f adminSearchFilter) ([]public.Team, error) {
	return s.teams.SearchTeamsAdmin(ctx, s.adminReader, ports.ListTeamsFilter{
		Statuses:    f.statuses,
		QueryLike:   f.queryLike,
		QueryID:     f.queryID,
		CreatedFrom: f.createdFrom,
		CreatedTo:   f.createdTo,
		CursorTs:    f.cursorTs,
		CursorID:    f.cursorID,
		Limit:       f.limit,
	})
}

func normalizeTeamStatuses(raw []string) ([]string, error) {
	return normalizeFilterList(raw, func(s string) (string, error) {
		v := strings.ToUpper(strings.TrimSpace(s))
		switch public.TeamStatus(v) {
		case public.TeamActive, public.TeamSuspended, public.TeamPendingDeletion, public.TeamDeleted:
			return v, nil
		default:
			return "", domain.FieldError("statuses", apperr.ViolationInvalidEnum, "invalid team status filter")
		}
	})
}

func teamUpdatedCursor(t public.Team) (time.Time, uuid.UUID) {
	return t.UpdatedAt, t.ID.UUID()
}

func teamMemberJoinedCursor(m public.TeamMember) (time.Time, uuid.UUID) {
	return m.JoinedAt, m.UserID.UUID()
}
