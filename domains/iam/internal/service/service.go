package service

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/quota"
)

// FlagAllowTeamBootstrap controls whether new team self-registration is open.
const FlagAllowTeamBootstrap = "iam.allow_team_bootstrap"

// Options holds service-level configuration without introducing package cycles.
type Options struct {
	MaxFreeTeamsPerUser int
}

// Service orchestrates user onboarding, team queries, and membership updates.
type Service struct {
	opts        Options
	tx          db.TeamTransactor
	adminReader db.GlobalReader
	store       Store
	events      events.Publisher
	flags       flags.Evaluator
	quotaGuard  quota.Guard
}

// New constructs an IAM Service.
func New(
	opts Options,
	tx db.TeamTransactor,
	adminReader db.GlobalReader,
	store Store,
	pub events.Publisher,
	flagEval flags.Evaluator,
	quotaGuard quota.Guard,
) *Service {
	if opts.MaxFreeTeamsPerUser <= 0 {
		opts.MaxFreeTeamsPerUser = 1
	}
	if quotaGuard == nil {
		quotaGuard = quota.UnlimitedGuard()
	}
	return &Service{
		opts:        opts,
		tx:          tx,
		adminReader: adminReader,
		store:       store,
		events:      pub,
		flags:       flagEval,
		quotaGuard:  quotaGuard,
	}
}

// CreateUserAndTeam atomically provisions a User, their initial Team, an OWNER membership,
// and publishes iam.team.created.v1 inside a single FORCE RLS transaction.
func (s *Service) CreateUserAndTeam(ctx context.Context, in public.CreateUserAndTeamInput) (public.CreateUserAndTeamResult, error) {
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return public.CreateUserAndTeamResult{}, err
	}
	slug, err := normalizeSlug(in.TeamSlug)
	if err != nil {
		return public.CreateUserAndTeamResult{}, err
	}
	userName := strings.TrimSpace(in.UserDisplayName)
	teamName := strings.TrimSpace(in.TeamDisplayName)
	if userName == "" || teamName == "" {
		return public.CreateUserAndTeamResult{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_display_name and team_display_name are required")
	}

	userID := public.NewUserID()
	teamID := public.NewTeamID()

	if s.flags != nil && !s.flags.Bool(ctx, FlagAllowTeamBootstrap, teamID.UUID(), true) {
		return public.CreateUserAndTeamResult{}, apperr.New(apperr.KindPermissionDenied, public.CodeRegistrationDisabled, "team registration is temporarily disabled")
	}
	if err := s.quotaGuard.CheckAllowance(ctx, quota.AllowanceInput{
		SubjectID: userID.UUID(),
		Resource:  "team.create",
		Quantity:  1,
	}); err != nil {
		return public.CreateUserAndTeamResult{}, err
	}
	if s.tx == nil {
		return public.CreateUserAndTeamResult{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "database transactor is not configured")
	}

	now := time.Now().UTC()
	var res public.CreateUserAndTeamResult

	err = s.tx.WithinTeamTx(ctx, teamID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		createdUser, insertErr := s.store.InsertUser(txCtx, tx, public.User{
			ID:          userID,
			Email:       email,
			DisplayName: userName,
			CreatedAt:   now,
		})
		if insertErr != nil {
			return insertErr
		}

		createdTeam, insertErr := s.store.InsertTeam(txCtx, tx, public.Team{
			ID:          teamID,
			Slug:        slug,
			DisplayName: teamName,
			CreatedBy:   createdUser.ID,
			CreatedAt:   now,
		})
		if insertErr != nil {
			return insertErr
		}

		membership, insertErr := s.store.InsertTeamMember(txCtx, tx, public.TeamMember{
			TeamID:   createdTeam.ID,
			UserID:   createdUser.ID,
			Role:     public.RoleOwner,
			JoinedAt: now,
		})
		if insertErr != nil {
			return insertErr
		}

		if s.events != nil {
			if pubErr := s.events.PublishTx(txCtx, tx, events.Envelope{
				ID:      uuid.NewV7(),
				Source:  public.EventSource,
				Type:    public.EventTeamCreatedV1,
				TeamID:  createdTeam.ID.UUID(),
				Subject: createdTeam.ID.String(),
				Time:    now,
				Data: public.TeamCreatedV1{
					TeamID:      createdTeam.ID.UUID(),
					Slug:        createdTeam.Slug,
					DisplayName: createdTeam.DisplayName,
					OwnerUserID: createdUser.ID.UUID(),
					CreatedAt:   createdTeam.CreatedAt,
				},
			}); pubErr != nil {
				return pubErr
			}
		}

		res = public.CreateUserAndTeamResult{
			User:       createdUser,
			Team:       createdTeam,
			Membership: membership,
		}
		return nil
	})
	if err != nil {
		return public.CreateUserAndTeamResult{}, err
	}
	return res, nil
}

// GetCurrentTeam retrieves the active Team inside a FORCE RLS read-only transaction.
func (s *Service) GetCurrentTeam(ctx context.Context, teamID public.TeamID) (public.Team, error) {
	if teamID.IsZero() {
		return public.Team{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id is required")
	}
	if s.tx == nil {
		return public.Team{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "database transactor is not configured")
	}

	var out public.Team
	err := s.tx.WithinTeamRead(ctx, teamID.UUID(), func(txCtx context.Context, r db.ReadTx) error {
		team, readErr := s.store.GetTeamByID(txCtx, r, teamID)
		if readErr != nil {
			return readErr
		}
		out = team
		return nil
	})
	if err != nil {
		return public.Team{}, err
	}
	return out, nil
}

// AddMember adds a User to a Team and atomically publishes iam.team.member.added.v1.
func (s *Service) AddMember(ctx context.Context, in public.AddMemberInput) (public.TeamMember, error) {
	if in.TeamID.IsZero() || in.UserID.IsZero() {
		return public.TeamMember{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id and user_id are required")
	}
	if !in.Role.Valid() {
		return public.TeamMember{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "role must be OWNER, ADMIN, or MEMBER")
	}
	if s.tx == nil {
		return public.TeamMember{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "database transactor is not configured")
	}

	now := time.Now().UTC()
	var added public.TeamMember

	err := s.tx.WithinTeamTx(ctx, in.TeamID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		member, insertErr := s.store.InsertTeamMember(txCtx, tx, public.TeamMember{
			TeamID:   in.TeamID,
			UserID:   in.UserID,
			Role:     in.Role,
			JoinedAt: now,
		})
		if insertErr != nil {
			return insertErr
		}

		if s.events != nil {
			if pubErr := s.events.PublishTx(txCtx, tx, events.Envelope{
				ID:      uuid.NewV7(),
				Source:  public.EventSource,
				Type:    public.EventTeamMemberAddedV1,
				TeamID:  in.TeamID.UUID(),
				Subject: in.UserID.String(),
				Time:    now,
				Data: public.TeamMemberAddedV1{
					TeamID:   member.TeamID.UUID(),
					UserID:   member.UserID.UUID(),
					Role:     member.Role,
					JoinedAt: member.JoinedAt,
				},
			}); pubErr != nil {
				return pubErr
			}
		}

		added = member
		return nil
	})
	if err != nil {
		return public.TeamMember{}, err
	}
	return added, nil
}

// ListAdminUsers lists customer identities on the isolated staff read-only plane.
func (s *Service) ListAdminUsers(ctx context.Context, limit int32) ([]public.User, error) {
	if s.adminReader == nil {
		return nil, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "admin read-only database pool is not configured")
	}
	clamped := limit
	if clamped <= 0 {
		clamped = 50
	} else if clamped > 100 {
		clamped = 100
	}
	return s.store.ListUsers(ctx, s.adminReader, clamped)
}

// UpsertSeedTeam idempotently provisions a deterministic User, Team, and OWNER membership for devseed.
func (s *Service) UpsertSeedTeam(ctx context.Context, user public.User, team public.Team) (public.CreateUserAndTeamResult, error) {
	var res public.CreateUserAndTeamResult
	err := s.tx.WithinTeamTx(ctx, team.ID.UUID(), nil, func(txCtx context.Context, tx db.Tx) error {
		savedUser, upsertErr := s.store.UpsertUserByEmail(txCtx, tx, user)
		if upsertErr != nil {
			return upsertErr
		}
		team.CreatedBy = savedUser.ID
		savedTeam, upsertErr := s.store.UpsertTeam(txCtx, tx, team)
		if upsertErr != nil {
			return upsertErr
		}
		savedMember, upsertErr := s.store.UpsertTeamMember(txCtx, tx, public.TeamMember{
			TeamID:   savedTeam.ID,
			UserID:   savedUser.ID,
			Role:     public.RoleOwner,
			JoinedAt: team.CreatedAt,
		})
		if upsertErr != nil {
			return upsertErr
		}
		res = public.CreateUserAndTeamResult{
			User:       savedUser,
			Team:       savedTeam,
			Membership: savedMember,
		}
		return nil
	})
	if err != nil {
		return public.CreateUserAndTeamResult{}, err
	}
	return res, nil
}

func normalizeEmail(rawEmail string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSpace(rawEmail))
	at := strings.IndexByte(cleaned, '@')
	if at <= 0 || at == len(cleaned)-1 || strings.ContainsAny(cleaned, " \t\r\n") {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "valid email address is required")
	}
	return cleaned, nil
}

func normalizeSlug(rawSlug string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSpace(rawSlug))
	if len(cleaned) < 2 || len(cleaned) > 63 {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_slug must be 2 to 63 characters")
	}
	for i := range len(cleaned) {
		ch := cleaned[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		isHyphen := ch == '-' && i > 0 && i < len(cleaned)-1
		if !isLower && !isDigit && !isHyphen {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_slug may contain only lowercase letters, digits, and interior hyphens")
		}
	}
	return cleaned, nil
}
