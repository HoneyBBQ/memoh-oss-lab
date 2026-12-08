// Package admin implements isolated staff-plane administration use cases and cross-domain directory lookups.
package admin

import (
	"context"
	"strings"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

const (
	defaultAdminListLimit = pagination.DefaultLimit
	maxAdminListLimit     = pagination.MaxLimit
)

// Deps bundles the dependencies required by the admin service.
type Deps struct {
	AdminReader    db.GlobalReader
	AdminWriter    db.Transactor
	SystemReader   db.SystemReadRunner
	GlobalTx       db.GlobalTransactor
	Users          ports.UserCoreRepository
	SecurityEvents ports.SecurityEventRepository
	Teams          ports.TeamCoreRepository
	TeamMembers    ports.TeamMemberRepository
	Waitlist       ports.WaitlistRepository
	SessionRepo    ports.SessionRepository
	Staff          ports.StaffRepository
	SettingsRepo   ports.SettingsRepository
	Admission      *shared.AdmissionResolver
	GlobalEvents   events.GlobalPublisher
	Auditor        authctx.AdminAuditor
	Security       *shared.SecurityRecorder
	Policy         *shared.Policy
	Metrics        *metrics.Recorder
	Locale         *i18n.Matcher
	Clock          shared.Clock
	Settings       shared.CustomerSettings
}

// Service implements staff-plane administration operations (using role_admin_ro for reads
// and role_admin_rw for writes) and peer-domain DirectoryReader queries.
type Service struct {
	adminReader    db.GlobalReader
	adminWriter    db.Transactor
	crossRead      db.CrossTenantReader
	globalTx       db.GlobalTransactor
	users          ports.UserCoreRepository
	securityEvents ports.SecurityEventRepository
	teams          ports.TeamCoreRepository
	teamMembers    ports.TeamMemberRepository
	waitlist       ports.WaitlistRepository
	sessionRepo    ports.SessionRepository
	staff          ports.StaffRepository
	settingsRepo   ports.SettingsRepository
	admission      *shared.AdmissionResolver
	globalEvents   events.GlobalPublisher
	auditor        authctx.AdminAuditor
	security       *shared.SecurityRecorder
	policy         *shared.Policy
	metrics        *metrics.Recorder
	locale         *i18n.Matcher
	clock          shared.Clock
	settings       shared.CustomerSettings
}

// New constructs an admin Service.
func New(d Deps) *Service {
	loc := d.Locale
	if loc == nil {
		loc = i18n.DefaultMatcher()
	}
	return &Service{
		adminReader:    d.AdminReader,
		adminWriter:    d.AdminWriter,
		crossRead:      shared.NewCrossTenantReader(d.SystemReader, d.AdminReader),
		globalTx:       d.GlobalTx,
		users:          d.Users,
		securityEvents: d.SecurityEvents,
		teams:          d.Teams,
		teamMembers:    d.TeamMembers,
		waitlist:       d.Waitlist,
		sessionRepo:    d.SessionRepo,
		staff:          d.Staff,
		settingsRepo:   d.SettingsRepo,
		admission:      d.Admission,
		globalEvents:   d.GlobalEvents,
		auditor:        d.Auditor,
		security:       d.Security,
		policy:         d.Policy,
		metrics:        d.Metrics,
		locale:         loc,
		clock:          d.Clock,
		settings:       d.Settings,
	}
}

// GetUserByIDGlobal implements public.DirectoryReader.
func (s *Service) GetUserByIDGlobal(ctx context.Context, userID public.UserID) (public.User, error) {
	if userID.IsZero() {
		return public.User{}, domain.FieldError("user_id", apperr.ViolationRequired, "user_id is required")
	}
	if s.users == nil {
		return public.User{}, shared.NotConfigured("user repository")
	}
	var out public.User
	err := s.withinUserDirectoryRead(ctx, func(rCtx context.Context, r db.GlobalReader) error {
		var getErr error
		out, getErr = s.users.GetUserByID(rCtx, r, userID)
		return getErr
	})
	return out, err
}

// ListUsersByIDsGlobal implements public.DirectoryReader.
func (s *Service) ListUsersByIDsGlobal(ctx context.Context, userIDs []public.UserID) (map[public.UserID]public.User, error) {
	if s.users == nil {
		return nil, shared.NotConfigured("user repository")
	}
	return listDirectoryByIDs(ctx, s.withinUserDirectoryRead, userIDs, public.UserID.IsZero, s.users.ListUsersByIDs, func(u public.User) public.UserID { return u.ID })
}

// GetStaffUserByIDGlobal implements public.DirectoryReader.
func (s *Service) GetStaffUserByIDGlobal(ctx context.Context, staffID uuid.UUID) (public.StaffUser, error) {
	if staffID == uuid.Nil() {
		return public.StaffUser{}, domain.FieldError("staff_user_id", apperr.ViolationRequired, "staff_user_id is required")
	}
	if s.staff == nil {
		return public.StaffUser{}, shared.NotConfigured("staff repository")
	}
	var out public.StaffUser
	err := s.withinDirectoryRead(ctx, func(rCtx context.Context, r db.GlobalReader) error {
		var getErr error
		out, getErr = s.staff.GetStaffUserByID(rCtx, r, staffID)
		return getErr
	})
	return out, err
}

// ListStaffUsersByIDsGlobal implements public.DirectoryReader.
func (s *Service) ListStaffUsersByIDsGlobal(ctx context.Context, staffIDs []uuid.UUID) (map[uuid.UUID]public.StaffUser, error) {
	if s.staff == nil {
		return nil, shared.NotConfigured("staff repository")
	}
	return listDirectoryByIDs(
		ctx, s.withinDirectoryRead, staffIDs,
		func(id uuid.UUID) bool { return id == uuid.Nil() },
		s.staff.ListStaffUsersByIDs,
		func(u public.StaffUser) uuid.UUID { return u.ID },
	)
}

// SearchTeamsAdmin implements public.DirectoryReader for peer domains searching teams by slug/display name.
func (s *Service) SearchTeamsAdmin(ctx context.Context, query string, limit int32) ([]public.Team, error) {
	if s.teams == nil {
		return nil, shared.NotConfigured("team repository")
	}
	clamped, err := pagination.ValidateLimit(limit, defaultAdminListLimit, maxAdminListLimit)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(query)
	filter := ports.ListTeamsFilter{
		QueryLike: pagination.EscapeLike(trimmed),
		QueryID:   parseOptionalUUID(trimmed, public.ParseTeamUUID),
		Limit:     clamped,
	}
	var out []public.Team
	err = s.withinDirectoryRead(ctx, func(rCtx context.Context, r db.GlobalReader) error {
		var searchErr error
		out, searchErr = s.teams.SearchTeamsAdmin(rCtx, r, filter)
		return searchErr
	})
	return out, err
}

func (s *Service) requireAdminRead() error {
	if s.adminReader == nil {
		return shared.NotConfigured("admin read database handle")
	}
	return nil
}

func (s *Service) withinAuditedAdminWrite(
	ctx context.Context,
	in authctx.AdminAuditInput,
	fn func(context.Context, db.GlobalTx) error,
) error {
	if s.auditor == nil {
		return shared.NotConfigured("staff auditor")
	}
	if s.adminWriter == nil {
		return shared.NotConfigured("admin write database handle")
	}
	return authctx.WithinAuditedGlobalTx(ctx, s.auditor, s.adminWriter, in, fn)
}

// withinUserDirectoryRead reads public.iam_users (which has no RLS and grants SELECT to role_app_tenant),
// preferring SystemReader/AdminReader when wired and falling back to the runtime global reader in novice OSS
// deployments without admin_db/worker_db. Staff and cross-tenant team queries strictly use withinDirectoryRead.
func (s *Service) withinUserDirectoryRead(ctx context.Context, fn func(context.Context, db.GlobalReader) error) error {
	if s.crossRead != nil {
		return s.crossRead.WithinCrossTenantRead(ctx, fn)
	}
	if s.globalTx != nil {
		return s.globalTx.WithinGlobalRead(ctx, nil, fn)
	}
	return shared.NotConfigured("directory read database handle")
}

func (s *Service) withinDirectoryRead(ctx context.Context, fn func(context.Context, db.GlobalReader) error) error {
	if s.crossRead == nil {
		return shared.NotConfigured("directory read database handle")
	}
	return s.crossRead.WithinCrossTenantRead(ctx, fn)
}

func listDirectoryByIDs[ID comparable, T any](
	ctx context.Context,
	readFn func(context.Context, func(context.Context, db.GlobalReader) error) error,
	ids []ID,
	isZero func(ID) bool,
	fetch func(context.Context, db.GlobalReader, []ID) ([]T, error),
	idOf func(T) ID,
) (map[ID]T, error) {
	deduped := shared.DedupeIDs(ids, isZero)
	if len(deduped) == 0 {
		return map[ID]T{}, nil
	}
	var rows []T
	if err := readFn(ctx, func(rCtx context.Context, r db.GlobalReader) error {
		var listErr error
		rows, listErr = fetch(rCtx, r, deduped)
		return listErr
	}); err != nil {
		return nil, err
	}
	out := make(map[ID]T, len(rows))
	for _, row := range rows {
		out[idOf(row)] = row
	}
	return out, nil
}
