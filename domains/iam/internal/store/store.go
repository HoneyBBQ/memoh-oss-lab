// Package store implements PostgreSQL persistence and Redis cache adapters for IAM.
package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

const gucCleanupTimeout = 5 * time.Second

var (
	_ ports.UserCoreRepository          = (*Store)(nil)
	_ ports.SecurityEventRepository     = (*Store)(nil)
	_ ports.PasskeyRepository           = (*Store)(nil)
	_ ports.MFARepository               = (*Store)(nil)
	_ ports.PasswordRepository          = (*Store)(nil)
	_ ports.InstanceStateRepository     = (*Store)(nil)
	_ ports.SettingsRepository          = (*Store)(nil)
	_ ports.TeamCoreRepository          = (*Store)(nil)
	_ ports.TeamMemberRepository        = (*Store)(nil)
	_ ports.TeamPurgeRepository         = (*Store)(nil)
	_ ports.InvitationRepository        = (*Store)(nil)
	_ ports.WaitlistRepository          = (*Store)(nil)
	_ ports.SessionRepository           = (*Store)(nil)
	_ ports.TeamAPIKeyRepository        = (*Store)(nil)
	_ ports.PATRepository               = (*Store)(nil)
	_ ports.OTPRepository               = (*Store)(nil)
	_ ports.WebAuthnChallengeRepository = (*Store)(nil)
	_ ports.MFAChallengeRepository      = (*Store)(nil)
	_ ports.EmailChangeRepository       = (*Store)(nil)
	_ ports.OAuthRepository             = (*Store)(nil)
	_ ports.StaffRepository             = (*Store)(nil)
	_ ports.DeviceAuthRepository        = (*Store)(nil)
	_ ports.MaintenanceRepository       = (*Store)(nil)
	_ ports.StateMetricsReader          = (*Store)(nil)
)

// Store adapts sqlcgen.Queries to pure IAM domain models and safe apperr values.
type Store struct {
	q *sqlcgen.Queries
}

// New constructs an IAM Store.
func New() *Store {
	return &Store{q: sqlcgen.New()}
}

// Repositories returns the narrow persistence ports backed by this Store.
func (s *Store) Repositories() ports.Repositories {
	return ports.Repositories{
		Users:              s,
		SecurityEvents:     s,
		Passkeys:           s,
		MFA:                s,
		Passwords:          s,
		InstanceState:      s,
		Settings:           s,
		Teams:              s,
		TeamMembers:        s,
		TeamPurge:          s,
		Invitations:        s,
		Waitlist:           s,
		Sessions:           s,
		TeamAPIKeys:        s,
		PATs:               s,
		OTP:                s,
		WebAuthnChallenges: s,
		MFAChallenges:      s,
		EmailChanges:       s,
		OAuth:              s,
		Staff:              s,
		DeviceAuth:         s,
		Maintenance:        s,
		StateMetrics:       s,
	}
}

// InsertUser persists a new global customer user in iam_users.
func (s *Store) InsertUser(ctx context.Context, tx db.Tx, user public.User) (public.User, error) {
	return s.InsertUserGlobal(ctx, tx, user)
}

// InsertUserGlobal persists a customer user inside a global or team transaction.
func (s *Store) InsertUserGlobal(ctx context.Context, exec db.GlobalExec, user public.User) (public.User, error) {
	row, err := s.q.InsertUser(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.InsertUserParams{
		ID:          user.ID.UUID(),
		Email:       user.Email,
		DisplayName: user.DisplayName,
		Status:      string(user.Status),
		Locale:      user.Locale,
		CreatedAt:   user.CreatedAt,
	})
	if err != nil {
		if isPgCode(err, pgerrcode.UniqueViolation) && strings.Contains(constraintName(err), "email") {
			return public.User{}, apperr.Wrap(err, apperr.KindConflict, public.CodeEmailTaken, "email address is already registered")
		}
		return public.User{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to create user")
	}
	return toDomainUser(row), nil
}

// GetUserByID fetches a user by UserID from iam_users.
func (s *Store) GetUserByID(ctx context.Context, r db.GlobalReader, id public.UserID) (public.User, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	row, err := s.q.GetUserByID(ctx, dbtx, id.UUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.User{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "user not found")
		}
		return public.User{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query user")
	}
	return toDomainUser(row), nil
}

// ListUsersByIDs batch-fetches global users by UserID from iam_users.
func (s *Store) ListUsersByIDs(ctx context.Context, r db.GlobalReader, ids []public.UserID) ([]public.User, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rawIDs := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		rawIDs = append(rawIDs, id.UUID())
	}
	rows, err := s.q.ListUsersByIDs(ctx, raw.UnwrapGlobalReader(r), rawIDs)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list users by id")
	}
	out := make([]public.User, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainUser(row))
	}
	return out, nil
}

// UpdateUserProfile updates the active user's display_name and locale.
func (s *Store) UpdateUserProfile(ctx context.Context, exec db.GlobalExec, id public.UserID, displayName, locale string, updatedAt time.Time) (public.User, error) {
	row, err := s.q.UpdateUserProfile(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.UpdateUserProfileParams{
		ID:          id.UUID(),
		DisplayName: displayName,
		Locale:      locale,
		UpdatedAt:   updatedAt,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.User{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "user not found")
		}
		return public.User{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to update user profile")
	}
	return toDomainUser(row), nil
}

// ListUsers returns filtered, keyset-paginated global users ordered by newest first for the staff admin plane.
func (s *Store) ListUsers(ctx context.Context, r db.GlobalReader, filter ports.ListUsersFilter) ([]public.User, error) {
	rows, err := s.q.AdminListUsers(ctx, raw.UnwrapGlobalReader(r), sqlcgen.AdminListUsersParams{
		Statuses:    filter.Statuses,
		QueryLike:   filter.QueryLike,
		QueryID:     filter.QueryID,
		CreatedFrom: filter.CreatedFrom,
		CreatedTo:   filter.CreatedTo,
		CursorTs:    filter.CursorTs,
		CursorID:    filter.CursorID,
		PageLimit:   filter.Limit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list users")
	}
	out := make([]public.User, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainUser(row))
	}
	return out, nil
}

// InsertTeam persists a new tenant team in iam_teams inside a team-scoped RLS transaction.
func (s *Store) InsertTeam(ctx context.Context, tx db.Tx, team public.Team) (public.Team, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.InsertTeam(ctx, pgxTx, sqlcgen.InsertTeamParams{
		ID:          team.ID.UUID(),
		Slug:        team.Slug,
		DisplayName: team.DisplayName,
		CreatedBy:   team.CreatedBy.UUID(),
		CreatedAt:   team.CreatedAt,
	})
	if err != nil {
		if isPgCode(err, pgerrcode.UniqueViolation) {
			return public.Team{}, apperr.Wrap(err, apperr.KindConflict, public.CodeTeamSlugTaken, "team slug is already taken")
		}
		if isPgCode(err, pgerrcode.ForeignKeyViolation) {
			return public.Team{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "creator user not found")
		}
		return public.Team{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to create team")
	}
	return toDomainTeam(row), nil
}

// GetTeamByID fetches a team inside a team-scoped FORCE RLS read transaction.
func (s *Store) GetTeamByID(ctx context.Context, r db.Reader, id public.TeamID) (public.Team, error) {
	return s.getTeamByID(ctx, raw.UnwrapReader(r), id)
}

// GetTeamByIDGlobal fetches a team across teams using an isolated global/admin read handle.
func (s *Store) GetTeamByIDGlobal(ctx context.Context, r db.GlobalReader, id public.TeamID) (public.Team, error) {
	return s.getTeamByID(ctx, raw.UnwrapGlobalReader(r), id)
}

// ListTeamsByIDs batch-fetches teams by ID on a global/system read handle without N+1 queries.
func (s *Store) ListTeamsByIDs(ctx context.Context, r db.GlobalReader, ids []public.TeamID) ([]public.Team, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rawIDs := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		rawIDs = append(rawIDs, id.UUID())
	}
	const q = `
SELECT id, slug, display_name, status, delete_after, created_by, created_at, updated_at
FROM iam_teams
WHERE id = ANY($1::uuid[])`
	rows, err := raw.UnwrapGlobalReader(r).Query(ctx, q, rawIDs)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list teams by id")
	}
	defer rows.Close()

	out := make([]public.Team, 0, len(rawIDs))
	for rows.Next() {
		var row sqlcgen.IamTeam
		if scanErr := rows.Scan(
			&row.ID,
			&row.Slug,
			&row.DisplayName,
			&row.Status,
			&row.DeleteAfter,
			&row.CreatedBy,
			&row.CreatedAt,
			&row.UpdatedAt,
		); scanErr != nil {
			return nil, apperr.Wrap(scanErr, apperr.KindInternal, public.CodeStoreFailed, "failed to scan team row")
		}
		out = append(out, toDomainTeam(row))
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to iterate team rows")
	}
	return out, nil
}

// SearchTeamsAdmin searches teams with server-side filters and keyset pagination using the isolated admin read handle.
func (s *Store) SearchTeamsAdmin(ctx context.Context, r db.GlobalReader, filter ports.ListTeamsFilter) ([]public.Team, error) {
	rows, err := s.q.SearchTeamsAdmin(ctx, raw.UnwrapGlobalReader(r), sqlcgen.SearchTeamsAdminParams{
		Statuses:    filter.Statuses,
		QueryLike:   filter.QueryLike,
		QueryID:     filter.QueryID,
		CreatedFrom: filter.CreatedFrom,
		CreatedTo:   filter.CreatedTo,
		CursorTs:    filter.CursorTs,
		CursorID:    filter.CursorID,
		PageLimit:   filter.Limit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to search teams")
	}
	out := make([]public.Team, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainTeam(row))
	}
	return out, nil
}

// InsertTeamMember binds a user to a team inside a team-scoped FORCE RLS transaction.
func (s *Store) InsertTeamMember(ctx context.Context, tx db.Tx, member public.TeamMember) (public.TeamMember, error) {
	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.InsertTeamMember(ctx, pgxTx, sqlcgen.InsertTeamMemberParams{
		TeamID:   member.TeamID.UUID(),
		UserID:   member.UserID.UUID(),
		Role:     string(member.Role),
		JoinedAt: member.JoinedAt,
	})
	if err != nil {
		if isPgCode(err, pgerrcode.UniqueViolation) {
			return public.TeamMember{}, apperr.Wrap(err, apperr.KindConflict, public.CodeMemberAlreadyExists, "user is already a member of this team")
		}
		if isPgCode(err, pgerrcode.ForeignKeyViolation) {
			return public.TeamMember{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeUserNotFound, "referenced user or team does not exist")
		}
		return public.TeamMember{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to add team member")
	}
	return toDomainHydratedMember(row.TeamID, row.UserID, row.Role, row.JoinedAt, row.Email, row.DisplayName, row.UserStatus), nil
}

// ListTeamMembers returns all members of a team inside a FORCE RLS read transaction.
func (s *Store) ListTeamMembers(ctx context.Context, r db.Reader, teamID public.TeamID) ([]public.TeamMember, error) {
	return s.listTeamMembers(ctx, raw.UnwrapReader(r), teamID)
}

// ListTeamMembersGlobal returns all members of a team via an isolated global/admin read handle.
func (s *Store) ListTeamMembersGlobal(ctx context.Context, r db.GlobalReader, teamID public.TeamID) ([]public.TeamMember, error) {
	return s.listTeamMembers(ctx, raw.UnwrapGlobalReader(r), teamID)
}

// SampleStateMetrics queries aggregate waitlist and team counts for OpenTelemetry state gauges.
func (s *Store) SampleStateMetrics(ctx context.Context, r db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	waitlistCounts, oldestWaiting, err := sampleWaitlistMetrics(ctx, dbtx)
	if err != nil {
		return ports.StateMetricsSnapshot{}, err
	}
	teamCounts, err := sampleTeamMetrics(ctx, dbtx)
	if err != nil {
		return ports.StateMetricsSnapshot{}, err
	}
	return ports.StateMetricsSnapshot{
		WaitlistByStatus:        waitlistCounts,
		OldestWaitingAgeSeconds: oldestWaiting,
		TeamsByStatus:           teamCounts,
	}, nil
}

func (s *Store) getTeamByID(ctx context.Context, dbtx sqlcgen.DBTX, id public.TeamID) (public.Team, error) {
	row, err := s.q.GetTeamByID(ctx, dbtx, id.UUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.Team{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
		}
		return public.Team{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query team")
	}
	return toDomainTeam(row), nil
}

func (s *Store) listTeamMembers(ctx context.Context, dbtx sqlcgen.DBTX, teamID public.TeamID) ([]public.TeamMember, error) {
	rows, err := s.q.ListTeamMembers(ctx, dbtx, teamID.UUID())
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list team members")
	}
	out := make([]public.TeamMember, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainHydratedMember(row.TeamID, row.UserID, row.Role, row.JoinedAt, row.Email, row.DisplayName, row.UserStatus))
	}
	return out, nil
}

func toDomainUser(row sqlcgen.IamUser) public.User {
	return public.User{
		ID:              public.UserIDFromUUID(row.ID),
		Email:           row.Email,
		EmailNormalized: row.EmailNormalized,
		DisplayName:     row.DisplayName,
		Status:          public.UserStatus(row.Status),
		Locale:          row.Locale,
		CreatedAt:       row.CreatedAt,
		UpdatedAt:       row.UpdatedAt,
	}
}

func toDomainTeam(row sqlcgen.IamTeam) public.Team {
	return public.Team{
		ID:          public.TeamIDFromUUID(row.ID),
		Slug:        row.Slug,
		DisplayName: row.DisplayName,
		CreatedBy:   public.UserIDFromUUID(row.CreatedBy),
		Status:      public.TeamStatus(row.Status),
		DeleteAfter: row.DeleteAfter,
		CreatedAt:   row.CreatedAt,
		UpdatedAt:   row.UpdatedAt,
	}
}

func toDomainMember(row sqlcgen.IamTeamMember) public.TeamMember {
	return public.TeamMember{
		TeamID:   public.TeamIDFromUUID(row.TeamID),
		UserID:   public.UserIDFromUUID(row.UserID),
		Role:     public.Role(row.Role),
		JoinedAt: row.JoinedAt,
	}
}

func toDomainHydratedMember(teamID, userID uuid.UUID, role string, joinedAt time.Time, email, displayName, userStatus string) public.TeamMember {
	return public.TeamMember{
		TeamID:      public.TeamIDFromUUID(teamID),
		UserID:      public.UserIDFromUUID(userID),
		Role:        public.Role(role),
		JoinedAt:    joinedAt,
		Email:       email,
		DisplayName: displayName,
		UserStatus:  public.UserStatus(userStatus),
	}
}

func isPgCode(err error, code string) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == code
}

func constraintName(err error) string {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return ""
	}
	return pgErr.ConstraintName
}

func sampleWaitlistMetrics(ctx context.Context, dbtx raw.DBTX) (map[public.WaitlistStatus]int64, float64, error) {
	const q = `
SELECT
	status,
	COUNT(*)::bigint AS entry_count,
	COALESCE(MAX(EXTRACT(EPOCH FROM (now() - created_at))) FILTER (WHERE status = 'WAITING'), 0)::double precision AS oldest_waiting_seconds
FROM iam_waitlist_entries
GROUP BY status`
	rows, err := dbtx.Query(ctx, q)
	if err != nil {
		return nil, 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to sample waitlist metrics")
	}
	defer rows.Close()

	counts := map[public.WaitlistStatus]int64{
		public.WaitlistWaiting:   0,
		public.WaitlistApproved:  0,
		public.WaitlistConverted: 0,
		public.WaitlistRejected:  0,
	}
	var oldestWaiting float64
	for rows.Next() {
		var (
			status string
			count  int64
			ageSec float64
		)
		if scanErr := rows.Scan(&status, &count, &ageSec); scanErr != nil {
			return nil, 0, apperr.Wrap(scanErr, apperr.KindInternal, public.CodeStoreFailed, "failed to scan waitlist metrics row")
		}
		counts[public.WaitlistStatus(status)] = count
		if ageSec > oldestWaiting {
			oldestWaiting = ageSec
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to iterate waitlist metrics rows")
	}
	return counts, max(oldestWaiting, 0), nil
}

func sampleTeamMetrics(ctx context.Context, dbtx raw.DBTX) (map[public.TeamStatus]int64, error) {
	const q = `
SELECT status, COUNT(*)::bigint AS team_count
FROM iam_teams
WHERE status IN ('ACTIVE', 'SUSPENDED', 'PENDING_DELETION')
GROUP BY status`
	rows, err := dbtx.Query(ctx, q)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to sample team metrics")
	}
	defer rows.Close()

	counts := map[public.TeamStatus]int64{
		public.TeamActive:          0,
		public.TeamSuspended:       0,
		public.TeamPendingDeletion: 0,
	}
	for rows.Next() {
		var (
			status string
			count  int64
		)
		if scanErr := rows.Scan(&status, &count); scanErr != nil {
			return nil, apperr.Wrap(scanErr, apperr.KindInternal, public.CodeStoreFailed, "failed to scan team metrics row")
		}
		counts[public.TeamStatus(status)] = count
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to iterate team metrics rows")
	}
	return counts, nil
}

func clearPrivateGUC(ctx context.Context, runErr error, clearFn func(context.Context) error, msg string) error {
	clearCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gucCleanupTimeout)
	defer cancel()
	if err := clearFn(clearCtx); err != nil {
		if errors.Is(err, pgx.ErrTxClosed) || (runErr != nil && isPgCode(err, pgerrcode.InFailedSQLTransaction)) {
			return runErr
		}
		wrapped := storeError(err, msg)
		if runErr == nil {
			return wrapped
		}
		return errors.Join(runErr, wrapped)
	}
	return runErr
}
