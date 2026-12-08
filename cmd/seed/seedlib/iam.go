package seedlib

import (
	"context"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
)

const (
	// FounderEmail is the deterministic email of the primary seeded owner user.
	FounderEmail = "founder@dev.memoh.ai"
	// FounderName is the display name of the primary seeded owner user.
	FounderName = "Founder Dev"
	// AdminUserEmail is the deterministic email of the seeded team admin user.
	AdminUserEmail = "admin@dev.memoh.ai"
	// AdminUserName is the display name of the seeded team admin user.
	AdminUserName = "Team Admin"
	// MemberEmail is the deterministic email of the seeded team member user.
	MemberEmail = "member@dev.memoh.ai"
	// MemberName is the display name of the seeded team member user.
	MemberName = "Team Member"
	// SuspendedEmail is the deterministic email of the seeded suspended user.
	SuspendedEmail = "suspended@dev.memoh.ai"
	// SuspendedName is the display name of the seeded suspended user.
	SuspendedName = "Suspended User"

	// DevTeamSlug is the slug of the primary active development team.
	DevTeamSlug = "memoh-dev"
	// DevTeamName is the display name of the primary active development team.
	DevTeamName = "Memoh Dev Team"
	// FreeTeamSlug is the slug of the secondary free-tier development team.
	FreeTeamSlug = "memoh-free"
	// FreeTeamName is the display name of the secondary free-tier development team.
	FreeTeamName = "Memoh Free Team"
	// SuspendedTeamSlug is the slug of the suspended development team fixture.
	SuspendedTeamSlug = "memoh-suspended"
	// SuspendedTeamName is the display name of the suspended development team fixture.
	SuspendedTeamName = "Memoh Suspended Team"
	// DeletingTeamSlug is the slug of the pending-deletion team fixture.
	DeletingTeamSlug = "memoh-deleting"
	// DeletingTeamName is the display name of the pending-deletion team fixture.
	DeletingTeamName = "Memoh Deleting Team"

	// DevStaffIssuer is the OIDC issuer stored on seeded development staff users.
	DevStaffIssuer = "local-dev"
	// SuperadminEmail is the deterministic email of the seeded superadmin staff user.
	SuperadminEmail = "superadmin@dev.memoh.ai"
	// SuperadminName is the display name of the seeded superadmin staff user.
	SuperadminName = "Dev Superadmin"
	// SuperadminSubject is the OIDC subject of the seeded superadmin staff user.
	SuperadminSubject = "dev-superadmin"
	// OpsStaffEmail is the deterministic email of the seeded ops staff user.
	OpsStaffEmail = "ops@dev.memoh.ai"
	// OpsStaffName is the display name of the seeded ops staff user.
	OpsStaffName = "Dev Ops Staff"
	// OpsStaffSubject is the OIDC subject of the seeded ops staff user.
	OpsStaffSubject = "dev-ops"
	// ReadOnlyStaffEmail is the deterministic email of the seeded read-only staff user.
	ReadOnlyStaffEmail = "readonly@dev.memoh.ai"
	// ReadOnlyStaffName is the display name of the seeded read-only staff user.
	ReadOnlyStaffName = "Dev ReadOnly Staff"
	// ReadOnlyStaffSubject is the OIDC subject of the seeded read-only staff user.
	ReadOnlyStaffSubject = "dev-readonly"

	// DevCredentialTTL is the validity duration applied to seeded sessions, PATs, and API keys.
	DevCredentialTTL = 365 * 24 * time.Hour
	// RichExtraUserCount is the number of additional rich-profile customer users seeded for pagination testing.
	RichExtraUserCount = 22
	// RichExtraTeamCount is the number of additional rich-profile customer teams seeded for pagination testing.
	RichExtraTeamCount = 20
	// WaitlistSeedCount is the number of rich-profile waitlist entries seeded.
	WaitlistSeedCount = 38
	// SecurityEventSeedCount is the number of rich-profile IAM auth security events seeded.
	SecurityEventSeedCount = 28

	// StatusActive is the active lifecycle status string for seeded IAM records.
	StatusActive = "ACTIVE"
	// LocaleEnUS is the US English BCP-47 locale tag used in fixtures.
	LocaleEnUS = "en-US"
	// LocaleZhCN is the Simplified Chinese BCP-47 locale tag used in fixtures.
	LocaleZhCN = "zh-CN"

	statusSuspended       = "SUSPENDED"
	statusPendingDeletion = "PENDING_DELETION"
	actorCustomer         = "customer"
	outcomeSuccess        = "success"
)

var (
	// FounderUserID is the deterministic UUID of the primary founder user.
	FounderUserID = DeterministicUUIDv7(0x000, 1)
	// AdminUserID is the deterministic UUID of the team admin user.
	AdminUserID = DeterministicUUIDv7(0x000, 2)
	// MemberUserID is the deterministic UUID of the team member user.
	MemberUserID = DeterministicUUIDv7(0x000, 3)
	// SuspendedUserID is the deterministic UUID of the suspended user.
	SuspendedUserID = DeterministicUUIDv7(0x000, 4)

	// DevTeamID is the deterministic UUID of the primary development team.
	DevTeamID = DeterministicUUIDv7(0x000, 0x10)
	// FreeTeamID is the deterministic UUID of the secondary free team.
	FreeTeamID = DeterministicUUIDv7(0x000, 0x11)
	// SuspendedTeamID is the deterministic UUID of the suspended team.
	SuspendedTeamID = DeterministicUUIDv7(0x000, 0x12)
	// DeletingTeamID is the deterministic UUID of the pending-deletion team.
	DeletingTeamID = DeterministicUUIDv7(0x000, 0x13)

	// SuperadminStaffID is the deterministic UUID of the superadmin staff user.
	SuperadminStaffID = DeterministicUUIDv7(0x000, 0x20)
	// OpsStaffID is the deterministic UUID of the ops staff user.
	OpsStaffID = DeterministicUUIDv7(0x000, 0x21)
	// ReadOnlyStaffID is the deterministic UUID of the read-only staff user.
	ReadOnlyStaffID = DeterministicUUIDv7(0x000, 0x22)

	founderSessionID    = DeterministicUUIDv7(0x100, 1)
	activePATID         = DeterministicUUIDv7(0x100, 0x11)
	revokedPATID        = DeterministicUUIDv7(0x100, 0x12)
	activeTeamKeyID     = DeterministicUUIDv7(0x100, 0x21)
	revokedTeamKeyID    = DeterministicUUIDv7(0x100, 0x22)
	superadminSessionID = DeterministicUUIDv7(0x100, 0x31)
	opsSessionID        = DeterministicUUIDv7(0x100, 0x32)
	readonlySessionID   = DeterministicUUIDv7(0x100, 0x33)

	// SeedBaseTimestamp is the fixed anchor timestamp for deterministic historical seed rows.
	SeedBaseTimestamp = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	defaultOwnerPATScopes = []string{
		string(iampub.PermSelfRead),
		string(iampub.PermTeamRead),
		string(iampub.PermTeamWrite),
		string(iampub.PermMemberRead),
		string(iampub.PermMemberWrite),
		string(iampub.PermMemberManage),
		string(iampub.PermInvitationManage),
		string(iampub.PermTeamKeyManage),
	}

	defaultOwnerTeamKeyScopes = []string{
		string(iampub.PermTeamRead),
		string(iampub.PermTeamWrite),
		string(iampub.PermMemberRead),
		string(iampub.PermMemberWrite),
		string(iampub.PermMemberManage),
		string(iampub.PermInvitationManage),
		string(iampub.PermTeamKeyManage),
	}
)

// StaffFixture describes a deterministic staff user and its pre-seeded session.
type StaffFixture struct {
	// ID is the staff user UUID.
	ID uuid.UUID
	// Subject is the OIDC subject identifier.
	Subject string
	// Email is the staff email address.
	Email string
	// DisplayName is the staff user's display name.
	DisplayName string
	// Role is the staff RBAC role name.
	Role string
	// SessionID is the deterministic staff session UUID.
	SessionID uuid.UUID
	// SessionKey is the derivation label used to compute the staff session token.
	SessionKey string
}

// IAMOptions customizes IAM fixture seeding with additional scopes, staff accounts, or copy overrides.
type IAMOptions struct {
	// ExtraPATScopes appends extra permission scopes to seeded founder personal access tokens.
	ExtraPATScopes []string
	// ExtraTeamKeyScopes appends extra permission scopes to seeded team API keys.
	ExtraTeamKeyScopes []string
	// ExtraStaff appends additional staff fixtures seeded in all profiles.
	ExtraStaff []StaffFixture
	// WaitlistUseCasePrefix overrides the waitlist use_case_note prefix when non-empty.
	WaitlistUseCasePrefix string
	// SingleTenant restricts seeded teams to the primary DevTeamID and records public.iam_instance_state.
	SingleTenant bool
}

// IAMSummary reports the deterministic identities, tokens, and row counts created by SeedIAMFixtures.
type IAMSummary struct {
	// FounderID is the founder user UUID.
	FounderID uuid.UUID
	// DevTeamID is the primary development team UUID.
	DevTeamID uuid.UUID
	// SuperadminID is the superadmin staff user UUID.
	SuperadminID uuid.UUID
	// CustomerSessionToken is the plaintext customer session cookie token.
	CustomerSessionToken string
	// PATToken is the plaintext founder personal access token.
	PATToken string
	// TeamAPIKeyToken is the plaintext primary team API key.
	TeamAPIKeyToken string
	// SuperadminToken is the plaintext superadmin staff bearer token.
	SuperadminToken string
	// OpsToken is the plaintext ops staff bearer token (populated in rich profile).
	OpsToken string
	// ReadOnlyToken is the plaintext read-only staff bearer token (populated in rich profile).
	ReadOnlyToken string
	// StaffTokens maps staff role names to their plaintext session bearer tokens.
	StaffTokens map[string]string
	// Users is the count of seeded users.
	Users int
	// Teams is the count of seeded teams.
	Teams int
	// Invitations is the count of seeded team invitations.
	Invitations int
	// WaitlistEntries is the count of seeded waitlist entries.
	WaitlistEntries int
	// StaffUsers is the count of seeded staff users.
	StaffUsers int
	// TeamAPIKeys is the count of seeded team API keys.
	TeamAPIKeys int
	// PATs is the count of seeded personal access tokens.
	PATs int
	// SecurityEvents is the count of seeded auth security events.
	SecurityEvents int
}

type iamUserFixture struct {
	id          uuid.UUID
	email       string
	displayName string
	status      string
	locale      string
	createdAt   time.Time
}

type iamTeamFixture struct {
	id          uuid.UUID
	slug        string
	displayName string
	status      string
	deleteAfter *time.Time
	createdBy   uuid.UUID
	createdAt   time.Time
	members     []iamMemberFixture
}

type iamMemberFixture struct {
	userID   uuid.UUID
	role     string
	joinedAt time.Time
}

type iamInvitationFixture struct {
	id        uuid.UUID
	email     string
	role      string
	status    string
	expiresAt time.Time
	tokenSeed string
}

// RichExtraUserID returns the deterministic UUID for the 1-based extra rich-profile user index.
func RichExtraUserID(index uint32) uuid.UUID {
	return DeterministicUUIDv7(0x001, index)
}

// RichExtraTeamID returns the deterministic UUID for the 1-based extra rich-profile team index.
func RichExtraTeamID(index uint32) uuid.UUID {
	return DeterministicUUIDv7(0x002, index)
}

// SeedIAMFixtures idempotently populates IAM users, teams, credentials, staff sessions, invitations, waitlist, and security events.
func SeedIAMFixtures(
	ctx context.Context,
	conns Conns,
	profile Profile,
	credEnv string,
	now time.Time,
	opts IAMOptions,
) (IAMSummary, error) {
	summary, err := seedIAMCoreApp(ctx, conns.App, profile, credEnv, now, opts)
	if err != nil {
		return IAMSummary{}, err
	}
	if conns.AdminRW != nil {
		if err := seedIAMAdminData(ctx, conns.AdminRW, profile, now, opts, &summary); err != nil {
			return IAMSummary{}, err
		}
	}
	return summary, nil
}

func seedIAMCoreApp(
	ctx context.Context,
	appConn *pgx.Conn,
	profile Profile,
	credEnv string,
	now time.Time,
	opts IAMOptions,
) (IAMSummary, error) {
	tx, err := appConn.Begin(ctx)
	if err != nil {
		return IAMSummary{}, fmt.Errorf("begin iam app tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	summary := IAMSummary{
		FounderID:   FounderUserID,
		DevTeamID:   DevTeamID,
		StaffTokens: make(map[string]string),
	}
	if err := seedIAMCoreUsersAndTeams(ctx, tx, profile, now, opts, &summary); err != nil {
		return IAMSummary{}, err
	}
	if err := seedIAMCustomerCredentials(ctx, tx, profile, credEnv, now, opts, &summary); err != nil {
		return IAMSummary{}, err
	}
	if profile == ProfileRich {
		invCount, err := seedIAMInvitations(ctx, tx, now)
		if err != nil {
			return IAMSummary{}, err
		}
		summary.Invitations = invCount

		evCount, err := seedIAMSecurityEvents(ctx, tx)
		if err != nil {
			return IAMSummary{}, err
		}
		summary.SecurityEvents = evCount
	}

	if err := tx.Commit(ctx); err != nil {
		return IAMSummary{}, fmt.Errorf("commit iam app tx: %w", err)
	}
	return summary, nil
}

func seedIAMCoreUsersAndTeams(
	ctx context.Context,
	tx pgx.Tx,
	profile Profile,
	now time.Time,
	opts IAMOptions,
	summary *IAMSummary,
) error {
	users := iamUsersForProfile(profile)
	for _, u := range users {
		if err := insertIAMUser(ctx, tx, u); err != nil {
			return err
		}
	}
	summary.Users = len(users)

	teams := iamTeamsForProfile(profile, now, opts.SingleTenant)
	for _, tm := range teams {
		if err := insertIAMTeamAndMembers(ctx, tx, tm); err != nil {
			return err
		}
	}
	summary.Teams = len(teams)
	if opts.SingleTenant {
		return insertIAMInstanceState(ctx, tx, DevTeamID, SeedBaseTimestamp)
	}
	return nil
}

func seedIAMAdminData(
	ctx context.Context,
	adminConn *pgx.Conn,
	profile Profile,
	now time.Time,
	opts IAMOptions,
	summary *IAMSummary,
) error {
	tx, err := adminConn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin iam admin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	staffList := iamStaffForProfile(profile, opts.ExtraStaff)
	for _, st := range staffList {
		tok, err := insertIAMStaffAndSession(ctx, tx, st, now)
		if err != nil {
			return err
		}
		summary.StaffTokens[st.Role] = tok
		switch st.Role {
		case iampub.StaffSuperadmin:
			summary.SuperadminID = st.ID
			summary.SuperadminToken = tok
		case iampub.StaffOps:
			summary.OpsToken = tok
		case iampub.StaffReadOnly:
			summary.ReadOnlyToken = tok
		}
	}
	summary.StaffUsers = len(staffList)

	if profile == ProfileRich {
		wlCount, err := seedIAMWaitlistEntries(ctx, tx, now, opts.WaitlistUseCasePrefix)
		if err != nil {
			return err
		}
		summary.WaitlistEntries = wlCount
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit iam admin tx: %w", err)
	}
	return nil
}

func iamUsersForProfile(profile Profile) []iamUserFixture {
	users := []iamUserFixture{
		{id: FounderUserID, email: FounderEmail, displayName: FounderName, status: StatusActive, locale: LocaleEnUS, createdAt: SeedBaseTimestamp},
	}
	if profile == ProfileRich {
		users = append(users,
			iamUserFixture{id: AdminUserID, email: AdminUserEmail, displayName: AdminUserName, status: StatusActive, locale: LocaleEnUS, createdAt: SeedBaseTimestamp.Add(-1 * time.Hour)},
			iamUserFixture{id: MemberUserID, email: MemberEmail, displayName: MemberName, status: StatusActive, locale: LocaleZhCN, createdAt: SeedBaseTimestamp.Add(-2 * time.Hour)},
			iamUserFixture{id: SuspendedUserID, email: SuspendedEmail, displayName: SuspendedName, status: statusSuspended, locale: LocaleEnUS, createdAt: SeedBaseTimestamp.Add(-3 * time.Hour)},
		)
		for i := range RichExtraUserCount {
			idx := uint32(i + 1)
			status := StatusActive
			switch {
			case i == RichExtraUserCount-1:
				status = "DELETED_TOMBSTONE"
			case i >= RichExtraUserCount-4:
				status = statusSuspended
			}
			locale := LocaleEnUS
			if i%3 == 0 {
				locale = LocaleZhCN
			}
			users = append(users, iamUserFixture{
				id:          RichExtraUserID(idx),
				email:       fmt.Sprintf("user-%02d@dev.memoh.ai", idx),
				displayName: fmt.Sprintf("Dev Member %02d", idx),
				status:      status,
				locale:      locale,
				createdAt:   SeedBaseTimestamp.Add(-time.Duration(i+4) * time.Hour),
			})
		}
	}
	return users
}

func iamDevTeamMembers(profile Profile) []iamMemberFixture {
	members := []iamMemberFixture{{userID: FounderUserID, role: string(iampub.RoleOwner), joinedAt: SeedBaseTimestamp.Add(-30 * 24 * time.Hour)}}
	if profile != ProfileRich {
		return members
	}
	members = append(members,
		iamMemberFixture{userID: AdminUserID, role: string(iampub.RoleAdmin), joinedAt: SeedBaseTimestamp.Add(-29 * 24 * time.Hour)},
		iamMemberFixture{userID: MemberUserID, role: string(iampub.RoleMember), joinedAt: SeedBaseTimestamp.Add(-28 * 24 * time.Hour)},
	)
	// Add 11 extra active members to DevTeam (14 total) so TeamDetailPage member listing paginates.
	for i := range 11 {
		role := string(iampub.RoleMember)
		if i == 0 || i == 1 {
			role = string(iampub.RoleAdmin)
		}
		members = append(members, iamMemberFixture{
			userID:   RichExtraUserID(uint32(i + 1)),
			role:     role,
			joinedAt: SeedBaseTimestamp.Add(-time.Duration(27-i) * 24 * time.Hour),
		})
	}
	return members
}

func iamRichExtraTeams(deleteAfter time.Time) []iamTeamFixture {
	extra := make([]iamTeamFixture, 0, RichExtraTeamCount)
	for i := range RichExtraTeamCount {
		idx := uint32(i + 1)
		status := StatusActive
		var delAfter *time.Time
		switch {
		case i >= RichExtraTeamCount-2:
			status = statusPendingDeletion
			delAfter = &deleteAfter
		case i >= RichExtraTeamCount-4:
			status = statusSuspended
		}
		ownerID := RichExtraUserID(idx)
		members := []iamMemberFixture{
			{userID: ownerID, role: string(iampub.RoleOwner), joinedAt: SeedBaseTimestamp.Add(-time.Duration(22-i) * 24 * time.Hour)},
		}
		// Include FounderUserID on 8 extra teams (12 total teams for Founder) so UserDetailPage Teams paginates.
		if i < 8 {
			members = append(members, iamMemberFixture{
				userID:   FounderUserID,
				role:     string(iampub.RoleAdmin),
				joinedAt: SeedBaseTimestamp.Add(-time.Duration(22-i)*24*time.Hour + time.Hour),
			})
		}
		extra = append(extra, iamTeamFixture{
			id:          RichExtraTeamID(idx),
			slug:        fmt.Sprintf("workspace-%02d", idx),
			displayName: fmt.Sprintf("Workspace Team %02d", idx),
			status:      status,
			deleteAfter: delAfter,
			createdBy:   ownerID,
			createdAt:   SeedBaseTimestamp.Add(-time.Duration(i+4) * time.Hour),
			members:     members,
		})
	}
	return extra
}

func iamTeamsForProfile(profile Profile, now time.Time, singleTenant bool) []iamTeamFixture {
	teams := []iamTeamFixture{
		{
			id: DevTeamID, slug: DevTeamSlug, displayName: DevTeamName,
			status: StatusActive, createdBy: FounderUserID, createdAt: SeedBaseTimestamp, members: iamDevTeamMembers(profile),
		},
	}
	if profile != ProfileRich || singleTenant {
		return teams
	}
	deleteAfter := now.Add(7 * 24 * time.Hour)
	teams = append(teams,
		iamTeamFixture{
			id: FreeTeamID, slug: FreeTeamSlug, displayName: FreeTeamName,
			status: StatusActive, createdBy: FounderUserID, createdAt: SeedBaseTimestamp.Add(-1 * time.Hour),
			members: []iamMemberFixture{
				{userID: FounderUserID, role: string(iampub.RoleOwner), joinedAt: SeedBaseTimestamp.Add(-26 * 24 * time.Hour)},
				{userID: MemberUserID, role: string(iampub.RoleMember), joinedAt: SeedBaseTimestamp.Add(-25 * 24 * time.Hour)},
			},
		},
		iamTeamFixture{
			id: SuspendedTeamID, slug: SuspendedTeamSlug, displayName: SuspendedTeamName,
			status: statusSuspended, createdBy: FounderUserID, createdAt: SeedBaseTimestamp.Add(-2 * time.Hour),
			members: []iamMemberFixture{{userID: FounderUserID, role: string(iampub.RoleOwner), joinedAt: SeedBaseTimestamp.Add(-24 * 24 * time.Hour)}},
		},
		iamTeamFixture{
			id: DeletingTeamID, slug: DeletingTeamSlug, displayName: DeletingTeamName,
			status: statusPendingDeletion, deleteAfter: &deleteAfter, createdBy: FounderUserID, createdAt: SeedBaseTimestamp.Add(-3 * time.Hour),
			members: []iamMemberFixture{{userID: FounderUserID, role: string(iampub.RoleOwner), joinedAt: SeedBaseTimestamp.Add(-23 * 24 * time.Hour)}},
		},
	)
	return append(teams, iamRichExtraTeams(deleteAfter)...)
}

func iamStaffForProfile(profile Profile, extra []StaffFixture) []StaffFixture {
	staff := []StaffFixture{
		{
			ID: SuperadminStaffID, Subject: SuperadminSubject, Email: SuperadminEmail,
			DisplayName: SuperadminName, Role: iampub.StaffSuperadmin,
			SessionID: superadminSessionID, SessionKey: "staff-superadmin",
		},
	}
	staff = append(staff, extra...)
	if profile == ProfileRich {
		staff = append(staff,
			StaffFixture{
				ID: OpsStaffID, Subject: OpsStaffSubject, Email: OpsStaffEmail,
				DisplayName: OpsStaffName, Role: iampub.StaffOps,
				SessionID: opsSessionID, SessionKey: "staff-ops",
			},
			StaffFixture{
				ID: ReadOnlyStaffID, Subject: ReadOnlyStaffSubject, Email: ReadOnlyStaffEmail,
				DisplayName: ReadOnlyStaffName, Role: iampub.StaffReadOnly,
				SessionID: readonlySessionID, SessionKey: "staff-readonly",
			},
		)
	}
	return staff
}

func insertIAMUser(ctx context.Context, tx pgx.Tx, u iamUserFixture) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO iam_users (id, email, email_normalized, display_name, status, locale, created_at, updated_at)
		VALUES ($1, $2, lower(btrim($2)), $3, $4, $5, $6, $6)
		ON CONFLICT DO NOTHING`,
		u.id, u.email, u.displayName, u.status, u.locale, u.createdAt,
	)
	if err != nil {
		return fmt.Errorf("insert iam user %s: %w", u.email, err)
	}
	return nil
}

func insertIAMInstanceState(ctx context.Context, tx pgx.Tx, defaultTeamID uuid.UUID, initializedAt time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO public.iam_instance_state (singleton, default_team_id, initialized_at)
		VALUES (true, $1, $2)
		ON CONFLICT (singleton) DO NOTHING`,
		defaultTeamID, initializedAt,
	); err != nil {
		return fmt.Errorf("insert iam_instance_state: %w", err)
	}
	return nil
}

func insertIAMTeamAndMembers(ctx context.Context, tx pgx.Tx, tm iamTeamFixture) error {
	if _, err := tx.Exec(ctx,
		`SELECT set_config('app.team_id', $1, true), set_config('app.actor_id', $2, true)`,
		tm.id.String(), tm.createdBy.String(),
	); err != nil {
		return fmt.Errorf("set team rls scope %s: %w", tm.slug, err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_teams (id, slug, display_name, status, delete_after, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
		ON CONFLICT DO NOTHING`,
		tm.id, tm.slug, tm.displayName, tm.status, tm.deleteAfter, tm.createdBy, tm.createdAt,
	); err != nil {
		return fmt.Errorf("insert iam team %s: %w", tm.slug, err)
	}
	for _, m := range tm.members {
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_team_members (team_id, user_id, role, joined_at)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (team_id, user_id) DO NOTHING`,
			tm.id, m.userID, m.role, m.joinedAt,
		); err != nil {
			return fmt.Errorf("insert team member %s/%s: %w", tm.slug, m.userID, err)
		}
	}
	return nil
}

func seedIAMCustomerCredentials(
	ctx context.Context,
	tx pgx.Tx,
	profile Profile,
	credEnv string,
	now time.Time,
	opts IAMOptions,
	summary *IAMSummary,
) error {
	expiresAt := now.Add(DevCredentialTTL)
	patScopes := slices.Concat(defaultOwnerPATScopes, opts.ExtraPATScopes)
	teamKeyScopes := slices.Concat(defaultOwnerTeamKeyScopes, opts.ExtraTeamKeyScopes)

	custSess := DeriveDevSessionSecret("customer-founder")
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_sessions (id, user_id, token_sha256, user_agent_summary, ip_masked, aal, created_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, 'Memoh Dev Seed', '127.0.0.1', 'AAL1', $4, $4, $5)
		ON CONFLICT DO NOTHING`,
		founderSessionID, FounderUserID, custSess.SHA256Digest[:], SeedBaseTimestamp, expiresAt,
	); err != nil {
		return fmt.Errorf("insert founder session: %w", err)
	}
	summary.CustomerSessionToken = custSess.Plaintext

	patSecret := DeriveDevStructuredSecret("mc_pat_"+credEnv, "founder-primary")
	if err := insertPAT(ctx, tx, activePATID, "Dev CLI Token", patSecret, patScopes, credEnv, expiresAt, nil); err != nil {
		return err
	}
	summary.PATToken = patSecret.Plaintext
	summary.PATs = 1

	teamKeySecret := DeriveDevStructuredSecret("mc_tk_"+credEnv, "memoh-dev-primary")
	if err := insertTeamAPIKey(ctx, tx, activeTeamKeyID, "Dev Primary API Key", teamKeySecret, teamKeyScopes, credEnv, expiresAt, nil); err != nil {
		return err
	}
	summary.TeamAPIKeyToken = teamKeySecret.Plaintext
	summary.TeamAPIKeys = 1

	if profile == ProfileRich {
		revokedAt := SeedBaseTimestamp.Add(-24 * time.Hour)
		revokedPAT := DeriveDevStructuredSecret("mc_pat_"+credEnv, "founder-revoked")
		if err := insertPAT(ctx, tx, revokedPATID, "Rotated Laptop Token", revokedPAT, patScopes, credEnv, expiresAt, &revokedAt); err != nil {
			return err
		}
		summary.PATs = 2

		revokedKey := DeriveDevStructuredSecret("mc_tk_"+credEnv, "memoh-dev-revoked")
		if err := insertTeamAPIKey(ctx, tx, revokedTeamKeyID, "Legacy CI API Key", revokedKey, teamKeyScopes, credEnv, expiresAt, &revokedAt); err != nil {
			return err
		}
		summary.TeamAPIKeys = 2
	}
	return nil
}

func insertPAT(
	ctx context.Context,
	tx pgx.Tx,
	id uuid.UUID,
	name string,
	secret StructuredSecret,
	scopes []string,
	credEnv string,
	expiresAt time.Time,
	revokedAt *time.Time,
) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO iam_personal_access_tokens
			(id, user_id, name, token_prefix, token_sha256, scopes, scoped_team_id, environment, expires_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9, $10)
		ON CONFLICT DO NOTHING`,
		id, FounderUserID, name, secret.DisplayPrefix, secret.SHA256Digest[:], scopes, credEnv, expiresAt, revokedAt, SeedBaseTimestamp,
	)
	if err != nil {
		return fmt.Errorf("insert pat %s: %w", name, err)
	}
	return nil
}

func insertTeamAPIKey(
	ctx context.Context,
	tx pgx.Tx,
	id uuid.UUID,
	name string,
	secret StructuredSecret,
	scopes []string,
	credEnv string,
	expiresAt time.Time,
	revokedAt *time.Time,
) error {
	if _, err := tx.Exec(ctx, `SELECT set_config('app.team_id', $1, true)`, DevTeamID.String()); err != nil {
		return fmt.Errorf("set team api key rls scope: %w", err)
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO iam_team_api_keys
			(id, team_id, name, key_prefix, token_sha256, scopes, environment, created_by_user_id, expires_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT DO NOTHING`,
		id, DevTeamID, name, secret.DisplayPrefix, secret.SHA256Digest[:], scopes, credEnv, FounderUserID, expiresAt, revokedAt, SeedBaseTimestamp,
	)
	if err != nil {
		return fmt.Errorf("insert team api key %s: %w", name, err)
	}
	return nil
}

func insertIAMStaffAndSession(ctx context.Context, tx pgx.Tx, st StaffFixture, now time.Time) (string, error) {
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_staff_users (id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status)
		VALUES ($1, $2, $3, lower(btrim($4)), $5, $6, false, 'ACTIVE')
		ON CONFLICT DO NOTHING`,
		st.ID, DevStaffIssuer, st.Subject, st.Email, st.DisplayName, st.Role,
	); err != nil {
		return "", fmt.Errorf("insert staff user %s: %w", st.Email, err)
	}
	sess := DeriveDevSessionSecret(st.SessionKey)
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_staff_sessions (id, staff_user_id, token_sha256, is_break_glass, ip_masked, user_agent_summary, created_at, expires_at)
		VALUES ($1, $2, $3, false, '127.0.0.1', 'Memoh Dev Seed', $4, $5)
		ON CONFLICT DO NOTHING`,
		st.SessionID, st.ID, sess.SHA256Digest[:], SeedBaseTimestamp, now.Add(DevCredentialTTL),
	); err != nil {
		return "", fmt.Errorf("insert staff session %s: %w", st.Email, err)
	}
	return sess.Plaintext, nil
}

func seedIAMInvitations(ctx context.Context, tx pgx.Tx, now time.Time) (int, error) {
	if _, err := tx.Exec(ctx, `SELECT set_config('app.team_id', $1, true)`, DevTeamID.String()); err != nil {
		return 0, fmt.Errorf("set invitation rls scope: %w", err)
	}
	fixtures := []iamInvitationFixture{
		{
			id: DeterministicUUIDv7(0x200, 1), email: "invitee-pending@dev.memoh.ai",
			role: string(iampub.RoleMember), status: "PENDING",
			expiresAt: now.Add(7 * 24 * time.Hour), tokenSeed: "invite-pending",
		},
		{
			id: DeterministicUUIDv7(0x200, 2), email: "invitee-expired@dev.memoh.ai",
			role: string(iampub.RoleAdmin), status: "EXPIRED",
			expiresAt: now.Add(-48 * time.Hour), tokenSeed: "invite-expired",
		},
		{
			id: DeterministicUUIDv7(0x200, 3), email: "invitee-revoked@dev.memoh.ai",
			role: string(iampub.RoleMember), status: "REVOKED",
			expiresAt: now.Add(5 * 24 * time.Hour), tokenSeed: "invite-revoked",
		},
	}
	for i, inv := range fixtures {
		tok := DeriveDevStructuredSecret("mc_inv", inv.tokenSeed)
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_team_invitations
				(id, team_id, email_normalized, role, token_sha256, invited_by_user_id, status, expires_at, created_at)
			VALUES ($1, $2, lower(btrim($3)), $4, $5, $6, $7, $8, $9)
			ON CONFLICT DO NOTHING`,
			inv.id, DevTeamID, inv.email, inv.role, tok.SHA256Digest[:], FounderUserID, inv.status, inv.expiresAt,
			SeedBaseTimestamp.Add(-time.Duration(i+1)*time.Hour),
		); err != nil {
			return 0, fmt.Errorf("insert team invitation %s: %w", inv.email, err)
		}
	}
	return len(fixtures), nil
}

func seedIAMWaitlistEntries(ctx context.Context, tx pgx.Tx, now time.Time, useCasePrefix string) (int, error) {
	if _, err := tx.Exec(ctx, `SELECT set_config('app.team_id', '', true), set_config('app.global_tx', 'on', true)`); err != nil {
		return 0, fmt.Errorf("set waitlist admin scope: %w", err)
	}
	if useCasePrefix == "" {
		useCasePrefix = "Evaluating self-hosted Memoh workspace"
	}
	for i := range WaitlistSeedCount {
		id := DeterministicUUIDv7(0x300, uint32(i+1))
		email := fmt.Sprintf("waitlist-%02d@dev.memoh.ai", i+1)
		displayName := fmt.Sprintf("Waitlist Applicant %02d", i+1)
		useCase := fmt.Sprintf("%s batch %02d", useCasePrefix, i+1)
		locale := LocaleEnUS
		if i%3 == 0 {
			locale = LocaleZhCN
		}
		status, decidedBy, cooldown, permanentBlock, reason := waitlistRowState(i, now)
		createdAt := SeedBaseTimestamp.Add(-time.Duration(WaitlistSeedCount-i) * time.Hour)
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_waitlist_entries
				(id, email_normalized, display_name, use_case_note, locale, status, cooldown_until, permanent_block, decided_by_staff_id, decision_reason, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
			ON CONFLICT DO NOTHING`,
			id, email, displayName, useCase, locale, status, cooldown, permanentBlock, decidedBy, reason, createdAt,
		); err != nil {
			return 0, fmt.Errorf("insert waitlist entry %d: %w", i+1, err)
		}
	}
	return WaitlistSeedCount, nil
}

func waitlistRowState(idx int, now time.Time) (string, *uuid.UUID, *time.Time, bool, string) {
	switch {
	case idx < 24:
		return "WAITING", nil, nil, false, ""
	case idx < 30:
		staffID := SuperadminStaffID
		return "APPROVED", &staffID, nil, false, "Approved for developer preview cohort"
	case idx < 34:
		staffID := SuperadminStaffID
		return "CONVERTED", &staffID, nil, false, "Converted to active workspace account"
	case idx == WaitlistSeedCount-1:
		staffID := SuperadminStaffID
		return "REJECTED", &staffID, nil, true, "Disposable spam domain — permanently blocked"
	default:
		staffID := SuperadminStaffID
		cooldown := now.Add(24 * time.Hour)
		return "REJECTED", &staffID, &cooldown, false, "Deferred pending next capacity window"
	}
}

func seedIAMSecurityEvents(ctx context.Context, tx pgx.Tx) (int, error) {
	actions := []struct {
		actorType  string
		actorID    uuid.UUID
		teamID     *uuid.UUID
		action     string
		targetType string
		outcome    string
		reason     string
	}{
		{actorCustomer, FounderUserID, &DevTeamID, "iam.session.authenticated", "session", outcomeSuccess, ""},
		{actorCustomer, FounderUserID, &DevTeamID, "iam.otp.verify", "otp_challenge", outcomeSuccess, ""},
		{actorCustomer, FounderUserID, &DevTeamID, "iam.team_key.create", "team_api_key", outcomeSuccess, ""},
		{actorCustomer, FounderUserID, nil, "iam.pat.create", "personal_access_token", outcomeSuccess, ""},
		{actorCustomer, AdminUserID, &DevTeamID, "iam.invitation.create", "invitation", outcomeSuccess, ""},
		{"anonymous", uuid.Nil(), nil, "iam.otp.verify", "otp_challenge", "failure", "invalid_otp_code"},
		{actorCustomer, SuspendedUserID, nil, "iam.session.authenticated", "session", "denied", "user_suspended"},
	}

	for i := range SecurityEventSeedCount {
		spec := actions[i%len(actions)]
		id := DeterministicUUIDv7(0x400, uint32(i+1))
		var actorPtr *uuid.UUID
		if spec.actorID != uuid.Nil() {
			a := spec.actorID
			actorPtr = &a
		}
		targetID := fmt.Sprintf("target-%02d", i+1)
		occurredAt := SeedBaseTimestamp.Add(-time.Duration(SecurityEventSeedCount-i) * 20 * time.Minute)
		metaJSON := fmt.Sprintf(`{"seed_index":%d}`, i+1)
		requestID := DeterministicRequestID(0x401, uint32(i+1))
		traceID := DeterministicTraceID(0x402, uint32(i+1))
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_auth_security_events
				(id, occurred_at, actor_type, actor_id, context_team_id, action, target_type, target_id, outcome, ip_masked, user_agent_summary, reason, request_id, trace_id, metadata)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '127.0.0.1', 'Memoh Dev Seed', $10, $11, $12, $13::jsonb)
			ON CONFLICT (id) DO NOTHING`,
			id, occurredAt, spec.actorType, actorPtr, spec.teamID, spec.action, spec.targetType, targetID, spec.outcome, spec.reason, requestID, traceID, metaJSON,
		); err != nil {
			return 0, fmt.Errorf("insert security event %d: %w", i+1, err)
		}
	}
	return SecurityEventSeedCount, nil
}
