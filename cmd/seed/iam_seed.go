package main

import (
	"context"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	founderEmail   = "founder@dev.memoh.ai"
	founderName    = "Founder Dev"
	adminUserEmail = "admin@dev.memoh.ai"
	adminUserName  = "Team Admin"
	memberEmail    = "member@dev.memoh.ai"
	memberName     = "Team Member"
	suspendedEmail = "suspended@dev.memoh.ai"
	suspendedName  = "Suspended User"

	devTeamSlug       = "memoh-dev"
	devTeamName       = "Memoh Dev Team"
	freeTeamSlug      = "memoh-free"
	freeTeamName      = "Memoh Free Team"
	suspendedTeamSlug = "memoh-suspended"
	suspendedTeamName = "Memoh Suspended Team"
	deletingTeamSlug  = "memoh-deleting"
	deletingTeamName  = "Memoh Deleting Team"

	devStaffIssuer       = "local-dev"
	superadminEmail      = "superadmin@dev.memoh.ai"
	superadminName       = "Dev Superadmin"
	superadminSubject    = "dev-superadmin"
	opsStaffEmail        = "ops@dev.memoh.ai"
	opsStaffName         = "Dev Ops Staff"
	opsStaffSubject      = "dev-ops"
	readonlyStaffEmail   = "readonly@dev.memoh.ai"
	readonlyStaffName    = "Dev ReadOnly Staff"
	readonlyStaffSubject = "dev-readonly"

	devCredentialTTL = 365 * 24 * time.Hour
	waitlistSeedN    = 25
	securityEventN   = 28

	statusActive   = "ACTIVE"
	localeEnUS     = "en-US"
	localeZhCN     = "zh-CN"
	actorCustomer  = "customer"
	outcomeSuccess = "success"
)

var (
	founderUserID   = deterministicUUIDv7(0x000, 1)
	adminUserID     = deterministicUUIDv7(0x000, 2)
	memberUserID    = deterministicUUIDv7(0x000, 3)
	suspendedUserID = deterministicUUIDv7(0x000, 4)

	devTeamID       = deterministicUUIDv7(0x000, 0x10)
	freeTeamID      = deterministicUUIDv7(0x000, 0x11)
	suspendedTeamID = deterministicUUIDv7(0x000, 0x12)
	deletingTeamID  = deterministicUUIDv7(0x000, 0x13)

	superadminStaffID = deterministicUUIDv7(0x000, 0x20)
	opsStaffID        = deterministicUUIDv7(0x000, 0x21)
	readonlyStaffID   = deterministicUUIDv7(0x000, 0x22)

	founderSessionID    = deterministicUUIDv7(0x100, 1)
	activePATID         = deterministicUUIDv7(0x100, 0x11)
	revokedPATID        = deterministicUUIDv7(0x100, 0x12)
	activeTeamKeyID     = deterministicUUIDv7(0x100, 0x21)
	revokedTeamKeyID    = deterministicUUIDv7(0x100, 0x22)
	superadminSessionID = deterministicUUIDv7(0x100, 0x31)
	opsSessionID        = deterministicUUIDv7(0x100, 0x32)
	readonlySessionID   = deterministicUUIDv7(0x100, 0x33)

	seedBaseTimestamp = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	ownerPATScopes = []string{
		string(iampub.PermSelfRead),
		string(iampub.PermTeamRead),
		string(iampub.PermTeamWrite),
		string(iampub.PermMemberRead),
		string(iampub.PermMemberWrite),
		string(iampub.PermMemberManage),
		string(iampub.PermInvitationManage),
		string(iampub.PermTeamKeyManage),
	}

	ownerTeamKeyScopes = []string{
		string(iampub.PermTeamRead),
		string(iampub.PermTeamWrite),
		string(iampub.PermMemberRead),
		string(iampub.PermMemberWrite),
		string(iampub.PermMemberManage),
		string(iampub.PermInvitationManage),
		string(iampub.PermTeamKeyManage),
	}
)

type iamUserFixture struct {
	id          uuid.UUID
	email       string
	displayName string
	status      string
	locale      string
}

type iamTeamFixture struct {
	id          uuid.UUID
	slug        string
	displayName string
	status      string
	deleteAfter *time.Time
	createdBy   uuid.UUID
	members     []iamMemberFixture
}

type iamMemberFixture struct {
	userID uuid.UUID
	role   string
}

type iamStaffFixture struct {
	id          uuid.UUID
	subject     string
	email       string
	displayName string
	role        string
	sessionID   uuid.UUID
	sessionKey  string
}

type iamInvitationFixture struct {
	id        uuid.UUID
	email     string
	role      string
	status    string
	expiresAt time.Time
	tokenSeed string
}

type iamSeedSummary struct {
	founderID          uuid.UUID
	devTeamID          uuid.UUID
	superadminID       uuid.UUID
	customerSessionTok string
	patToken           string
	teamAPIKeyToken    string
	superadminToken    string
	opsToken           string
	readonlyToken      string
	users              int
	teams              int
	invitations        int
	waitlistEntries    int
	staffUsers         int
	teamAPIKeys        int
	pats               int
	securityEvents     int
}

func seedIAMFixtures(
	ctx context.Context,
	conns seedConns,
	profile seedProfile,
	credEnv string,
	now time.Time,
) (iamSeedSummary, error) {
	summary, err := seedIAMCoreApp(ctx, conns.app, profile, credEnv, now)
	if err != nil {
		return iamSeedSummary{}, err
	}
	if err := seedIAMAdminData(ctx, conns.adminRW, profile, now, &summary); err != nil {
		return iamSeedSummary{}, err
	}
	return summary, nil
}

func seedIAMCoreApp(
	ctx context.Context,
	appConn *pgx.Conn,
	profile seedProfile,
	credEnv string,
	now time.Time,
) (iamSeedSummary, error) {
	tx, err := appConn.Begin(ctx)
	if err != nil {
		return iamSeedSummary{}, fmt.Errorf("begin iam app tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	summary := iamSeedSummary{founderID: founderUserID, devTeamID: devTeamID}
	users := iamUsersForProfile(profile)
	for _, u := range users {
		if err := insertIAMUser(ctx, tx, u); err != nil {
			return iamSeedSummary{}, err
		}
	}
	summary.users = len(users)

	teams := iamTeamsForProfile(profile, now)
	for _, tm := range teams {
		if err := insertIAMTeamAndMembers(ctx, tx, tm); err != nil {
			return iamSeedSummary{}, err
		}
	}
	summary.teams = len(teams)

	if err := seedIAMCustomerCredentials(ctx, tx, profile, credEnv, now, &summary); err != nil {
		return iamSeedSummary{}, err
	}
	if profile == profileRich {
		invCount, err := seedIAMInvitations(ctx, tx, now)
		if err != nil {
			return iamSeedSummary{}, err
		}
		summary.invitations = invCount

		evCount, err := seedIAMSecurityEvents(ctx, tx)
		if err != nil {
			return iamSeedSummary{}, err
		}
		summary.securityEvents = evCount
	}

	if err := tx.Commit(ctx); err != nil {
		return iamSeedSummary{}, fmt.Errorf("commit iam app tx: %w", err)
	}
	return summary, nil
}

func seedIAMAdminData(
	ctx context.Context,
	adminConn *pgx.Conn,
	profile seedProfile,
	now time.Time,
	summary *iamSeedSummary,
) error {
	tx, err := adminConn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin iam admin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	staffList := iamStaffForProfile(profile)
	for _, st := range staffList {
		tok, err := insertIAMStaffAndSession(ctx, tx, st, now)
		if err != nil {
			return err
		}
		switch st.role {
		case iampub.StaffSuperadmin:
			summary.superadminID = st.id
			summary.superadminToken = tok
		case iampub.StaffOps:
			summary.opsToken = tok
		case iampub.StaffReadOnly:
			summary.readonlyToken = tok
		}
	}
	summary.staffUsers = len(staffList)

	if profile == profileRich {
		wlCount, err := seedIAMWaitlistEntries(ctx, tx, now)
		if err != nil {
			return err
		}
		summary.waitlistEntries = wlCount
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit iam admin tx: %w", err)
	}
	return nil
}

func iamUsersForProfile(profile seedProfile) []iamUserFixture {
	users := []iamUserFixture{
		{id: founderUserID, email: founderEmail, displayName: founderName, status: statusActive, locale: localeEnUS},
	}
	if profile == profileRich {
		users = append(users,
			iamUserFixture{id: adminUserID, email: adminUserEmail, displayName: adminUserName, status: statusActive, locale: localeEnUS},
			iamUserFixture{id: memberUserID, email: memberEmail, displayName: memberName, status: statusActive, locale: localeZhCN},
			iamUserFixture{id: suspendedUserID, email: suspendedEmail, displayName: suspendedName, status: "SUSPENDED", locale: localeEnUS},
		)
	}
	return users
}

func iamTeamsForProfile(profile seedProfile, now time.Time) []iamTeamFixture {
	devMembers := []iamMemberFixture{{userID: founderUserID, role: string(iampub.RoleOwner)}}
	if profile == profileRich {
		devMembers = append(devMembers,
			iamMemberFixture{userID: adminUserID, role: string(iampub.RoleAdmin)},
			iamMemberFixture{userID: memberUserID, role: string(iampub.RoleMember)},
		)
	}
	teams := []iamTeamFixture{
		{
			id: devTeamID, slug: devTeamSlug, displayName: devTeamName,
			status: statusActive, createdBy: founderUserID, members: devMembers,
		},
	}
	if profile == profileRich {
		deleteAfter := now.Add(7 * 24 * time.Hour)
		teams = append(teams,
			iamTeamFixture{
				id: freeTeamID, slug: freeTeamSlug, displayName: freeTeamName,
				status: statusActive, createdBy: founderUserID,
				members: []iamMemberFixture{
					{userID: founderUserID, role: string(iampub.RoleOwner)},
					{userID: memberUserID, role: string(iampub.RoleMember)},
				},
			},
			iamTeamFixture{
				id: suspendedTeamID, slug: suspendedTeamSlug, displayName: suspendedTeamName,
				status: "SUSPENDED", createdBy: founderUserID,
				members: []iamMemberFixture{{userID: founderUserID, role: string(iampub.RoleOwner)}},
			},
			iamTeamFixture{
				id: deletingTeamID, slug: deletingTeamSlug, displayName: deletingTeamName,
				status: "PENDING_DELETION", deleteAfter: &deleteAfter, createdBy: founderUserID,
				members: []iamMemberFixture{{userID: founderUserID, role: string(iampub.RoleOwner)}},
			},
		)
	}
	return teams
}

func iamStaffForProfile(profile seedProfile) []iamStaffFixture {
	staff := []iamStaffFixture{
		{
			id: superadminStaffID, subject: superadminSubject, email: superadminEmail,
			displayName: superadminName, role: iampub.StaffSuperadmin,
			sessionID: superadminSessionID, sessionKey: "staff-superadmin",
		},
	}
	if profile == profileRich {
		staff = append(staff,
			iamStaffFixture{
				id: opsStaffID, subject: opsStaffSubject, email: opsStaffEmail,
				displayName: opsStaffName, role: iampub.StaffOps,
				sessionID: opsSessionID, sessionKey: "staff-ops",
			},
			iamStaffFixture{
				id: readonlyStaffID, subject: readonlyStaffSubject, email: readonlyStaffEmail,
				displayName: readonlyStaffName, role: iampub.StaffReadOnly,
				sessionID: readonlySessionID, sessionKey: "staff-readonly",
			},
		)
	}
	return staff
}

func insertIAMUser(ctx context.Context, tx pgx.Tx, u iamUserFixture) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO iam_users (id, email, email_normalized, display_name, status, locale)
		VALUES ($1, $2, lower(btrim($2)), $3, $4, $5)
		ON CONFLICT DO NOTHING`,
		u.id, u.email, u.displayName, u.status, u.locale,
	)
	if err != nil {
		return fmt.Errorf("insert iam user %s: %w", u.email, err)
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
		INSERT INTO iam_teams (id, slug, display_name, status, delete_after, created_by)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT DO NOTHING`,
		tm.id, tm.slug, tm.displayName, tm.status, tm.deleteAfter, tm.createdBy,
	); err != nil {
		return fmt.Errorf("insert iam team %s: %w", tm.slug, err)
	}
	for _, m := range tm.members {
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_team_members (team_id, user_id, role)
			VALUES ($1, $2, $3)
			ON CONFLICT (team_id, user_id) DO NOTHING`,
			tm.id, m.userID, m.role,
		); err != nil {
			return fmt.Errorf("insert team member %s/%s: %w", tm.slug, m.userID, err)
		}
	}
	return nil
}

func seedIAMCustomerCredentials(
	ctx context.Context,
	tx pgx.Tx,
	profile seedProfile,
	credEnv string,
	now time.Time,
	summary *iamSeedSummary,
) error {
	expiresAt := now.Add(devCredentialTTL)

	custSess := deriveDevSessionSecret("customer-founder")
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_sessions (id, user_id, token_sha256, user_agent_summary, ip_masked, aal, created_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, 'Memoh Dev Seed', '127.0.0.1', 'AAL1', $4, $4, $5)
		ON CONFLICT DO NOTHING`,
		founderSessionID, founderUserID, custSess.sha256Digest[:], seedBaseTimestamp, expiresAt,
	); err != nil {
		return fmt.Errorf("insert founder session: %w", err)
	}
	summary.customerSessionTok = custSess.plaintext

	patSecret := deriveDevStructuredSecret("mc_pat_"+credEnv, "founder-primary")
	if err := insertPAT(ctx, tx, activePATID, "Dev CLI Token", patSecret, credEnv, expiresAt, nil); err != nil {
		return err
	}
	summary.patToken = patSecret.plaintext
	summary.pats = 1

	teamKeySecret := deriveDevStructuredSecret("mc_tk_"+credEnv, "memoh-dev-primary")
	if err := insertTeamAPIKey(ctx, tx, activeTeamKeyID, "Dev Primary API Key", teamKeySecret, credEnv, expiresAt, nil); err != nil {
		return err
	}
	summary.teamAPIKeyToken = teamKeySecret.plaintext
	summary.teamAPIKeys = 1

	if profile == profileRich {
		revokedAt := seedBaseTimestamp.Add(-24 * time.Hour)
		revokedPAT := deriveDevStructuredSecret("mc_pat_"+credEnv, "founder-revoked")
		if err := insertPAT(ctx, tx, revokedPATID, "Rotated Laptop Token", revokedPAT, credEnv, expiresAt, &revokedAt); err != nil {
			return err
		}
		summary.pats = 2

		revokedKey := deriveDevStructuredSecret("mc_tk_"+credEnv, "memoh-dev-revoked")
		if err := insertTeamAPIKey(ctx, tx, revokedTeamKeyID, "Legacy CI API Key", revokedKey, credEnv, expiresAt, &revokedAt); err != nil {
			return err
		}
		summary.teamAPIKeys = 2
	}
	return nil
}

func insertPAT(
	ctx context.Context,
	tx pgx.Tx,
	id uuid.UUID,
	name string,
	secret devStructuredSecret,
	credEnv string,
	expiresAt time.Time,
	revokedAt *time.Time,
) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO iam_personal_access_tokens
			(id, user_id, name, token_prefix, token_sha256, scopes, scoped_team_id, environment, expires_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9, $10)
		ON CONFLICT DO NOTHING`,
		id, founderUserID, name, secret.displayPrefix, secret.sha256Digest[:], ownerPATScopes, credEnv, expiresAt, revokedAt, seedBaseTimestamp,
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
	secret devStructuredSecret,
	credEnv string,
	expiresAt time.Time,
	revokedAt *time.Time,
) error {
	if _, err := tx.Exec(ctx, `SELECT set_config('app.team_id', $1, true)`, devTeamID.String()); err != nil {
		return fmt.Errorf("set team api key rls scope: %w", err)
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO iam_team_api_keys
			(id, team_id, name, key_prefix, token_sha256, scopes, environment, created_by_user_id, expires_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT DO NOTHING`,
		id, devTeamID, name, secret.displayPrefix, secret.sha256Digest[:], ownerTeamKeyScopes, credEnv, founderUserID, expiresAt, revokedAt, seedBaseTimestamp,
	)
	if err != nil {
		return fmt.Errorf("insert team api key %s: %w", name, err)
	}
	return nil
}

func insertIAMStaffAndSession(ctx context.Context, tx pgx.Tx, st iamStaffFixture, now time.Time) (string, error) {
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_staff_users (id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, status)
		VALUES ($1, $2, $3, lower(btrim($4)), $5, $6, false, 'ACTIVE')
		ON CONFLICT DO NOTHING`,
		st.id, devStaffIssuer, st.subject, st.email, st.displayName, st.role,
	); err != nil {
		return "", fmt.Errorf("insert staff user %s: %w", st.email, err)
	}
	sess := deriveDevSessionSecret(st.sessionKey)
	if _, err := tx.Exec(ctx, `
		INSERT INTO iam_staff_sessions (id, staff_user_id, token_sha256, is_break_glass, ip_masked, user_agent_summary, created_at, expires_at)
		VALUES ($1, $2, $3, false, '127.0.0.1', 'Memoh Dev Seed', $4, $5)
		ON CONFLICT DO NOTHING`,
		st.sessionID, st.id, sess.sha256Digest[:], seedBaseTimestamp, now.Add(devCredentialTTL),
	); err != nil {
		return "", fmt.Errorf("insert staff session %s: %w", st.email, err)
	}
	return sess.plaintext, nil
}

func seedIAMInvitations(ctx context.Context, tx pgx.Tx, now time.Time) (int, error) {
	if _, err := tx.Exec(ctx, `SELECT set_config('app.team_id', $1, true)`, devTeamID.String()); err != nil {
		return 0, fmt.Errorf("set invitation rls scope: %w", err)
	}
	fixtures := []iamInvitationFixture{
		{
			id: deterministicUUIDv7(0x200, 1), email: "invitee-pending@dev.memoh.ai",
			role: string(iampub.RoleMember), status: "PENDING",
			expiresAt: now.Add(7 * 24 * time.Hour), tokenSeed: "invite-pending",
		},
		{
			id: deterministicUUIDv7(0x200, 2), email: "invitee-expired@dev.memoh.ai",
			role: string(iampub.RoleAdmin), status: "EXPIRED",
			expiresAt: now.Add(-48 * time.Hour), tokenSeed: "invite-expired",
		},
		{
			id: deterministicUUIDv7(0x200, 3), email: "invitee-revoked@dev.memoh.ai",
			role: string(iampub.RoleMember), status: "REVOKED",
			expiresAt: now.Add(5 * 24 * time.Hour), tokenSeed: "invite-revoked",
		},
	}
	for i, inv := range fixtures {
		tok := deriveDevStructuredSecret("mc_inv", inv.tokenSeed)
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_team_invitations
				(id, team_id, email_normalized, role, token_sha256, invited_by_user_id, status, expires_at, created_at)
			VALUES ($1, $2, lower(btrim($3)), $4, $5, $6, $7, $8, $9)
			ON CONFLICT DO NOTHING`,
			inv.id, devTeamID, inv.email, inv.role, tok.sha256Digest[:], founderUserID, inv.status, inv.expiresAt,
			seedBaseTimestamp.Add(-time.Duration(i+1)*time.Hour),
		); err != nil {
			return 0, fmt.Errorf("insert team invitation %s: %w", inv.email, err)
		}
	}
	return len(fixtures), nil
}

func seedIAMWaitlistEntries(ctx context.Context, tx pgx.Tx, now time.Time) (int, error) {
	if _, err := tx.Exec(ctx, `SELECT set_config('app.team_id', '', true), set_config('app.global_tx', 'on', true)`); err != nil {
		return 0, fmt.Errorf("set waitlist admin scope: %w", err)
	}
	for i := range waitlistSeedN {
		id := deterministicUUIDv7(0x300, uint32(i+1))
		email := fmt.Sprintf("waitlist-%02d@dev.memoh.ai", i+1)
		displayName := fmt.Sprintf("Waitlist Applicant %02d", i+1)
		useCase := fmt.Sprintf("Evaluating self-hosted Memoh workspace batch %02d", i+1)
		locale := localeEnUS
		if i%3 == 0 {
			locale = localeZhCN
		}
		status, decidedBy, cooldown, reason := waitlistRowState(i, now)
		createdAt := seedBaseTimestamp.Add(-time.Duration(waitlistSeedN-i) * time.Hour)
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_waitlist_entries
				(id, email_normalized, display_name, use_case_note, locale, status, cooldown_until, decided_by_staff_id, decision_reason, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
			ON CONFLICT DO NOTHING`,
			id, email, displayName, useCase, locale, status, cooldown, decidedBy, reason, createdAt,
		); err != nil {
			return 0, fmt.Errorf("insert waitlist entry %d: %w", i+1, err)
		}
	}
	return waitlistSeedN, nil
}

func waitlistRowState(idx int, now time.Time) (string, *uuid.UUID, *time.Time, string) {
	switch {
	case idx < 11:
		return "WAITING", nil, nil, ""
	case idx < 19:
		staffID := superadminStaffID
		return "APPROVED", &staffID, nil, "Approved for developer preview cohort"
	default:
		staffID := superadminStaffID
		cooldown := now.Add(24 * time.Hour)
		return "REJECTED", &staffID, &cooldown, "Deferred pending next capacity window"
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
		{actorCustomer, founderUserID, &devTeamID, "iam.session.authenticated", "session", outcomeSuccess, ""},
		{actorCustomer, founderUserID, &devTeamID, "iam.otp.verify", "otp_challenge", outcomeSuccess, ""},
		{actorCustomer, founderUserID, &devTeamID, "iam.team_key.create", "team_api_key", outcomeSuccess, ""},
		{actorCustomer, founderUserID, nil, "iam.pat.create", "personal_access_token", outcomeSuccess, ""},
		{actorCustomer, adminUserID, &devTeamID, "iam.invitation.create", "invitation", outcomeSuccess, ""},
		{"anonymous", uuid.Nil(), nil, "iam.otp.verify", "otp_challenge", "failure", "invalid_otp_code"},
		{actorCustomer, suspendedUserID, nil, "iam.session.authenticated", "session", "denied", "user_suspended"},
	}

	for i := range securityEventN {
		spec := actions[i%len(actions)]
		id := deterministicUUIDv7(0x400, uint32(i+1))
		var actorPtr *uuid.UUID
		if spec.actorID != uuid.Nil() {
			a := spec.actorID
			actorPtr = &a
		}
		targetID := fmt.Sprintf("target-%02d", i+1)
		occurredAt := seedBaseTimestamp.Add(-time.Duration(securityEventN-i) * 20 * time.Minute)
		metaJSON := fmt.Sprintf(`{"seed_index":%d}`, i+1)
		if _, err := tx.Exec(ctx, `
			INSERT INTO iam_auth_security_events
				(id, occurred_at, actor_type, actor_id, context_team_id, action, target_type, target_id, outcome, ip_masked, user_agent_summary, reason, metadata)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '127.0.0.1', 'Memoh Dev Seed', $10, $11::jsonb)
			ON CONFLICT (id) DO NOTHING`,
			id, occurredAt, spec.actorType, actorPtr, spec.teamID, spec.action, spec.targetType, targetID, spec.outcome, spec.reason, metaJSON,
		); err != nil {
			return 0, fmt.Errorf("insert security event %d: %w", i+1, err)
		}
	}
	return securityEventN, nil
}

func hashEmailWithPepper(pepper []byte, email string) []byte {
	return crypto.HMACSHA256(pepper, email)
}
