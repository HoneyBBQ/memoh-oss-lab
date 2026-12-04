package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/e2e/harness"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/flags"
)

var inviteTokenPattern = regexp.MustCompile(`/teams/invites/([[:alnum:]_]+)`)

func TestIAMPostgres18RedisRiverSMTPIntegration(t *testing.T) {
	stack := harness.Start(t)
	stack.API.IAM.OTPMaxAttempts = 3
	stack.API.IAM.MaxTeamsPerUser = 4
	stack.API.IAM.CredentialEnvironment = iampub.EnvTest
	host, port, smtp := harness.StartSMTP(t)
	stack.API.Notifications.SMTP.Host, stack.API.Notifications.SMTP.Port = host, port
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(t.Context(), stack.Migrator); err != nil {
			t.Fatal(err)
		}
	}
	deps := harness.OpenAPI(t, stack.API)
	modes := flags.NewStore(nil)
	deps.Flags = modes
	migrator := harness.OpenMigrator(t, stack.Migrator)
	asm, err := bootstrap.Assemble(stack.API, deps)
	if err != nil {
		t.Fatal(err)
	}
	servers := bootstrap.NewHTTPServers(stack.API, asm, nil)
	public := httptest.NewTestServer(t, servers.Public.Handler)
	public.StartTLS()
	admin := httptest.NewTestServer(t, servers.Admin.Handler)
	admin.StartTLS()
	staffClient := harness.NewStaffClients(admin.Client(), admin.URL)
	harness.StartWorker(t, stack, bootstrap.AssembleWorkers)

	t.Run("admission_waitlist_approval_and_invite_bypass", func(t *testing.T) {
		assertIAMAdmissions(t, public, staffClient, smtp, deps.AdminROPool, deps.AdminRWPool, modes)
	})
	t.Run("otp_expiry_attempts_and_replay", func(t *testing.T) {
		assertOTPFailures(t, public, smtp, migrator, int(stack.API.IAM.OTPMaxAttempts))
	})
	t.Run("session_RLS_and_unrestricted_OSS_teams", func(t *testing.T) {
		assertIAMSessionAndRLS(t, public, smtp, deps.Pool, migrator)
	})
	t.Run("concurrent_team_limit_advisory_lock", func(t *testing.T) {
		assertConcurrentTeamCreationLimit(t, public, smtp, stack.API.IAM.MaxTeamsPerUser)
	})
	t.Run("team_key_and_PAT_authority", func(t *testing.T) {
		assertIAMMachineCredentials(t, public, smtp)
	})
}

func assertIAMAdmissions(t *testing.T, srv *httptest.Server, staff harness.StaffClients, smtp func() []string, adminRO, adminRW *db.Pool, flagsStore *flags.Store) {
	t.Helper()
	ctx := t.Context()
	owner := harness.NewBrowser(t, srv)
	const email = "waitlisted@example.com"
	setMode := func(mode iampub.AdmissionMode) {
		flagsStore.Replace([]flags.Rule{{Key: "iam.registration.mode", StringValue: new(string(mode))}})
	}
	t.Cleanup(func() { setMode(iampub.AdmissionOpen) })
	setMode(iampub.AdmissionWaitlist)
	first := harness.Challenge(t, owner, smtp, email, "")
	resp, err := owner.VerifyEmailOTP(ctx, connect.NewRequest(first))
	assertGatedOTP(t, owner, harness.Must(t, resp, err), iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_users`), 0)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_teams`), 0)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM sys_domain_events WHERE event_type = $1`, iampub.EventUserCreatedV1), 0)
	_, err = owner.GetMe(ctx, connect.NewRequest(&iamv1.GetMeRequest{}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, "")

	auth := harness.IssueStaffSession(t, adminRW, "ops-admissions@memoh.test", "OPS")
	waiting := connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{Statuses: []string{string(iampub.WaitlistWaiting)}, Reason: "integration test waitlist inspection"})
	waiting.Header().Set("Authorization", auth)
	listed, err := staff.ListWaitlistEntries(ctx, waiting)
	entries := harness.Must(t, listed, err).GetItems()
	if len(entries) != 1 || entries[0].GetEmail() != email {
		t.Fatal("verified signup did not create the expected WAITING entry")
	}
	approval := connect.NewRequest(&iamadminv1.ApproveWaitlistEntryRequest{EntryId: entries[0].GetId(), Reason: "Integration test approval"})
	approval.Header().Set("Authorization", auth)
	approved, err := staff.ApproveWaitlistEntry(ctx, approval)
	if harness.Must(t, approved, err).GetEntry().GetStatus() != string(iampub.WaitlistApproved) {
		t.Fatal("waitlist entry was not approved")
	}
	_, err = owner.VerifyEmailOTP(ctx, connect.NewRequest(first))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	enrolled := harness.Login(t, owner, smtp, email, "")
	ownerTeam := enrolled.GetActiveTeamId()
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_waitlist_entries WHERE email_normalized = $1 AND status = 'CONVERTED'`, email), 1)

	// A challenge issued while open must still obey the policy at verification time.
	const blocked = "not-invited@example.com"
	outsider := harness.NewBrowser(t, srv)
	setMode(iampub.AdmissionOpen)
	pending := harness.Challenge(t, outsider, smtp, blocked, "")
	setMode(iampub.AdmissionInviteOnly)
	denied, err := outsider.VerifyEmailOTP(ctx, connect.NewRequest(pending))
	assertGatedOTP(t, outsider, harness.Must(t, denied, err), iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED)
	_, err = outsider.SubmitWaitlist(ctx, connect.NewRequest(&iamv1.SubmitWaitlistRequest{Email: blocked}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeAdmissionDenied)
	// New uninvited OTP commands in INVITE_ONLY are opaque and deliver no usable challenge.
	sent, err := outsider.SendEmailOTP(ctx, connect.NewRequest(&iamv1.SendEmailOTPRequest{Email: blocked}))
	suppressed := harness.Must(t, sent, err)
	_, err = outsider.VerifyEmailOTP(ctx, connect.NewRequest(&iamv1.VerifyEmailOTPRequest{Email: blocked, ChallengeId: suppressed.GetChallengeId(), Code: pending.GetCode()}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_users`), 1)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_waitlist_entries`), 1)

	const invitedEmail = "invited@example.com"
	before := len(smtp())
	invite, err := owner.CreateTeamInvitation(ctx, harness.TeamRequest(ownerTeam, &iamv1.CreateTeamInvitationRequest{Email: invitedEmail, Role: string(iampub.RoleMember)}))
	invitationID := harness.Must(t, invite, err).GetInvitation().GetId()
	token := harness.WaitMail(t, smtp, before, invitedEmail, inviteTokenPattern)
	joined := harness.Login(t, harness.NewBrowser(t, srv), smtp, invitedEmail, token)
	if len(joined.GetTeams()) != 1 || joined.GetActiveTeamId() != ownerTeam || joined.GetTeams()[0].GetMember().GetRole() != string(iampub.RoleMember) {
		t.Fatal("invite bypass did not place the new user in only the invited team as MEMBER")
	}
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_users`), 2)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_teams`), 1)
	assertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_team_invitations WHERE id = $1 AND status = 'ACCEPTED'`, invitationID), 1)
	// Tightening admission is not a lock-out for existing users.
	existing := harness.Login(t, harness.NewBrowser(t, srv), smtp, email, "")
	if existing.GetUser().GetId() != enrolled.GetUser().GetId() || existing.GetActiveTeamId() != ownerTeam {
		t.Fatal("existing account changed after admission mode switch")
	}
}

func assertGatedOTP(t *testing.T, b harness.Browser, got *iamv1.VerifyEmailOTPResponse, outcome iamv1.OtpOutcome) {
	t.Helper()
	if got.GetOutcome() != outcome || got.GetUser() != nil || len(got.GetTeams()) != 0 || got.GetActiveTeamId() != "" || len(b.Cookies.Cookies(b.Origin)) != 0 {
		t.Fatalf("expected gated outcome %v without account/team/session, got %v", outcome, got.GetOutcome())
	}
}

func assertOTPFailures(t *testing.T, srv *httptest.Server, smtp func() []string, owner *pgx.Conn, maxAttempts int) {
	t.Helper()
	ctx := t.Context()
	browser := harness.NewBrowser(t, srv)
	expired := harness.Challenge(t, browser, smtp, "expired@example.com", "")
	// Backdate the challenge while preserving the constraint that it expires after creation.
	tag, err := owner.Exec(ctx, `UPDATE iam_otp_challenges SET expires_at = clock_timestamp() - interval '1 second', created_at = clock_timestamp() - interval '2 seconds' WHERE id = $1`, expired.GetChallengeId())
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("set the fixture challenge's expiry: %v (%d rows)", err, tag.RowsAffected())
	}
	_, err = browser.VerifyEmailOTP(ctx, connect.NewRequest(expired))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)

	locked := harness.Challenge(t, browser, smtp, "locked@example.com", "")
	wrong := proto.CloneOf(locked)
	if wrong.GetCode() == "000000" {
		wrong.Code = "111111"
	} else {
		wrong.Code = "000000"
	}
	for range maxAttempts {
		_, verifyErr := browser.VerifyEmailOTP(ctx, connect.NewRequest(wrong))
		harness.AssertCode(t, verifyErr, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	}
	_, err = browser.VerifyEmailOTP(ctx, connect.NewRequest(locked))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	assertCount(t, owner.QueryRow(ctx, `SELECT attempts FROM iam_otp_challenges WHERE id = $1`, locked.GetChallengeId()), maxAttempts)
	assertCount(t, owner.QueryRow(ctx, `SELECT count(*) FROM iam_users WHERE email IN ($1, $2)`, expired.GetEmail(), locked.GetEmail()), 0)

	used := harness.Challenge(t, browser, smtp, "replay@example.com", "")
	_ = harness.Complete(t, browser, used)
	replay := harness.NewBrowser(t, srv)
	_, err = replay.VerifyEmailOTP(ctx, connect.NewRequest(used))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	if len(replay.Cookies.Cookies(replay.Origin)) != 0 {
		t.Fatal("replayed OTP minted a session")
	}
}

func assertIAMSessionAndRLS(t *testing.T, srv *httptest.Server, smtp func() []string, pool *db.Pool, owner *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	browser := harness.NewBrowser(t, srv)
	alice := harness.Login(t, browser, smtp, "alice@example.com", "")
	bob := harness.Login(t, harness.NewBrowser(t, srv), smtp, "bob@example.com", "")
	team := alice.GetActiveTeamId()
	me, err := browser.GetMe(ctx, connect.NewRequest(&iamv1.GetMeRequest{}))
	if got := harness.Must(t, me, err).GetUser(); got.GetId() != alice.GetUser().GetId() || got.GetEmail() != "alice@example.com" {
		t.Fatal("GetMe returned a different customer")
	}
	list, err := browser.ListMyTeams(ctx, connect.NewRequest(&iamv1.ListMyTeamsRequest{}))
	items := harness.Must(t, list, err).GetItems()
	if len(items) != 1 || items[0].GetTeam().GetId() != team || items[0].GetMember().GetRole() != string(iampub.RoleOwner) {
		t.Fatal("ListMyTeams must return only Alice's initial OWNER membership")
	}
	current, err := browser.GetCurrentTeam(ctx, harness.TeamRequest(team, &iamv1.GetCurrentTeamRequest{}))
	if harness.Must(t, current, err).GetTeam().GetId() != team {
		t.Fatal("GetCurrentTeam returned the wrong team")
	}
	for _, requested := range []string{"", bob.GetActiveTeamId()} {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+iamv1connect.TeamServiceGetCurrentTeamProcedure, bytes.NewBufferString(`{}`))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Connect-Protocol-Version", "1")
		if requested != "" {
			req.Header.Set("X-Memoh-Team-Id", requested)
		}
		for _, cookie := range browser.Cookies.Cookies(browser.Origin) {
			req.AddCookie(cookie)
		}
		denied, doErr := srv.Client().Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		_ = denied.Body.Close()
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("team context %q: HTTP %d, want 403", requested, denied.StatusCode)
		}
	}
	const scopedCount = `SELECT count(*) FROM iam_teams WHERE id = $1`
	id, err := iampub.ParseTeamID(team)
	if err != nil {
		t.Fatal(err)
	}
	other, err := iampub.ParseTeamID(bob.GetActiveTeamId())
	if err != nil {
		t.Fatal(err)
	}
	assertCount(t, pool.RawPool().QueryRow(ctx, scopedCount, id.UUID()), 0)
	assertCount(t, owner.QueryRow(ctx, scopedCount, id.UUID()), 0) // Even the schema owner is subject to FORCE RLS.
	for _, scope := range []uuid.UUID{id.UUID(), other.UUID()} {
		tx, txErr := pool.RawPool().Begin(ctx)
		if txErr != nil {
			t.Fatal(txErr)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
		if _, execErr := tx.Exec(ctx, `SELECT set_config('app.team_id', $1, true)`, scope.String()); execErr != nil {
			t.Fatal(execErr)
		}
		want := 0
		if scope == id.UUID() {
			want = 1
		}
		assertCount(t, tx.QueryRow(ctx, scopedCount, id.UUID()), want)
		if rbErr := tx.Rollback(ctx); rbErr != nil {
			t.Fatal(rbErr)
		}
	}
	expected := map[string]bool{team: true}
	for _, slug := range []string{"alice-second", "alice-third", "alice-fourth"} {
		got, createErr := browser.CreateTeam(ctx, connect.NewRequest(&iamv1.CreateTeamRequest{Slug: slug, DisplayName: slug}))
		fresh := harness.Must(t, got, createErr).GetMembership()
		if fresh.GetTeam().GetSlug() != slug || fresh.GetMember().GetRole() != string(iampub.RoleOwner) || expected[fresh.GetTeam().GetId()] {
			t.Fatal("OSS team creation did not return a new owned team")
		}
		expected[fresh.GetTeam().GetId()] = true
	}
	if _, limitErr := browser.CreateTeam(ctx, connect.NewRequest(&iamv1.CreateTeamRequest{Slug: "alice-fifth", DisplayName: "alice-fifth"})); limitErr == nil {
		t.Fatal("expected fifth team to be rejected by MaxTeamsPerUser")
	} else {
		harness.AssertCode(t, limitErr, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
	}
	list, err = browser.ListMyTeams(ctx, connect.NewRequest(&iamv1.ListMyTeamsRequest{}))
	items = harness.Must(t, list, err).GetItems()
	if len(items) != len(expected) {
		t.Fatalf("OSS ListMyTeams count = %d, want %d", len(items), len(expected))
	}
	for _, item := range items {
		if !expected[item.GetTeam().GetId()] || item.GetMember().GetRole() != string(iampub.RoleOwner) {
			t.Fatal("OSS ListMyTeams returned an unexpected team")
		}
		delete(expected, item.GetTeam().GetId())
	}
	logout, err := browser.Logout(ctx, connect.NewRequest(&iamv1.LogoutRequest{}))
	_ = harness.Must(t, logout, err)
	if len(browser.Cookies.Cookies(browser.Origin)) != 0 {
		t.Fatal("Logout did not clear session cookie")
	}
}

func assertConcurrentTeamCreationLimit(t *testing.T, srv *httptest.Server, smtp func() []string, maxTeams int) {
	t.Helper()
	ctx := t.Context()
	browser := harness.NewBrowser(t, srv)
	_ = harness.Login(t, browser, smtp, "race-owner@example.com", "")

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Go(func() {
			slug := fmt.Sprintf("race-team-%d", i)
			_, err := browser.CreateTeam(ctx, connect.NewRequest(&iamv1.CreateTeamRequest{
				Slug: slug, DisplayName: slug,
			}))
			errs <- err
		})
	}
	wg.Wait()
	close(errs)

	var succeeded, limited int
	for err := range errs {
		if err == nil {
			succeeded++
			continue
		}
		harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
		limited++
	}
	wantSucceeded := maxTeams - 1
	if succeeded != wantSucceeded || limited != workers-wantSucceeded {
		t.Fatalf("concurrent CreateTeam: succeeded=%d (want %d), limited=%d (want %d)", succeeded, wantSucceeded, limited, workers-wantSucceeded)
	}
	list, err := browser.ListMyTeams(ctx, connect.NewRequest(&iamv1.ListMyTeamsRequest{}))
	items := harness.Must(t, list, err).GetItems()
	if len(items) != maxTeams {
		t.Fatalf("expected exactly %d owned teams after concurrent race, got %d", maxTeams, len(items))
	}
}

func assertIAMMachineCredentials(t *testing.T, srv *httptest.Server, smtp func() []string) {
	t.Helper()
	ctx := t.Context()
	owner := harness.NewBrowser(t, srv)
	manager := harness.NewBrowser(t, srv)
	team := harness.Login(t, owner, smtp, "key-owner@example.com", "").GetActiveTeamId()
	const managerEmail = "pat-admin@example.com"
	managerID := harness.Login(t, manager, smtp, managerEmail, "").GetUser().GetId()
	inviteAndAccept(t, owner, manager, team, managerEmail, string(iampub.RoleAdmin), smtp)

	rawKey, err := owner.CreateTeamAPIKey(ctx, harness.TeamRequest(team, &iamv1.CreateTeamAPIKeyRequest{Name: "test key", Scopes: []string{string(iampub.PermTeamRead), string(iampub.PermInvitationManage)}, Environment: "test"}))
	key := harness.Must(t, rawKey, err)
	rawPAT, err := manager.CreatePersonalAccessToken(ctx, connect.NewRequest(&iamv1.CreatePersonalAccessTokenRequest{Name: "test PAT", ScopedTeamId: team, Scopes: []string{string(iampub.PermTeamRead), string(iampub.PermInvitationManage)}, Environment: "test"}))
	pat := harness.Must(t, rawPAT, err)
	machine := harness.NewPublicClients(srv.Client(), srv.URL)
	read := func(token, team string) error {
		got, callErr := machine.GetCurrentTeam(ctx, machineRequest(token, team, &iamv1.GetCurrentTeamRequest{}))
		if callErr == nil && got.Msg.GetTeam().GetId() != team {
			t.Fatal("authenticated credential returned the wrong team")
		}
		return callErr
	}
	for _, cred := range []struct {
		token string
		kind  authctx.CredentialKind
	}{{key.GetRawKey(), authctx.CredentialTeamAPIKey}, {pat.GetRawToken(), authctx.CredentialPAT}} {
		if iampub.MachineCredentialKind(cred.token) != cred.kind {
			t.Fatal("issuer did not return a valid structured credential")
		}
		bad := corruptCredentialCRC(cred.token)
		if iampub.MachineCredentialKind(bad) != "" {
			t.Fatal("corrupted checksum still valid")
		}
		harness.AssertCode(t, read(bad, team), connect.CodeUnauthenticated, "auth.invalid_token")
		if readErr := read(cred.token, team); readErr != nil {
			t.Fatalf("fresh %s authentication failed: %v", cred.kind, readErr)
		}
	}
	// The manager can list members with a session, but the PAT was not given that scope.
	memberList, err := manager.ListTeamMembers(ctx, harness.TeamRequest(team, &iamv1.ListTeamMembersRequest{}))
	_ = harness.Must(t, memberList, err)
	_, err = machine.ListTeamMembers(ctx, machineRequest(pat.GetRawToken(), team, &iamv1.ListTeamMembersRequest{}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, "")
	inviteReq := &iamv1.CreateTeamInvitationRequest{Email: "pat-invited@example.com", Role: string(iampub.RoleMember)}
	_, err = machine.CreateTeamInvitation(ctx, machineRequest(key.GetRawKey(), team, inviteReq))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
	ownerInvite := &iamv1.CreateTeamInvitationRequest{Email: "pat-invited-owner@example.com", Role: string(iampub.RoleOwner)}
	_, err = machine.CreateTeamInvitation(ctx, machineRequest(pat.GetRawToken(), team, ownerInvite))
	harness.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeInvalidInput)
	invited, err := machine.CreateTeamInvitation(ctx, machineRequest(pat.GetRawToken(), team, inviteReq))
	if harness.Must(t, invited, err).GetInvitation().GetEmail() != "pat-invited@example.com" {
		t.Fatal("PAT with both invitation manage scope and ADMIN role did not create invitation")
	}

	const grace = 8 * time.Second
	rotatedKey, err := owner.RotateTeamAPIKey(ctx, harness.TeamRequest(team, &iamv1.RotateTeamAPIKeyRequest{KeyId: key.GetKey().GetId(), GraceSeconds: new(int32(grace / time.Second))}))
	keyNext := harness.Must(t, rotatedKey, err)
	rotatedPAT, err := manager.RotatePersonalAccessToken(ctx, connect.NewRequest(&iamv1.RotatePersonalAccessTokenRequest{TokenId: pat.GetToken().GetId(), GraceSeconds: new(int32(grace / time.Second))}))
	patNext := harness.Must(t, rotatedPAT, err)
	expires := time.Now().Add(grace)
	for _, token := range []string{key.GetRawKey(), keyNext.GetRawKey(), pat.GetRawToken(), patNext.GetRawToken()} {
		if readErr := read(token, team); readErr != nil {
			t.Fatalf("credential failed within rotation overlap: %v", readErr)
		}
	}
	demoted, err := owner.UpdateTeamMemberRole(ctx, harness.TeamRequest(team, &iamv1.UpdateTeamMemberRoleRequest{UserId: managerID, Role: string(iampub.RoleMember)}))
	if harness.Must(t, demoted, err).GetMember().GetRole() != string(iampub.RoleMember) {
		t.Fatal("manager was not demoted to MEMBER")
	}
	for _, token := range []string{pat.GetRawToken(), patNext.GetRawToken()} {
		_, err = machine.CreateTeamInvitation(ctx, machineRequest(token, team, &iamv1.CreateTeamInvitationRequest{Email: "demoted-invite@example.com", Role: string(iampub.RoleMember)}))
		harness.AssertCode(t, err, connect.CodePermissionDenied, "auth.forbidden")
		if readErr := read(token, team); readErr != nil {
			t.Fatalf("demotion should retain PAT team read: %v", readErr)
		}
	}
	memberPAT, err := manager.CreatePersonalAccessToken(ctx, connect.NewRequest(&iamv1.CreatePersonalAccessTokenRequest{
		Name: "member PAT", ScopedTeamId: team, Scopes: []string{string(iampub.PermTeamRead)}, Environment: "test",
	}))
	_, err = machine.CreateTeamInvitation(ctx, machineRequest(harness.Must(t, memberPAT, err).GetRawToken(), team, &iamv1.CreateTeamInvitationRequest{Email: "member-pat-invite@example.com", Role: string(iampub.RoleMember)}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, "auth.forbidden")

	harness.Eventually(t, "both credential rotation deadlines", func() bool { return !time.Now().Before(expires) })
	harness.AssertCode(t, read(key.GetRawKey(), team), connect.CodeUnauthenticated, "auth.invalid_token")
	harness.AssertCode(t, read(pat.GetRawToken(), team), connect.CodeUnauthenticated, "auth.invalid_token")
	for _, token := range []string{keyNext.GetRawKey(), patNext.GetRawToken()} {
		if readErr := read(token, team); readErr != nil {
			t.Fatalf("successor unexpectedly expired with predecessor: %v", readErr)
		}
	}
	revokedKey, err := owner.RevokeTeamAPIKey(ctx, harness.TeamRequest(team, &iamv1.RevokeTeamAPIKeyRequest{KeyId: keyNext.GetKey().GetId()}))
	_ = harness.Must(t, revokedKey, err)
	harness.AssertCode(t, read(keyNext.GetRawKey(), team), connect.CodeUnauthenticated, "auth.invalid_token")
	revokedPAT, err := manager.RevokePersonalAccessToken(ctx, connect.NewRequest(&iamv1.RevokePersonalAccessTokenRequest{TokenId: patNext.GetToken().GetId()}))
	_ = harness.Must(t, revokedPAT, err)
	harness.AssertCode(t, read(patNext.GetRawToken(), team), connect.CodeUnauthenticated, "auth.invalid_token")
}

func inviteAndAccept(t *testing.T, inviter, invitee harness.Browser, teamID, inviteeEmail, role string, smtp func() []string) {
	t.Helper()
	ctx := t.Context()
	before := len(smtp())
	invReq := harness.TeamRequest(teamID, &iamv1.CreateTeamInvitationRequest{Email: inviteeEmail, Role: role})
	invReq.Header().Set("Origin", inviter.Origin.String())
	invResp, err := inviter.CreateTeamInvitation(ctx, invReq)
	_ = harness.Must(t, invResp, err)
	token := harness.WaitMail(t, smtp, before, inviteeEmail, inviteTokenPattern)
	accReq := connect.NewRequest(&iamv1.AcceptInvitationRequest{InviteToken: token})
	accReq.Header().Set("Origin", invitee.Origin.String())
	accResp, err := invitee.AcceptInvitation(ctx, accReq)
	_ = harness.Must(t, accResp, err)
}

func machineRequest[T any](token, team string, msg *T) *connect.Request[T] {
	req := harness.TeamRequest(team, msg)
	req.Header().Set("Authorization", "Bearer "+token)
	return req
}

func assertCount(t *testing.T, row pgx.Row, want int) {
	t.Helper()
	var count int
	if err := row.Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("row count/value = %d, want %d", count, want)
	}
}

func corruptCredentialCRC(token string) string {
	last := "0"
	if token[len(token)-1] == '0' {
		last = "1"
	}
	return token[:len(token)-1] + last
}
