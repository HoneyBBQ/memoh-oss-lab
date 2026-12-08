package transport_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamauthzv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1/iamauthzv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestIAMConnectTransportRoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	ownerID := public.NewUserID()
	stepUpExp := now.Add(5 * time.Minute)
	stub := &stubTransportService{
		users:           []public.User{{ID: ownerID, Email: "ada@memoh.ai", DisplayName: "Ada Lovelace", CreatedAt: now}},
		teams:           make(map[public.TeamID]public.Team),
		stepUpExpiresAt: &stepUpExp,
	}
	h := transport.New(stub.services(nil), transport.Options{})

	var activeTeamUUID uuid.UUID
	activeActorUUID := ownerID.UUID()

	pubSrv := rpckittest.NewEdgeServer(
		t,
		h.RegisterPublic,
		rpckittest.WithPlane(commonv1.Plane_PLANE_CUSTOMER),
		rpckittest.WithAuthenticator(httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer owner-tok" {
				ac := authctxtest.Customer(activeActorUUID, activeTeamUUID, append(public.PermissionsForRole(public.RoleOwner), authctx.SelfRead)...)
				ac.SessionID = uuid.NewV7().String()
				return ac, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		})),
	)

	adminSrv := rpckittest.NewEdgeServer(
		t,
		h.RegisterAdmin,
		rpckittest.WithPlane(commonv1.Plane_PLANE_STAFF),
		rpckittest.WithHeaderAuth("Authorization", map[string]authctx.AuthContext{
			"Bearer staff-ro": authctxtest.Staff(uuid.NewV7(), public.StaffReadOnly, authctx.StaffReadOnly),
		}),
	)

	pubCli := pubSrv.ConnectClient()
	teamClient := iamv1connect.NewTeamServiceClient(pubCli)
	credClient := iamv1connect.NewCredentialServiceClient(pubCli)
	accountClient := iamv1connect.NewAccountServiceClient(pubCli)
	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.ConnectClient())

	ownerCtx := func() context.Context {
		ctx, info := connect.NewClientContext(t.Context())
		info.RequestHeader().Set("Authorization", "Bearer owner-tok")
		return ctx
	}
	ownerHeaderCtx := func() (context.Context, *connect.CallInfo) {
		ctx, info := connect.NewClientContext(t.Context())
		info.RequestHeader().Set("Authorization", "Bearer owner-tok")
		return ctx, info
	}

	createResp, err := teamClient.CreateTeam(ownerCtx(), &iamv1.CreateTeamRequest{Slug: "ada-labs", DisplayName: "Ada Labs"})
	if err != nil {
		t.Fatalf("CreateTeam failed: %v", err)
	}
	parsedTeamID, err := public.ParseTeamID(createResp.GetMembership().GetTeam().GetId())
	if err != nil {
		t.Fatalf("ParseTeamID: %v", err)
	}
	activeTeamUUID = parsedTeamID.UUID()

	getCtx, getInfo := ownerHeaderCtx()
	getResp, err := teamClient.GetCurrentTeam(getCtx, &iamv1.GetCurrentTeamRequest{})
	if err != nil || getResp.GetTeam().GetId() != parsedTeamID.String() ||
		getResp.GetMyRole() != string(public.RoleOwner) ||
		!slices.Contains(getResp.GetPermissions(), string(public.PermTeamWrite)) ||
		getInfo.ResponseHeader().Get("Cache-Control") != "no-store" {
		t.Fatalf("GetCurrentTeam failed: resp=%+v err=%v", getResp, err)
	}

	// GetMe returns step_up_expires_at with no-store header.
	meCtx, meInfo := ownerHeaderCtx()
	meResp, err := accountClient.GetMe(meCtx, &iamv1.GetMeRequest{})
	if err != nil || meResp.GetUser().GetId() != ownerID.String() ||
		meResp.GetStepUpExpiresAt() == nil || !meResp.GetStepUpExpiresAt().AsTime().Equal(stepUpExp) ||
		meInfo.ResponseHeader().Get("Cache-Control") != "no-store" {
		t.Fatalf("GetMe failed: resp=%+v err=%v", meResp, err)
	}

	// AbortPendingEmailChange succeeds for authenticated browser session.
	if _, abortErr := accountClient.AbortPendingEmailChange(ownerCtx(), &iamv1.AbortPendingEmailChangeRequest{}); abortErr != nil || !stub.abortedChange {
		t.Fatalf("AbortPendingEmailChange failed: aborted=%v err=%v", stub.abortedChange, abortErr)
	}

	// ListMyTeams forwards optional status filters.
	myTeamsResp, err := teamClient.ListMyTeams(ownerCtx(), &iamv1.ListMyTeamsRequest{Statuses: []string{"active"}})
	if err != nil || len(myTeamsResp.GetItems()) != 1 || len(stub.lastMyStatuses) != 1 || stub.lastMyStatuses[0] != public.TeamActive {
		t.Fatalf("ListMyTeams failed: resp=%+v statuses=%v err=%v", myTeamsResp, stub.lastMyStatuses, err)
	}

	// Paginated ListTeamMembers (with hydrated email/display_name/user_status), ListTeamInvitations, ResendTeamInvitation, ListTeamAPIKeys, ListPersonalAccessTokens.
	memResp, err := teamClient.ListTeamMembers(ownerCtx(), &iamv1.ListTeamMembersRequest{Roles: []string{"OWNER"}, Query: "ada", Limit: 25, PageToken: "tok-1"})
	if err != nil || memResp.GetNextPageToken() != "next-members" || stub.lastMembersIn.PageToken != "tok-1" || stub.lastMembersIn.Query != "ada" ||
		len(memResp.GetItems()) != 1 || memResp.GetItems()[0].GetEmail() != "ada@memoh.ai" ||
		memResp.GetItems()[0].GetDisplayName() != "Ada Lovelace" || memResp.GetItems()[0].GetUserStatus() != string(public.UserActive) {
		t.Fatalf("ListTeamMembers failed: resp=%+v in=%+v err=%v", memResp, stub.lastMembersIn, err)
	}

	resendID := uuid.NewV7()
	resendResp, err := teamClient.ResendTeamInvitation(ownerCtx(), &iamv1.ResendTeamInvitationRequest{InvitationId: resendID.String()})
	if err != nil || resendResp.GetInvitation().GetId() != resendID.String() || stub.resentInviteID != resendID {
		t.Fatalf("ResendTeamInvitation failed: resp=%+v err=%v", resendResp, err)
	}

	invResp, err := teamClient.ListTeamInvitations(ownerCtx(), &iamv1.ListTeamInvitationsRequest{Statuses: []string{"PENDING"}, Query: "guest", Limit: 15, PageToken: "tok-2"})
	if err != nil || invResp.GetNextPageToken() != "next-invites" || stub.lastInvitesIn.PageToken != "tok-2" {
		t.Fatalf("ListTeamInvitations failed: resp=%+v in=%+v err=%v", invResp, stub.lastInvitesIn, err)
	}

	keyResp, err := credClient.ListTeamAPIKeys(ownerCtx(), &iamv1.ListTeamAPIKeysRequest{Statuses: []string{"ACTIVE"}, Environment: "live", Query: "CI", Limit: 20, PageToken: "tok-3"})
	if err != nil || keyResp.GetNextPageToken() != "next-keys" || stub.lastTeamKeysIn.Environment != "live" || stub.lastTeamKeysIn.PageToken != "tok-3" {
		t.Fatalf("ListTeamAPIKeys failed: resp=%+v in=%+v err=%v", keyResp, stub.lastTeamKeysIn, err)
	}

	patResp, err := credClient.ListPersonalAccessTokens(ownerCtx(), &iamv1.ListPersonalAccessTokensRequest{Statuses: []string{"ACTIVE"}, Environment: "live", ScopedTeamId: parsedTeamID.String(), Query: "CLI", Limit: 10, PageToken: "tok-4"})
	if err != nil || patResp.GetNextPageToken() != "next-pats" || stub.lastPATsIn.ScopedTeamID == nil || *stub.lastPATsIn.ScopedTeamID != parsedTeamID {
		t.Fatalf("ListPersonalAccessTokens failed: resp=%+v in=%+v err=%v", patResp, stub.lastPATsIn, err)
	}

	// UpdateTeam updates display_name and slug.
	newName, newSlug := "Ada Research", "ada-research"
	updateResp, err := teamClient.UpdateTeam(ownerCtx(), &iamv1.UpdateTeamRequest{DisplayName: &newName, Slug: &newSlug})
	if err != nil || updateResp.GetTeam().GetDisplayName() != "Ada Research" || updateResp.GetTeam().GetSlug() != "ada-research" {
		t.Fatalf("UpdateTeam failed: resp=%+v err=%v", updateResp, err)
	}

	// InspectInvitation works publicly with no-store header and masked email.
	inspectCtx, inspectInfo := connect.NewClientContext(t.Context())
	inspectResp, err := teamClient.InspectInvitation(inspectCtx, &iamv1.InspectInvitationRequest{Token: "mc_inv_demo"})
	if err != nil || inspectResp.GetMaskedEmail() != "b***@example.com" || inspectInfo.ResponseHeader().Get("Cache-Control") != "no-store" {
		t.Fatalf("InspectInvitation failed: resp=%+v err=%v", inspectResp, err)
	}

	// DeclineInvitation succeeds for authenticated customer.
	if _, decErr := teamClient.DeclineInvitation(ownerCtx(), &iamv1.DeclineInvitationRequest{Token: "mc_inv_decline"}); decErr != nil || stub.declinedToken != "mc_inv_decline" {
		t.Fatalf("DeclineInvitation failed: token=%q err=%v", stub.declinedToken, decErr)
	}

	// GetPendingEmailChange returns nil pending when absent, and structured pending when present.
	pendingCtx, pendingInfo := ownerHeaderCtx()
	emptyPending, err := accountClient.GetPendingEmailChange(pendingCtx, &iamv1.GetPendingEmailChangeRequest{})
	if err != nil || emptyPending.GetPending() != nil || pendingInfo.ResponseHeader().Get("Cache-Control") != "no-store" {
		t.Fatalf("empty GetPendingEmailChange failed: resp=%+v err=%v", emptyPending, err)
	}
	changeID := uuid.NewV7()
	stub.pendingChange = &public.PendingEmailChange{
		RequestID: changeID, NewEmail: "new@memoh.ai", RequiresOldEmailConfirm: true,
		ExpiresAt: now.Add(20 * time.Minute), CreatedAt: now,
	}
	gotPending, err := accountClient.GetPendingEmailChange(ownerCtx(), &iamv1.GetPendingEmailChangeRequest{})
	if err != nil || gotPending.GetPending().GetRequestId() != changeID.String() || gotPending.GetPending().GetNewEmail() != "new@memoh.ai" || !gotPending.GetPending().GetRequiresOldEmailConfirm() {
		t.Fatalf("populated GetPendingEmailChange failed: resp=%+v err=%v", gotPending, err)
	}

	// Staff memoh.iam.admin.v1.AccountService.ListUsers returns provisioned users and next_page_token.
	listCtx, listInfo := connect.NewClientContext(t.Context())
	listInfo.RequestHeader().Set("Authorization", "Bearer staff-ro")
	listResp, err := adminAccountClient.ListUsers(listCtx, &iamadminv1.ListUsersRequest{Statuses: []string{"ACTIVE"}, Query: "ada", Limit: 10, PageToken: "u-1"})
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(listResp.GetItems()) != 1 || listResp.GetItems()[0].GetEmail() != "ada@memoh.ai" || listResp.GetNextPageToken() != "next-users" || stub.lastListUsersIn.Cursor != "u-1" {
		t.Fatalf("unexpected ListUsers response: %+v in=%+v", listResp, stub.lastListUsersIn)
	}
}

func TestIAMAuthCookieFlagsAndTypedAdmissionOutcomes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		outcome public.LoginOutcome
		want    iamv1.OtpOutcome
		tls     bool
	}{
		{"secure", public.LoginAuthenticated, iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED, true},
		{"localhost exception", public.LoginAuthenticated, iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED, false},
		{"mfa required", public.LoginMFARequired, iamv1.OtpOutcome_OTP_OUTCOME_MFA_REQUIRED, false},
		{"waitlist", public.LoginWaitlistRequired, iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED, false},
		{"invite required", public.LoginInviteRequired, iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
			user := public.User{ID: public.NewUserID()}
			membership := public.Membership{Team: public.Team{ID: public.NewTeamID()}}
			stub := &stubTransportService{loginResult: public.LoginResult{
				Outcome: tc.outcome, User: user, Teams: []public.Membership{membership},
				Session: public.Session{ID: uuid.NewV4(), ExpiresAt: expires}, SessionToken: strings.Repeat("X", public.SessionTokenLength),
				MFATicket: "mc_mfa_tok", MFAMethods: []string{"totp", "passkey"},
			}}
			h := transport.New(stub.services(nil), transport.Options{})

			// Verify wide-event auth backfill directly on AuthHandler.VerifyEmailOTP for authenticated outcome.
			if tc.outcome == public.LoginAuthenticated {
				ctx, we := telemetry.NewWideEvent(httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: !tc.tls}))
				if _, weErr := h.Auth.VerifyEmailOTP(ctx, &iamv1.VerifyEmailOTPRequest{ChallengeId: uuid.NewV4().String()}); weErr != nil {
					t.Fatalf("direct VerifyEmailOTP failed: %v", weErr)
				}
				attrs, _ := we.Snapshot()
				if attrs["plane"] != string(authctx.PlaneCustomer) || attrs["actor_id"] != user.ID.UUID().String() || attrs["team_id"] != membership.Team.ID.UUID().String() {
					t.Fatalf("wide event auth was not backfilled with canonical UUIDs: %+v", attrs)
				}
			}

			edgeCfg := httpkit.DefaultEdgeConfig()
			edgeCfg.AllowLocalPlainHTTP = !tc.tls
			srvOpts := []rpckittest.Option{
				rpckittest.WithPlane(commonv1.Plane_PLANE_CUSTOMER),
				rpckittest.WithEdgeConfig(edgeCfg),
				rpckittest.WithAuthenticator(httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
					if r.Header.Get("Cookie") != "" {
						ac := authctxtest.Customer(user.ID.UUID(), uuid.Nil())
						ac.SessionID = stub.loginResult.Session.ID.String()
						return ac, nil
					}
					return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
				})),
			}
			if tc.tls {
				srvOpts = append(srvOpts, rpckittest.WithTLS())
			}
			srv := rpckittest.NewEdgeServer(t, h.RegisterPublic, srvOpts...)
			client := iamv1connect.NewAuthServiceClient(srv.ConnectClient())
			verifyCtx, verifyInfo := connect.NewClientContext(t.Context())
			resp, err := client.VerifyEmailOTP(verifyCtx, &iamv1.VerifyEmailOTPRequest{ChallengeId: uuid.NewV4().String()})
			if err != nil || resp.GetOutcome() != tc.want || verifyInfo.ResponseHeader().Get("Cache-Control") != "no-store" {
				t.Fatalf("VerifyEmailOTP response=%v error=%v", resp, err)
			}
			if tc.outcome == public.LoginMFARequired {
				if resp.GetMfaTicket() != "mc_mfa_tok" || len(resp.GetMfaMethods()) != 2 || verifyInfo.ResponseHeader().Get("Set-Cookie") != "" {
					t.Fatalf("unexpected MFA_REQUIRED response: %+v", resp)
				}
				return
			}
			if tc.outcome != public.LoginAuthenticated {
				if verifyInfo.ResponseHeader().Get("Set-Cookie") != "" || resp.GetUser() != nil || len(resp.GetTeams()) != 0 || resp.GetActiveTeamId() != "" {
					t.Fatal("denied login response exposed identity or session")
				}
				return
			}
			if resp.GetUser().GetId() != user.ID.String() || resp.GetActiveTeamId() != membership.Team.ID.String() || len(resp.GetTeams()) != 1 {
				t.Fatal("authenticated login did not return the user and active team")
			}
			if strings.Contains(resp.String(), stub.loginResult.SessionToken) {
				t.Fatal("browser session token was serialized in the protobuf body")
			}
			cookies := (&http.Response{Header: http.Header{httpkit.HeaderSetCookie: verifyInfo.ResponseHeader().Values(httpkit.HeaderSetCookie)}}).Cookies()
			wantName := "memoh_sid"
			if tc.tls {
				wantName = "__Host-memoh_sid"
			}
			if len(cookies) == 0 {
				t.Fatal("authenticated response did not set a cookie")
			}
			cookie := cookies[0]
			if cookie.Name != wantName || cookie.Value != stub.loginResult.SessionToken || cookie.Secure != tc.tls || !cookie.HttpOnly ||
				cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" || !cookie.Expires.Equal(expires) {
				t.Fatal("session cookie flags or scope incorrect")
			}
			logoutCtx, logoutInfo := connect.NewClientContext(t.Context())
			logoutInfo.RequestHeader().Set("Cookie", cookie.Name+"="+cookie.Value)
			if _, err := client.Logout(logoutCtx, &iamv1.LogoutRequest{}); err != nil {
				t.Fatal(err)
			}
			cleared := (&http.Response{Header: http.Header{httpkit.HeaderSetCookie: logoutInfo.ResponseHeader().Values(httpkit.HeaderSetCookie)}}).Cookies()
			if len(cleared) == 0 || cleared[0].Name != wantName || cleared[0].Value != "" || cleared[0].MaxAge != -1 || cleared[0].Secure != tc.tls {
				t.Fatal("Logout did not expire the same browser cookie")
			}
			if !tc.tls && (len(cleared) != 2 || cleared[1].Name != "__Host-memoh_sid" || !cleared[1].Secure || cleared[1].MaxAge != -1) {
				t.Fatal("local Logout did not expire an existing secure cookie")
			}
		})
	}
}

func TestAdminAndInternalIAMTransportRoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	teamID := public.NewTeamID()
	userID := public.NewUserID()
	staffID := uuid.NewV7()
	stub := &stubTransportService{
		users: []public.User{{ID: userID, Email: "alice@example.com", DisplayName: "Alice", Status: public.UserActive, CreatedAt: now}},
		teams: map[public.TeamID]public.Team{
			teamID: {ID: teamID, Slug: "ops", DisplayName: "Ops", CreatedBy: userID, Status: public.TeamActive, CreatedAt: now},
		},
		staffUsers: []public.StaffUser{{
			ID: staffID, Email: "ops@memoh.ai", DisplayName: "Ops Staff", Role: public.StaffOps,
			Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now,
		}},
		breakGlassResult: public.StaffLogin{
			Staff:     public.StaffUser{ID: staffID, Email: "bg@memoh.ai", Role: public.StaffSuperadmin, IsBreakGlass: true},
			Token:     strings.Repeat("S", public.SessionTokenLength),
			ExpiresAt: now.Add(time.Hour),
		},
		waitlistDecider: staffID,
	}
	h := transport.New(stub.services(nil), transport.Options{})

	// Verify BreakGlassLogin backfills wide-event auth with canonical raw staff UUID while returning stf_... TypeID on the wire.
	bgCtx, we := telemetry.NewWideEvent(httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: true}))
	bgResp, err := h.AdminStaff.BreakGlassLogin(bgCtx, &iamadminv1.BreakGlassLoginRequest{
		Email: "bg@memoh.ai", EmergencyToken: "tok", Reason: "outage",
	})
	if err != nil || bgResp.GetStaff().GetId() != public.FormatStaffID(staffID) {
		t.Fatalf("BreakGlassLogin failed: resp=%+v err=%v", bgResp, err)
	}
	bgAttrs, _ := we.Snapshot()
	if bgAttrs["plane"] != string(authctx.PlaneStaff) || bgAttrs["actor_id"] != staffID.String() {
		t.Fatalf("BreakGlassLogin did not backfill wide-event auth with canonical UUID: %+v", bgAttrs)
	}

	internalSecret := config.NewSecret("test-internal-secret")
	internalReg, internalRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL, rpckit.NewInternalServerInterceptor(internalSecret)), httpkit.NewRouter()
	h.RegisterInternal(internalReg, internalRouter)

	adminActorID := uuid.NewV7()
	adminSessionID := uuid.NewV7()
	staffOps := authctxtest.Staff(adminActorID, public.StaffOps, public.StaffPermissions(public.StaffOps)...)
	staffOps.SessionID = adminSessionID.String()
	staffSuper := authctxtest.Staff(adminActorID, public.StaffSuperadmin, public.StaffPermissions(public.StaffSuperadmin)...)
	staffSuper.SessionID = adminSessionID.String()
	adminSrv := rpckittest.NewEdgeServer(
		t,
		h.RegisterAdmin,
		rpckittest.WithPlane(commonv1.Plane_PLANE_STAFF),
		rpckittest.WithAuthenticator(httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("X-Test-Role") == public.StaffOps {
				return staffOps, nil
			}
			return staffSuper, nil
		})),
	)

	internalSrv := httptest.NewTestServer(t, httpkit.InternalEdgeMiddleware(internalRouter, nil))
	internalSrv.Start()

	adminCli := adminSrv.ConnectClient()
	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminCli)
	adminAuthClient := iamadminv1connect.NewAuthServiceClient(adminCli)
	adminStaffClient := iamadminv1connect.NewStaffServiceClient(adminCli)
	adminTeamClient := iamadminv1connect.NewTeamServiceClient(adminCli)
	internalClient := iamauthzv1connect.NewAuthzServiceClient(rpckit.NewClient(internalSrv.Client(), internalSrv.URL))

	// GetUser rejects neither/both and accepts TypeID, raw UUID, or email.
	_, getErr := adminAccountClient.GetUser(t.Context(), &iamadminv1.GetUserRequest{})
	rpckittest.RequireCode(t, getErr, connect.CodeInvalidArgument, "")
	_, getErr = adminAccountClient.GetUser(t.Context(), &iamadminv1.GetUserRequest{UserId: userID.String(), Email: "alice@example.com"})
	rpckittest.RequireCode(t, getErr, connect.CodeInvalidArgument, "")
	gotUserByTypeID, err := adminAccountClient.GetUser(t.Context(), &iamadminv1.GetUserRequest{UserId: userID.String()})
	if err != nil || gotUserByTypeID.GetUser().GetId() != userID.String() || stub.lastGetUserIn.UserID == nil || *stub.lastGetUserIn.UserID != userID {
		t.Fatalf("GetUser by TypeID failed: resp=%+v err=%v", gotUserByTypeID, err)
	}
	gotUserByUUID, err := adminAccountClient.GetUser(t.Context(), &iamadminv1.GetUserRequest{UserId: userID.UUID().String()})
	if err != nil || gotUserByUUID.GetUser().GetId() != userID.String() || stub.lastGetUserIn.UserID == nil || *stub.lastGetUserIn.UserID != userID {
		t.Fatalf("GetUser by raw UUID failed: resp=%+v err=%v", gotUserByUUID, err)
	}
	gotUserByEmail, err := adminAccountClient.GetUser(t.Context(), &iamadminv1.GetUserRequest{Email: "alice@example.com"})
	if err != nil || gotUserByEmail.GetUser().GetEmail() != "alice@example.com" || stub.lastGetUserIn.Email != "alice@example.com" {
		t.Fatalf("GetUser by email failed: resp=%+v err=%v", gotUserByEmail, err)
	}

	// memoh.iam.admin.v1.TeamService RPCs.
	teamsResp, err := adminTeamClient.ListTeams(t.Context(), &iamadminv1.ListTeamsRequest{Statuses: []string{"ACTIVE"}, Query: "ops", Limit: 25, PageToken: "t-1"})
	if err != nil || len(teamsResp.GetItems()) != 1 || teamsResp.GetNextPageToken() != "next-teams" || stub.lastListTeamsIn.Query != "ops" || stub.lastListTeamsIn.Cursor != "t-1" {
		t.Fatalf("ListTeams failed: resp=%+v err=%v", teamsResp, err)
	}
	getResp, err := adminTeamClient.GetTeam(t.Context(), &iamadminv1.GetTeamRequest{TeamId: teamID.String()})
	if err != nil || getResp.GetTeam().GetId() != teamID.String() {
		t.Fatalf("GetTeam failed: resp=%+v err=%v", getResp, err)
	}
	memResp, err := adminTeamClient.ListTeamMembers(t.Context(), &iamadminv1.ListTeamMembersRequest{TeamId: teamID.String(), Limit: 10})
	if err != nil || len(memResp.GetItems()) != 1 ||
		memResp.GetItems()[0].GetEmail() != "alice@example.com" ||
		memResp.GetItems()[0].GetDisplayName() != "Alice" ||
		memResp.GetItems()[0].GetUserStatus() != string(public.UserActive) ||
		memResp.GetNextPageToken() != "next-members" {
		t.Fatalf("ListTeamMembers failed: resp=%+v err=%v", memResp, err)
	}
	userTeamsResp, err := adminAccountClient.ListUserTeams(t.Context(), &iamadminv1.ListUserTeamsRequest{UserId: userID.String(), Limit: 10})
	if err != nil || len(userTeamsResp.GetItems()) != 1 || userTeamsResp.GetNextPageToken() != "next-user-teams" {
		t.Fatalf("ListUserTeams failed: resp=%+v err=%v", userTeamsResp, err)
	}
	suspResp, err := adminTeamClient.SuspendTeam(t.Context(), &iamadminv1.SuspendTeamRequest{TeamId: teamID.String(), Reason: "policy breach"})
	if err != nil || suspResp.GetTeam().GetStatus() != string(public.TeamSuspended) {
		t.Fatalf("SuspendTeam failed: resp=%+v err=%v", suspResp, err)
	}
	unsuspResp, err := adminTeamClient.UnsuspendTeam(t.Context(), &iamadminv1.UnsuspendTeamRequest{TeamId: teamID.String(), Reason: "cleared review"})
	if err != nil || unsuspResp.GetTeam().GetStatus() != string(public.TeamActive) {
		t.Fatalf("UnsuspendTeam failed: resp=%+v err=%v", unsuspResp, err)
	}

	// memoh.iam.admin.v1.AccountService mutations.
	suspUser, err := adminAccountClient.SuspendUser(t.Context(), &iamadminv1.SuspendUserRequest{UserId: userID.String(), Reason: "abuse report"})
	if err != nil || suspUser.GetRevokedSessions() != 2 || suspUser.GetUser().GetStatus() != string(public.UserSuspended) {
		t.Fatalf("SuspendUser failed: resp=%+v err=%v", suspUser, err)
	}
	if _, unsuspendErr := adminAccountClient.UnsuspendUser(t.Context(), &iamadminv1.UnsuspendUserRequest{UserId: userID.String(), Reason: "appeal granted"}); unsuspendErr != nil {
		t.Fatalf("UnsuspendUser failed: %v", unsuspendErr)
	}
	revSess, err := adminAccountClient.RevokeUserSessions(t.Context(), &iamadminv1.RevokeUserSessionsRequest{UserId: userID.String(), Reason: "manual reset"})
	if err != nil || revSess.GetRevokedSessions() != 3 {
		t.Fatalf("RevokeUserSessions failed: resp=%+v err=%v", revSess, err)
	}

	// memoh.iam.admin.v1.AuthService security events & waitlist canonical TypeIDs.
	secEvts, err := adminAuthClient.ListAuthSecurityEvents(t.Context(), &iamadminv1.ListAuthSecurityEventsRequest{
		ActorId: public.FormatStaffID(staffID), RequestId: "req_01jabcdef", TraceId: "0123456789abcdef0123456789abcdef", Limit: 10,
	})
	if err != nil || len(secEvts.GetItems()) != 1 || secEvts.GetNextPageToken() != "next-sec" ||
		!strings.HasPrefix(secEvts.GetItems()[0].GetActorId(), "stf_") ||
		!strings.HasPrefix(secEvts.GetItems()[0].GetImpersonatorStaffId(), "stf_") ||
		!strings.HasPrefix(secEvts.GetItems()[0].GetContextTeamId(), "tm_") ||
		!strings.HasPrefix(secEvts.GetItems()[0].GetTargetId(), "usr_") ||
		secEvts.GetItems()[0].GetRequestId() != "req_01jabcdef" ||
		secEvts.GetItems()[0].GetTraceId() != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("ListAuthSecurityEvents failed: resp=%+v err=%v", secEvts, err)
	}
	wlResp, err := adminAuthClient.ListWaitlistEntries(t.Context(), &iamadminv1.ListWaitlistEntriesRequest{Limit: 10})
	if err != nil || len(wlResp.GetItems()) != 1 || wlResp.GetItems()[0].GetDecidedByStaffId() != public.FormatStaffID(staffID) {
		t.Fatalf("ListWaitlistEntries canonical stf_ failed: resp=%+v err=%v", wlResp, err)
	}
	admSettingsResp, err := adminAuthClient.GetAdmissionSettings(t.Context(), &iamadminv1.GetAdmissionSettingsRequest{})
	if err != nil || admSettingsResp.GetSettings().GetEffectiveMode() != iamadminv1.AdmissionMode_ADMISSION_MODE_OPEN || admSettingsResp.GetSettings().GetOverridden() {
		t.Fatalf("GetAdmissionSettings failed: resp=%+v err=%v", admSettingsResp, err)
	}
	updAdmResp, err := adminAuthClient.UpdateAdmissionSettings(t.Context(), &iamadminv1.UpdateAdmissionSettingsRequest{
		AdmissionMode: iamadminv1.AdmissionMode_ADMISSION_MODE_WAITLIST,
		Reason:        "enable waitlist mode",
	})
	if err != nil || updAdmResp.GetSettings().GetEffectiveMode() != iamadminv1.AdmissionMode_ADMISSION_MODE_WAITLIST || !updAdmResp.GetSettings().GetOverridden() ||
		updAdmResp.GetSettings().GetUpdatedByStaffId() != public.FormatStaffID(adminActorID) {
		t.Fatalf("UpdateAdmissionSettings failed: resp=%+v err=%v", updAdmResp, err)
	}

	// memoh.iam.admin.v1.StaffService: GetStaffMe returns stf_..., timestamps, and permissions.
	staffMeResp, err := adminStaffClient.GetStaffMe(t.Context(), &iamadminv1.GetStaffMeRequest{})
	if err != nil || staffMeResp.GetStaff().GetId() != public.FormatStaffID(adminActorID) ||
		staffMeResp.GetStaff().GetCreatedAt() == nil || staffMeResp.GetStaff().GetUpdatedAt() == nil ||
		!slices.Contains(staffMeResp.GetPermissions(), string(public.PermStaffGovernanceWrite)) {
		t.Fatalf("GetStaffMe failed: resp=%+v err=%v", staffMeResp, err)
	}

	// memoh.iam.admin.v1.StaffService directory & governance RPCs.
	staffListResp, err := adminStaffClient.ListStaffUsers(t.Context(), &iamadminv1.ListStaffUsersRequest{
		Statuses: []string{"ACTIVE"}, Roles: []string{public.StaffOps}, Query: "ops", Limit: 50, PageToken: "s-1",
	})
	if err != nil || len(staffListResp.GetItems()) != 1 || staffListResp.GetItems()[0].GetId() != public.FormatStaffID(staffID) ||
		staffListResp.GetNextPageToken() != "next-staff" || stub.lastListStaffIn.Cursor != "s-1" {
		t.Fatalf("ListStaffUsers failed: resp=%+v err=%v", staffListResp, err)
	}
	// OPS denied 403 on UpdateStaffUserStatus.
	opsUpdCtx, opsUpdInfo := connect.NewClientContext(t.Context())
	opsUpdInfo.RequestHeader().Set("X-Test-Role", public.StaffOps)
	_, opsErr := adminStaffClient.UpdateStaffUserStatus(opsUpdCtx, &iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: public.FormatStaffID(staffID), Status: "DISABLED", Reason: "escalate"})
	rpckittest.RequireCode(t, opsErr, connect.CodePermissionDenied, "")
	// Malformed or mismatched prefix staff_user_id rejected with InvalidArgument.
	for _, badID := range []string{"not-a-uuid", userID.String(), teamID.String()} {
		_, badErr := adminStaffClient.UpdateStaffUserStatus(t.Context(), &iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: badID, Status: "DISABLED", Reason: "offboard"})
		rpckittest.RequireCode(t, badErr, connect.CodeInvalidArgument, "")
	}
	// Tolerant bare UUID AND canonical stf_... both accepted; wire output emits canonical stf_...
	staffUpdResp, err := adminStaffClient.UpdateStaffUserStatus(t.Context(), &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: staffID.String(), Status: "DISABLED", Reason: "offboard #99",
	})
	if err != nil || staffUpdResp.GetStaff().GetId() != public.FormatStaffID(staffID) ||
		staffUpdResp.GetStaff().GetStatus() != "DISABLED" || staffUpdResp.GetStaff().GetUpdatedAt() == nil || stub.lastStaffStatus.id != staffID {
		t.Fatalf("UpdateStaffUserStatus failed: resp=%+v err=%v", staffUpdResp, err)
	}
	createdStaffResp, err := adminStaffClient.CreateStaffUser(t.Context(), &iamadminv1.CreateStaffUserRequest{
		Email: "newops@memoh.ai", DisplayName: "New Ops", Role: public.StaffOps, Reason: "new hire",
	})
	if err != nil || !strings.HasPrefix(createdStaffResp.GetStaff().GetId(), "stf_") || stub.lastCreateStaff.Email != "newops@memoh.ai" {
		t.Fatalf("CreateStaffUser failed: resp=%+v err=%v", createdStaffResp, err)
	}
	roleUpdResp, err := adminStaffClient.UpdateStaffUserRole(t.Context(), &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: public.FormatStaffID(staffID), Role: public.StaffReadOnly, Reason: "role rotation",
	})
	if err != nil || roleUpdResp.GetStaff().GetId() != public.FormatStaffID(staffID) || roleUpdResp.GetStaff().GetRole() != public.StaffReadOnly || stub.lastStaffRole.id != staffID {
		t.Fatalf("UpdateStaffUserRole failed: resp=%+v err=%v", roleUpdResp, err)
	}
	revStaffResp, err := adminStaffClient.RevokeStaffSessions(t.Context(), &iamadminv1.RevokeStaffSessionsRequest{
		StaffUserId: public.FormatStaffID(staffID), Reason: "lost laptop",
	})
	if err != nil || revStaffResp.GetRevokedSessions() != 4 || stub.lastRevokedStaff != staffID {
		t.Fatalf("RevokeStaffSessions failed: resp=%+v err=%v", revStaffResp, err)
	}

	// memoh.iam.authz.v1.AuthzService.ResolveAccess.
	internalCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	internalCtx, resolveInfo := connect.NewClientContext(internalCtx)
	resolveInfo.RequestHeader().Set("X-Memoh-Internal-Token", internalSecret.ExposeSecret())
	resAccess, err := internalClient.ResolveAccess(internalCtx, &iamauthzv1.ResolveAccessRequest{BearerToken: "good", TeamId: teamID.String()})
	if err != nil || !resAccess.GetAllowed() || resAccess.GetTeamId() != teamID.String() {
		t.Fatalf("ResolveAccess failed: resp=%+v err=%v", resAccess, err)
	}
}
