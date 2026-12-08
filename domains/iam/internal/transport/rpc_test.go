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

	"connectrpc.com/connect"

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

	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.Client(), pubSrv.URL())
	credClient := iamv1connect.NewCredentialServiceClient(pubSrv.Client(), pubSrv.URL())
	accountClient := iamv1connect.NewAccountServiceClient(pubSrv.Client(), pubSrv.URL())
	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.Client(), adminSrv.URL())

	createReq := connect.NewRequest(&iamv1.CreateTeamRequest{Slug: "ada-labs", DisplayName: "Ada Labs"})
	createReq.Header().Set("Authorization", "Bearer owner-tok")
	createResp, err := teamClient.CreateTeam(t.Context(), createReq)
	if err != nil {
		t.Fatalf("CreateTeam failed: %v", err)
	}
	parsedTeamID, err := public.ParseTeamID(createResp.Msg.GetMembership().GetTeam().GetId())
	if err != nil {
		t.Fatalf("ParseTeamID: %v", err)
	}
	activeTeamUUID = parsedTeamID.UUID()

	getReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	getReq.Header().Set("Authorization", "Bearer owner-tok")
	getResp, err := teamClient.GetCurrentTeam(t.Context(), getReq)
	if err != nil || getResp.Msg.GetTeam().GetId() != parsedTeamID.String() ||
		getResp.Msg.GetMyRole() != string(public.RoleOwner) ||
		!slices.Contains(getResp.Msg.GetPermissions(), string(public.PermTeamWrite)) ||
		getResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GetCurrentTeam failed: resp=%+v err=%v", getResp, err)
	}

	// GetMe returns step_up_expires_at with no-store header.
	meReq := connect.NewRequest(&iamv1.GetMeRequest{})
	meReq.Header().Set("Authorization", "Bearer owner-tok")
	meResp, err := accountClient.GetMe(t.Context(), meReq)
	if err != nil || meResp.Msg.GetUser().GetId() != ownerID.String() ||
		meResp.Msg.GetStepUpExpiresAt() == nil || !meResp.Msg.GetStepUpExpiresAt().AsTime().Equal(stepUpExp) ||
		meResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GetMe failed: resp=%+v err=%v", meResp, err)
	}

	// AbortPendingEmailChange succeeds for authenticated browser session.
	abortReq := connect.NewRequest(&iamv1.AbortPendingEmailChangeRequest{})
	abortReq.Header().Set("Authorization", "Bearer owner-tok")
	if _, abortErr := accountClient.AbortPendingEmailChange(t.Context(), abortReq); abortErr != nil || !stub.abortedChange {
		t.Fatalf("AbortPendingEmailChange failed: aborted=%v err=%v", stub.abortedChange, abortErr)
	}

	// ListMyTeams forwards optional status filters.
	myTeamsReq := connect.NewRequest(&iamv1.ListMyTeamsRequest{Statuses: []string{"active"}})
	myTeamsReq.Header().Set("Authorization", "Bearer owner-tok")
	myTeamsResp, err := teamClient.ListMyTeams(t.Context(), myTeamsReq)
	if err != nil || len(myTeamsResp.Msg.GetItems()) != 1 || len(stub.lastMyStatuses) != 1 || stub.lastMyStatuses[0] != public.TeamActive {
		t.Fatalf("ListMyTeams failed: resp=%+v statuses=%v err=%v", myTeamsResp, stub.lastMyStatuses, err)
	}

	// Paginated ListTeamMembers (with hydrated email/display_name/user_status), ListTeamInvitations, ResendTeamInvitation, ListTeamAPIKeys, ListPersonalAccessTokens.
	memReq := connect.NewRequest(&iamv1.ListTeamMembersRequest{Roles: []string{"OWNER"}, Query: "ada", Limit: 25, PageToken: "tok-1"})
	memReq.Header().Set("Authorization", "Bearer owner-tok")
	memResp, err := teamClient.ListTeamMembers(t.Context(), memReq)
	if err != nil || memResp.Msg.GetNextPageToken() != "next-members" || stub.lastMembersIn.PageToken != "tok-1" || stub.lastMembersIn.Query != "ada" ||
		len(memResp.Msg.GetItems()) != 1 || memResp.Msg.GetItems()[0].GetEmail() != "ada@memoh.ai" ||
		memResp.Msg.GetItems()[0].GetDisplayName() != "Ada Lovelace" || memResp.Msg.GetItems()[0].GetUserStatus() != string(public.UserActive) {
		t.Fatalf("ListTeamMembers failed: resp=%+v in=%+v err=%v", memResp, stub.lastMembersIn, err)
	}

	resendID := uuid.NewV7()
	resendReq := connect.NewRequest(&iamv1.ResendTeamInvitationRequest{InvitationId: resendID.String()})
	resendReq.Header().Set("Authorization", "Bearer owner-tok")
	resendResp, err := teamClient.ResendTeamInvitation(t.Context(), resendReq)
	if err != nil || resendResp.Msg.GetInvitation().GetId() != resendID.String() || stub.resentInviteID != resendID {
		t.Fatalf("ResendTeamInvitation failed: resp=%+v err=%v", resendResp, err)
	}

	invReq := connect.NewRequest(&iamv1.ListTeamInvitationsRequest{Statuses: []string{"PENDING"}, Query: "guest", Limit: 15, PageToken: "tok-2"})
	invReq.Header().Set("Authorization", "Bearer owner-tok")
	invResp, err := teamClient.ListTeamInvitations(t.Context(), invReq)
	if err != nil || invResp.Msg.GetNextPageToken() != "next-invites" || stub.lastInvitesIn.PageToken != "tok-2" {
		t.Fatalf("ListTeamInvitations failed: resp=%+v in=%+v err=%v", invResp, stub.lastInvitesIn, err)
	}

	keyReq := connect.NewRequest(&iamv1.ListTeamAPIKeysRequest{Statuses: []string{"ACTIVE"}, Environment: "live", Query: "CI", Limit: 20, PageToken: "tok-3"})
	keyReq.Header().Set("Authorization", "Bearer owner-tok")
	keyResp, err := credClient.ListTeamAPIKeys(t.Context(), keyReq)
	if err != nil || keyResp.Msg.GetNextPageToken() != "next-keys" || stub.lastTeamKeysIn.Environment != "live" || stub.lastTeamKeysIn.PageToken != "tok-3" {
		t.Fatalf("ListTeamAPIKeys failed: resp=%+v in=%+v err=%v", keyResp, stub.lastTeamKeysIn, err)
	}

	patReq := connect.NewRequest(&iamv1.ListPersonalAccessTokensRequest{Statuses: []string{"ACTIVE"}, Environment: "live", ScopedTeamId: parsedTeamID.String(), Query: "CLI", Limit: 10, PageToken: "tok-4"})
	patReq.Header().Set("Authorization", "Bearer owner-tok")
	patResp, err := credClient.ListPersonalAccessTokens(t.Context(), patReq)
	if err != nil || patResp.Msg.GetNextPageToken() != "next-pats" || stub.lastPATsIn.ScopedTeamID == nil || *stub.lastPATsIn.ScopedTeamID != parsedTeamID {
		t.Fatalf("ListPersonalAccessTokens failed: resp=%+v in=%+v err=%v", patResp, stub.lastPATsIn, err)
	}

	// UpdateTeam updates display_name and slug.
	newName, newSlug := "Ada Research", "ada-research"
	updateReq := connect.NewRequest(&iamv1.UpdateTeamRequest{DisplayName: &newName, Slug: &newSlug})
	updateReq.Header().Set("Authorization", "Bearer owner-tok")
	updateResp, err := teamClient.UpdateTeam(t.Context(), updateReq)
	if err != nil || updateResp.Msg.GetTeam().GetDisplayName() != "Ada Research" || updateResp.Msg.GetTeam().GetSlug() != "ada-research" {
		t.Fatalf("UpdateTeam failed: resp=%+v err=%v", updateResp, err)
	}

	// InspectInvitation works publicly with no-store header and masked email.
	inspectResp, err := teamClient.InspectInvitation(t.Context(), connect.NewRequest(&iamv1.InspectInvitationRequest{Token: "mc_inv_demo"}))
	if err != nil || inspectResp.Msg.GetMaskedEmail() != "b***@example.com" || inspectResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("InspectInvitation failed: resp=%+v err=%v", inspectResp, err)
	}

	// DeclineInvitation succeeds for authenticated customer.
	declineReq := connect.NewRequest(&iamv1.DeclineInvitationRequest{Token: "mc_inv_decline"})
	declineReq.Header().Set("Authorization", "Bearer owner-tok")
	if _, decErr := teamClient.DeclineInvitation(t.Context(), declineReq); decErr != nil || stub.declinedToken != "mc_inv_decline" {
		t.Fatalf("DeclineInvitation failed: token=%q err=%v", stub.declinedToken, decErr)
	}

	// GetPendingEmailChange returns nil pending when absent, and structured pending when present.
	pendingReq := connect.NewRequest(&iamv1.GetPendingEmailChangeRequest{})
	pendingReq.Header().Set("Authorization", "Bearer owner-tok")
	emptyPending, err := accountClient.GetPendingEmailChange(t.Context(), pendingReq)
	if err != nil || emptyPending.Msg.GetPending() != nil || emptyPending.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("empty GetPendingEmailChange failed: resp=%+v err=%v", emptyPending, err)
	}
	changeID := uuid.NewV7()
	stub.pendingChange = &public.PendingEmailChange{
		RequestID: changeID, NewEmail: "new@memoh.ai", RequiresOldEmailConfirm: true,
		ExpiresAt: now.Add(20 * time.Minute), CreatedAt: now,
	}
	pendingReq2 := connect.NewRequest(&iamv1.GetPendingEmailChangeRequest{})
	pendingReq2.Header().Set("Authorization", "Bearer owner-tok")
	gotPending, err := accountClient.GetPendingEmailChange(t.Context(), pendingReq2)
	if err != nil || gotPending.Msg.GetPending().GetRequestId() != changeID.String() || gotPending.Msg.GetPending().GetNewEmail() != "new@memoh.ai" || !gotPending.Msg.GetPending().GetRequiresOldEmailConfirm() {
		t.Fatalf("populated GetPendingEmailChange failed: resp=%+v err=%v", gotPending, err)
	}

	// Staff memoh.iam.admin.v1.AccountService.ListUsers returns provisioned users and next_page_token.
	listReq := connect.NewRequest(&iamadminv1.ListUsersRequest{Statuses: []string{"ACTIVE"}, Query: "ada", Limit: 10, PageToken: "u-1"})
	listReq.Header().Set("Authorization", "Bearer staff-ro")
	listResp, err := adminAccountClient.ListUsers(t.Context(), listReq)
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(listResp.Msg.GetItems()) != 1 || listResp.Msg.GetItems()[0].GetEmail() != "ada@memoh.ai" || listResp.Msg.GetNextPageToken() != "next-users" || stub.lastListUsersIn.Cursor != "u-1" {
		t.Fatalf("unexpected ListUsers response: %+v in=%+v", listResp.Msg, stub.lastListUsersIn)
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
				if _, weErr := h.Auth.VerifyEmailOTP(ctx, connect.NewRequest(&iamv1.VerifyEmailOTPRequest{ChallengeId: uuid.NewV4().String()})); weErr != nil {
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
			client := iamv1connect.NewAuthServiceClient(srv.Client(), srv.URL())
			resp, err := client.VerifyEmailOTP(t.Context(), connect.NewRequest(&iamv1.VerifyEmailOTPRequest{ChallengeId: uuid.NewV4().String()}))
			if err != nil || resp.Msg.GetOutcome() != tc.want || resp.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("VerifyEmailOTP response=%v error=%v", resp, err)
			}
			if tc.outcome == public.LoginMFARequired {
				if resp.Msg.GetMfaTicket() != "mc_mfa_tok" || len(resp.Msg.GetMfaMethods()) != 2 || resp.Header().Get("Set-Cookie") != "" {
					t.Fatalf("unexpected MFA_REQUIRED response: %+v", resp.Msg)
				}
				return
			}
			if tc.outcome != public.LoginAuthenticated {
				if resp.Header().Get("Set-Cookie") != "" || resp.Msg.GetUser() != nil || len(resp.Msg.GetTeams()) != 0 || resp.Msg.GetActiveTeamId() != "" {
					t.Fatal("denied login response exposed identity or session")
				}
				return
			}
			if resp.Msg.GetUser().GetId() != user.ID.String() || resp.Msg.GetActiveTeamId() != membership.Team.ID.String() || len(resp.Msg.GetTeams()) != 1 {
				t.Fatal("authenticated login did not return the user and active team")
			}
			if strings.Contains(resp.Msg.String(), stub.loginResult.SessionToken) {
				t.Fatal("browser session token was serialized in the protobuf body")
			}
			cookies := (&http.Response{Header: resp.Header()}).Cookies()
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
			logout := connect.NewRequest(&iamv1.LogoutRequest{})
			logout.Header().Set("Cookie", cookie.Name+"="+cookie.Value)
			out, err := client.Logout(t.Context(), logout)
			if err != nil {
				t.Fatal(err)
			}
			cleared := (&http.Response{Header: out.Header()}).Cookies()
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
	bgResp, err := h.AdminStaff.BreakGlassLogin(bgCtx, connect.NewRequest(&iamadminv1.BreakGlassLoginRequest{
		Email: "bg@memoh.ai", EmergencyToken: "tok", Reason: "outage",
	}))
	if err != nil || bgResp.Msg.GetStaff().GetId() != public.FormatStaffID(staffID) {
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

	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.Client(), adminSrv.URL())
	adminAuthClient := iamadminv1connect.NewAuthServiceClient(adminSrv.Client(), adminSrv.URL())
	adminStaffClient := iamadminv1connect.NewStaffServiceClient(adminSrv.Client(), adminSrv.URL())
	adminTeamClient := iamadminv1connect.NewTeamServiceClient(adminSrv.Client(), adminSrv.URL())
	internalClient := iamauthzv1connect.NewAuthzServiceClient(internalSrv.Client(), internalSrv.URL)

	// GetUser rejects neither/both and accepts TypeID, raw UUID, or email.
	_, getErr := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{}))
	rpckittest.RequireCode(t, getErr, connect.CodeInvalidArgument, "")
	_, getErr = adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{UserId: userID.String(), Email: "alice@example.com"}))
	rpckittest.RequireCode(t, getErr, connect.CodeInvalidArgument, "")
	gotUserByTypeID, err := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{UserId: userID.String()}))
	if err != nil || gotUserByTypeID.Msg.GetUser().GetId() != userID.String() || stub.lastGetUserIn.UserID == nil || *stub.lastGetUserIn.UserID != userID {
		t.Fatalf("GetUser by TypeID failed: resp=%+v err=%v", gotUserByTypeID, err)
	}
	gotUserByUUID, err := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{UserId: userID.UUID().String()}))
	if err != nil || gotUserByUUID.Msg.GetUser().GetId() != userID.String() || stub.lastGetUserIn.UserID == nil || *stub.lastGetUserIn.UserID != userID {
		t.Fatalf("GetUser by raw UUID failed: resp=%+v err=%v", gotUserByUUID, err)
	}
	gotUserByEmail, err := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{Email: "alice@example.com"}))
	if err != nil || gotUserByEmail.Msg.GetUser().GetEmail() != "alice@example.com" || stub.lastGetUserIn.Email != "alice@example.com" {
		t.Fatalf("GetUser by email failed: resp=%+v err=%v", gotUserByEmail, err)
	}

	// memoh.iam.admin.v1.TeamService RPCs.
	teamsResp, err := adminTeamClient.ListTeams(t.Context(), connect.NewRequest(&iamadminv1.ListTeamsRequest{Statuses: []string{"ACTIVE"}, Query: "ops", Limit: 25, PageToken: "t-1"}))
	if err != nil || len(teamsResp.Msg.GetItems()) != 1 || teamsResp.Msg.GetNextPageToken() != "next-teams" || stub.lastListTeamsIn.Query != "ops" || stub.lastListTeamsIn.Cursor != "t-1" {
		t.Fatalf("ListTeams failed: resp=%+v err=%v", teamsResp, err)
	}
	getResp, err := adminTeamClient.GetTeam(t.Context(), connect.NewRequest(&iamadminv1.GetTeamRequest{TeamId: teamID.String()}))
	if err != nil || getResp.Msg.GetTeam().GetId() != teamID.String() {
		t.Fatalf("GetTeam failed: resp=%+v err=%v", getResp, err)
	}
	memResp, err := adminTeamClient.ListTeamMembers(t.Context(), connect.NewRequest(&iamadminv1.ListTeamMembersRequest{TeamId: teamID.String(), Limit: 10}))
	if err != nil || len(memResp.Msg.GetItems()) != 1 ||
		memResp.Msg.GetItems()[0].GetEmail() != "alice@example.com" ||
		memResp.Msg.GetItems()[0].GetDisplayName() != "Alice" ||
		memResp.Msg.GetItems()[0].GetUserStatus() != string(public.UserActive) ||
		memResp.Msg.GetNextPageToken() != "next-members" {
		t.Fatalf("ListTeamMembers failed: resp=%+v err=%v", memResp, err)
	}
	userTeamsResp, err := adminAccountClient.ListUserTeams(t.Context(), connect.NewRequest(&iamadminv1.ListUserTeamsRequest{UserId: userID.String(), Limit: 10}))
	if err != nil || len(userTeamsResp.Msg.GetItems()) != 1 || userTeamsResp.Msg.GetNextPageToken() != "next-user-teams" {
		t.Fatalf("ListUserTeams failed: resp=%+v err=%v", userTeamsResp, err)
	}
	suspResp, err := adminTeamClient.SuspendTeam(t.Context(), connect.NewRequest(&iamadminv1.SuspendTeamRequest{TeamId: teamID.String(), Reason: "policy breach"}))
	if err != nil || suspResp.Msg.GetTeam().GetStatus() != string(public.TeamSuspended) {
		t.Fatalf("SuspendTeam failed: resp=%+v err=%v", suspResp, err)
	}
	unsuspResp, err := adminTeamClient.UnsuspendTeam(t.Context(), connect.NewRequest(&iamadminv1.UnsuspendTeamRequest{TeamId: teamID.String(), Reason: "cleared review"}))
	if err != nil || unsuspResp.Msg.GetTeam().GetStatus() != string(public.TeamActive) {
		t.Fatalf("UnsuspendTeam failed: resp=%+v err=%v", unsuspResp, err)
	}

	// memoh.iam.admin.v1.AccountService mutations.
	suspUser, err := adminAccountClient.SuspendUser(t.Context(), connect.NewRequest(&iamadminv1.SuspendUserRequest{UserId: userID.String(), Reason: "abuse report"}))
	if err != nil || suspUser.Msg.GetRevokedSessions() != 2 || suspUser.Msg.GetUser().GetStatus() != string(public.UserSuspended) {
		t.Fatalf("SuspendUser failed: resp=%+v err=%v", suspUser, err)
	}
	if _, unsuspendErr := adminAccountClient.UnsuspendUser(t.Context(), connect.NewRequest(&iamadminv1.UnsuspendUserRequest{UserId: userID.String(), Reason: "appeal granted"})); unsuspendErr != nil {
		t.Fatalf("UnsuspendUser failed: %v", unsuspendErr)
	}
	revSess, err := adminAccountClient.RevokeUserSessions(t.Context(), connect.NewRequest(&iamadminv1.RevokeUserSessionsRequest{UserId: userID.String(), Reason: "manual reset"}))
	if err != nil || revSess.Msg.GetRevokedSessions() != 3 {
		t.Fatalf("RevokeUserSessions failed: resp=%+v err=%v", revSess, err)
	}

	// memoh.iam.admin.v1.AuthService security events & waitlist canonical TypeIDs.
	secEvts, err := adminAuthClient.ListAuthSecurityEvents(t.Context(), connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{
		ActorId: public.FormatStaffID(staffID), Limit: 10,
	}))
	if err != nil || len(secEvts.Msg.GetItems()) != 1 || secEvts.Msg.GetNextPageToken() != "next-sec" ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetActorId(), "stf_") ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetImpersonatorStaffId(), "stf_") ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetContextTeamId(), "tm_") ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetTargetId(), "usr_") {
		t.Fatalf("ListAuthSecurityEvents failed: resp=%+v err=%v", secEvts, err)
	}
	wlResp, err := adminAuthClient.ListWaitlistEntries(t.Context(), connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{Limit: 10}))
	if err != nil || len(wlResp.Msg.GetItems()) != 1 || wlResp.Msg.GetItems()[0].GetDecidedByStaffId() != public.FormatStaffID(staffID) {
		t.Fatalf("ListWaitlistEntries canonical stf_ failed: resp=%+v err=%v", wlResp, err)
	}

	// memoh.iam.admin.v1.StaffService: GetStaffMe returns stf_..., timestamps, and permissions.
	staffMeResp, err := adminStaffClient.GetStaffMe(t.Context(), connect.NewRequest(&iamadminv1.GetStaffMeRequest{}))
	if err != nil || staffMeResp.Msg.GetStaff().GetId() != public.FormatStaffID(adminActorID) ||
		staffMeResp.Msg.GetStaff().GetCreatedAt() == nil || staffMeResp.Msg.GetStaff().GetUpdatedAt() == nil ||
		!slices.Contains(staffMeResp.Msg.GetPermissions(), string(public.PermStaffGovernanceWrite)) {
		t.Fatalf("GetStaffMe failed: resp=%+v err=%v", staffMeResp, err)
	}

	// memoh.iam.admin.v1.StaffService directory & governance RPCs.
	staffListResp, err := adminStaffClient.ListStaffUsers(t.Context(), connect.NewRequest(&iamadminv1.ListStaffUsersRequest{
		Statuses: []string{"ACTIVE"}, Roles: []string{public.StaffOps}, Query: "ops", Limit: 50, PageToken: "s-1",
	}))
	if err != nil || len(staffListResp.Msg.GetItems()) != 1 || staffListResp.Msg.GetItems()[0].GetId() != public.FormatStaffID(staffID) ||
		staffListResp.Msg.GetNextPageToken() != "next-staff" || stub.lastListStaffIn.Cursor != "s-1" {
		t.Fatalf("ListStaffUsers failed: resp=%+v err=%v", staffListResp, err)
	}
	// OPS denied 403 on UpdateStaffUserStatus.
	opsUpdReq := connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: public.FormatStaffID(staffID), Status: "DISABLED", Reason: "escalate"})
	opsUpdReq.Header().Set("X-Test-Role", public.StaffOps)
	_, opsErr := adminStaffClient.UpdateStaffUserStatus(t.Context(), opsUpdReq)
	rpckittest.RequireCode(t, opsErr, connect.CodePermissionDenied, "")
	// Malformed or mismatched prefix staff_user_id rejected with InvalidArgument.
	for _, badID := range []string{"not-a-uuid", userID.String(), teamID.String()} {
		_, badErr := adminStaffClient.UpdateStaffUserStatus(t.Context(), connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: badID, Status: "DISABLED", Reason: "offboard"}))
		rpckittest.RequireCode(t, badErr, connect.CodeInvalidArgument, "")
	}
	// Tolerant bare UUID AND canonical stf_... both accepted; wire output emits canonical stf_...
	staffUpdResp, err := adminStaffClient.UpdateStaffUserStatus(t.Context(), connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: staffID.String(), Status: "DISABLED", Reason: "offboard #99",
	}))
	if err != nil || staffUpdResp.Msg.GetStaff().GetId() != public.FormatStaffID(staffID) ||
		staffUpdResp.Msg.GetStaff().GetStatus() != "DISABLED" || staffUpdResp.Msg.GetStaff().GetUpdatedAt() == nil || stub.lastStaffStatus.id != staffID {
		t.Fatalf("UpdateStaffUserStatus failed: resp=%+v err=%v", staffUpdResp, err)
	}
	createdStaffResp, err := adminStaffClient.CreateStaffUser(t.Context(), connect.NewRequest(&iamadminv1.CreateStaffUserRequest{
		Email: "newops@memoh.ai", DisplayName: "New Ops", Role: public.StaffOps, Reason: "new hire",
	}))
	if err != nil || !strings.HasPrefix(createdStaffResp.Msg.GetStaff().GetId(), "stf_") || stub.lastCreateStaff.Email != "newops@memoh.ai" {
		t.Fatalf("CreateStaffUser failed: resp=%+v err=%v", createdStaffResp, err)
	}
	roleUpdResp, err := adminStaffClient.UpdateStaffUserRole(t.Context(), connect.NewRequest(&iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: public.FormatStaffID(staffID), Role: public.StaffReadOnly, Reason: "role rotation",
	}))
	if err != nil || roleUpdResp.Msg.GetStaff().GetId() != public.FormatStaffID(staffID) || roleUpdResp.Msg.GetStaff().GetRole() != public.StaffReadOnly || stub.lastStaffRole.id != staffID {
		t.Fatalf("UpdateStaffUserRole failed: resp=%+v err=%v", roleUpdResp, err)
	}
	revStaffResp, err := adminStaffClient.RevokeStaffSessions(t.Context(), connect.NewRequest(&iamadminv1.RevokeStaffSessionsRequest{
		StaffUserId: public.FormatStaffID(staffID), Reason: "lost laptop",
	}))
	if err != nil || revStaffResp.Msg.GetRevokedSessions() != 4 || stub.lastRevokedStaff != staffID {
		t.Fatalf("RevokeStaffSessions failed: resp=%+v err=%v", revStaffResp, err)
	}

	// memoh.iam.authz.v1.AuthzService.ResolveAccess.
	internalCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resolveReq := connect.NewRequest(&iamauthzv1.ResolveAccessRequest{BearerToken: "good", TeamId: teamID.String()})
	resolveReq.Header().Set("X-Memoh-Internal-Token", internalSecret.ExposeSecret())
	resAccess, err := internalClient.ResolveAccess(internalCtx, resolveReq)
	if err != nil || !resAccess.Msg.GetAllowed() || resAccess.Msg.GetTeamId() != teamID.String() {
		t.Fatalf("ResolveAccess failed: resp=%+v err=%v", resAccess, err)
	}
}
