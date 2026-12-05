package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/tools/devsim/simlib"
)

type mockSecurityBackend struct {
	mu               sync.Mutex
	mailSeq          int
	mailMessages     []simlib.MailpitMessageSummary
	mailDetails      map[string]simlib.MailpitMessageDetail
	userID           string
	teamID           string
	userEmail        string
	sessionCookieVal string
	narrowPAT        string
	inviteID         string
	inviteEmail      string
	inviteToken      string
	pendingChangeID  string
	pendingNextEmail string
	superadminID     string
	superadminToken  string
	opsID            string
	opsToken         string
	unauthStaff      bool
}

type mockAuthHandler struct {
	iamv1connect.UnimplementedAuthServiceHandler
	m *mockSecurityBackend
}

type mockAccountHandler struct {
	iamv1connect.UnimplementedAccountServiceHandler
	m *mockSecurityBackend
}

type mockTeamHandler struct {
	iamv1connect.UnimplementedTeamServiceHandler
	m *mockSecurityBackend
}

type mockCredHandler struct {
	iamv1connect.UnimplementedCredentialServiceHandler
	m *mockSecurityBackend
}

type mockNotifHandler struct {
	notificationsv1connect.UnimplementedNotificationServiceHandler
	m *mockSecurityBackend
}

type mockStaffHandler struct {
	iamadminv1connect.UnimplementedStaffServiceHandler
	m *mockSecurityBackend
}

func newMockSecurityBackend(unauthStaff bool) *mockSecurityBackend {
	return &mockSecurityBackend{
		mailDetails:      make(map[string]simlib.MailpitMessageDetail),
		userID:           iampub.UserIDFromUUID(uuid.NewV7()).String(),
		teamID:           iampub.TeamIDFromUUID(uuid.NewV7()).String(),
		sessionCookieVal: "mock-sec-session-cookie-value",
		narrowPAT:        "mc_pat_live_mocknarrowtoken",
		inviteID:         uuid.NewV7().String(),
		superadminID:     iampub.FormatStaffID(uuid.MustParse("01900000-0000-7000-8000-000000000020")),
		superadminToken:  "mock-superadmin-bearer",
		opsID:            iampub.FormatStaffID(uuid.MustParse("01900000-0000-7000-8000-000000000021")),
		opsToken:         "mock-ops-bearer",
		unauthStaff:      unauthStaff,
	}
}

func (m *mockSecurityBackend) addMail(toEmail, subject, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mailSeq++
	id := fmt.Sprintf("mp-%d", m.mailSeq)
	m.mailMessages = append([]simlib.MailpitMessageSummary{{
		ID:      id,
		Subject: subject,
		To:      []simlib.MailpitAddress{{Address: toEmail}},
	}}, m.mailMessages...)
	m.mailDetails[id] = simlib.MailpitMessageDetail{
		ID:      id,
		Subject: subject,
		Text:    text,
		To:      []simlib.MailpitAddress{{Address: toEmail}},
	}
}

func (m *mockSecurityBackend) mailpitHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/messages", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		msgs := append([]simlib.MailpitMessageSummary(nil), m.mailMessages...)
		m.mu.Unlock()
		raw, _ := json.Marshal(simlib.MailpitMessagesResponse{
			Total:         len(msgs),
			MessagesCount: len(msgs),
			Messages:      msgs,
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("GET /api/v1/message/{id}", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		detail, ok := m.mailDetails[r.PathValue("id")]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		raw, _ := json.Marshal(detail)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	return mux
}

func (m *mockSecurityBackend) publicHandler() http.Handler {
	mux := http.NewServeMux()
	p, h := iamv1connect.NewAuthServiceHandler(mockAuthHandler{m: m})
	mux.Handle(p, h)
	p, h = iamv1connect.NewAccountServiceHandler(mockAccountHandler{m: m})
	mux.Handle(p, h)
	p, h = iamv1connect.NewTeamServiceHandler(mockTeamHandler{m: m})
	mux.Handle(p, h)
	p, h = iamv1connect.NewCredentialServiceHandler(mockCredHandler{m: m})
	mux.Handle(p, h)
	p, h = notificationsv1connect.NewNotificationServiceHandler(mockNotifHandler{m: m})
	mux.Handle(p, h)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == secUnregisteredPath {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found"}`))
			return
		}
		if r.Header.Get(httpkit.HeaderOrigin) == secEvilOrigin {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"permission_denied","details":[{"code":"http.csrf_rejected"}]}`))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (m *mockSecurityBackend) adminHandler() http.Handler {
	mux := http.NewServeMux()
	p, h := iamadminv1connect.NewStaffServiceHandler(mockStaffHandler{m: m})
	mux.Handle(p, h)
	return mux
}

func (h mockAuthHandler) SendEmailOTP(_ context.Context, req *connect.Request[iamv1.SendEmailOTPRequest]) (*connect.Response[iamv1.SendEmailOTPResponse], error) {
	h.m.mu.Lock()
	h.m.userEmail = req.Msg.GetEmail()
	h.m.mu.Unlock()
	h.m.addMail(req.Msg.GetEmail(), "Sign-in code", "Your verification code is: 654321")
	return connect.NewResponse(&iamv1.SendEmailOTPResponse{
		ChallengeId: uuid.NewV4().String(),
		ExpiresAt:   timestamppb.New(time.Now().Add(10 * time.Minute)),
	}), nil
}

func (h mockAuthHandler) VerifyEmailOTP(ctx context.Context, req *connect.Request[iamv1.VerifyEmailOTPRequest]) (*connect.Response[iamv1.VerifyEmailOTPResponse], error) {
	if req.Msg.GetCode() != "654321" {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, iampub.CodeOTPInvalid, "invalid otp"))
	}
	resp := connect.NewResponse(&iamv1.VerifyEmailOTPResponse{
		Outcome:      iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED,
		User:         &iamv1.User{Id: h.m.userID, Email: req.Msg.GetEmail(), DisplayName: req.Msg.GetUserDisplayName(), Status: string(iampub.UserActive)},
		ActiveTeamId: h.m.teamID,
	})
	//nolint:gosec // Plain loopback HTTP mock test server sets non-Secure local dev session cookie.
	cookie := &http.Cookie{Name: iampub.LocalSessionCookieName, Value: h.m.sessionCookieVal, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}
	resp.Header().Add("Set-Cookie", cookie.String())
	return resp, nil
}

func (h mockAccountHandler) GetMe(_ context.Context, _ *connect.Request[iamv1.GetMeRequest]) (*connect.Response[iamv1.GetMeResponse], error) {
	h.m.mu.Lock()
	email := h.m.userEmail
	h.m.mu.Unlock()
	return connect.NewResponse(&iamv1.GetMeResponse{
		User: &iamv1.User{Id: h.m.userID, Email: email, DisplayName: simlib.UserDisplayName, Status: string(iampub.UserActive)},
	}), nil
}

func (mockAccountHandler) UpdateMyProfile(ctx context.Context, req *connect.Request[iamv1.UpdateMyProfileRequest]) (*connect.Response[iamv1.UpdateMyProfileResponse], error) {
	if err := rpckit.ValidateProtoMessage(req.Msg); err != nil {
		return nil, rpckit.ToConnectError(ctx, err)
	}
	return connect.NewResponse(&iamv1.UpdateMyProfileResponse{}), nil
}

func (h mockAccountHandler) BeginStepUp(_ context.Context, _ *connect.Request[iamv1.BeginStepUpRequest]) (*connect.Response[iamv1.BeginStepUpResponse], error) {
	h.m.mu.Lock()
	email := h.m.userEmail
	h.m.mu.Unlock()
	h.m.addMail(email, "Step-up code", "Your verification code is: 778899")
	return connect.NewResponse(&iamv1.BeginStepUpResponse{
		Methods:     []string{"email_otp"},
		ChallengeId: uuid.NewV4().String(),
		ExpiresAt:   timestamppb.New(time.Now().Add(5 * time.Minute)),
	}), nil
}

func (mockAccountHandler) VerifyStepUp(ctx context.Context, req *connect.Request[iamv1.VerifyStepUpRequest]) (*connect.Response[iamv1.VerifyStepUpResponse], error) {
	if req.Msg.GetOtpCode() != "778899" {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, iampub.CodeOTPInvalid, "invalid stepup otp"))
	}
	return connect.NewResponse(&iamv1.VerifyStepUpResponse{}), nil
}

func (h mockAccountHandler) BeginEmailChange(_ context.Context, req *connect.Request[iamv1.BeginEmailChangeRequest]) (*connect.Response[iamv1.BeginEmailChangeResponse], error) {
	id := uuid.NewV4().String()
	h.m.mu.Lock()
	h.m.pendingChangeID = id
	h.m.pendingNextEmail = req.Msg.GetNewEmail()
	h.m.mu.Unlock()
	return connect.NewResponse(&iamv1.BeginEmailChangeResponse{
		RequestId: id,
		ExpiresAt: timestamppb.New(time.Now().Add(20 * time.Minute)),
	}), nil
}

func (h mockAccountHandler) GetPendingEmailChange(_ context.Context, _ *connect.Request[iamv1.GetPendingEmailChangeRequest]) (*connect.Response[iamv1.GetPendingEmailChangeResponse], error) {
	h.m.mu.Lock()
	id, next := h.m.pendingChangeID, h.m.pendingNextEmail
	h.m.mu.Unlock()
	if id == "" {
		return connect.NewResponse(&iamv1.GetPendingEmailChangeResponse{}), nil
	}
	return connect.NewResponse(&iamv1.GetPendingEmailChangeResponse{
		Pending: &iamv1.PendingEmailChange{RequestId: id, NewEmail: next},
	}), nil
}

func (h mockAccountHandler) AbortPendingEmailChange(_ context.Context, _ *connect.Request[iamv1.AbortPendingEmailChangeRequest]) (*connect.Response[iamv1.AbortPendingEmailChangeResponse], error) {
	h.m.mu.Lock()
	h.m.pendingChangeID = ""
	h.m.pendingNextEmail = ""
	h.m.mu.Unlock()
	return connect.NewResponse(&iamv1.AbortPendingEmailChangeResponse{}), nil
}

func (h mockTeamHandler) GetCurrentTeam(_ context.Context, _ *connect.Request[iamv1.GetCurrentTeamRequest]) (*connect.Response[iamv1.GetCurrentTeamResponse], error) {
	return connect.NewResponse(&iamv1.GetCurrentTeamResponse{
		Team:        &iamv1.Team{Id: h.m.teamID, Slug: "sim-sec-team", DisplayName: "Sim Sec Team", Status: string(iampub.TeamActive)},
		MyRole:      string(iampub.RoleOwner),
		Permissions: []string{string(iampub.PermTeamRead), string(iampub.PermInvitationManage)},
	}), nil
}

func (h mockTeamHandler) ListTeamMembers(ctx context.Context, req *connect.Request[iamv1.ListTeamMembersRequest]) (*connect.Response[iamv1.ListTeamMembersResponse], error) {
	if req.Msg.GetLimit() < 0 {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindInvalidInput, pagination.CodeInvalidLimit, "limit must be non-negative"))
	}
	h.m.mu.Lock()
	email := h.m.userEmail
	h.m.mu.Unlock()
	return connect.NewResponse(&iamv1.ListTeamMembersResponse{
		Items: []*iamv1.TeamMember{{
			TeamId:      h.m.teamID,
			UserId:      h.m.userID,
			Role:        string(iampub.RoleOwner),
			Email:       email,
			DisplayName: simlib.UserDisplayName,
			UserStatus:  string(iampub.UserActive),
		}},
	}), nil
}

func (h mockTeamHandler) CreateTeamInvitation(ctx context.Context, req *connect.Request[iamv1.CreateTeamInvitationRequest]) (*connect.Response[iamv1.CreateTeamInvitationResponse], error) {
	if req.Header().Get(httpkit.HeaderAuthorization) == "Bearer "+h.m.narrowPAT {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "auth.forbidden", "narrow pat denied"))
	}
	h.m.mu.Lock()
	if strings.EqualFold(h.m.inviteEmail, req.Msg.GetEmail()) {
		h.m.mu.Unlock()
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindConflict, iampub.CodeInvitationAlreadyPending, "already pending"))
	}
	h.m.inviteEmail = req.Msg.GetEmail()
	h.m.inviteToken = "mc_inv_initialtoken123456"
	tok := h.m.inviteToken
	h.m.mu.Unlock()
	h.m.addMail(req.Msg.GetEmail(), "Team Invite", "Accept: http://127.0.0.1:3000/teams/invites/"+tok)
	return connect.NewResponse(&iamv1.CreateTeamInvitationResponse{
		Invitation: &iamv1.TeamInvitation{Id: h.m.inviteID, TeamId: h.m.teamID, Email: req.Msg.GetEmail(), Status: string(iampub.InvitationPending)},
	}), nil
}

func (h mockTeamHandler) ResendTeamInvitation(_ context.Context, _ *connect.Request[iamv1.ResendTeamInvitationRequest]) (*connect.Response[iamv1.ResendTeamInvitationResponse], error) {
	h.m.mu.Lock()
	h.m.inviteToken = "mc_inv_rotatedtoken654321"
	email, tok := h.m.inviteEmail, h.m.inviteToken
	h.m.mu.Unlock()
	h.m.addMail(email, "Team Invite Resent", "Accept: http://127.0.0.1:3000/teams/invites/"+tok)
	return connect.NewResponse(&iamv1.ResendTeamInvitationResponse{
		Invitation: &iamv1.TeamInvitation{Id: h.m.inviteID, TeamId: h.m.teamID, Email: email, Status: string(iampub.InvitationPending)},
	}), nil
}

func (h mockTeamHandler) InspectInvitation(ctx context.Context, req *connect.Request[iamv1.InspectInvitationRequest]) (*connect.Response[iamv1.InspectInvitationResponse], error) {
	h.m.mu.Lock()
	cur := h.m.inviteToken
	h.m.mu.Unlock()
	if req.Msg.GetToken() != cur {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindNotFound, iampub.CodeInviteNotFound, "invite not found"))
	}
	return connect.NewResponse(&iamv1.InspectInvitationResponse{Status: string(iampub.InvitationPending)}), nil
}

func (h mockCredHandler) CreatePersonalAccessToken(_ context.Context, req *connect.Request[iamv1.CreatePersonalAccessTokenRequest]) (*connect.Response[iamv1.CreatePersonalAccessTokenResponse], error) {
	return connect.NewResponse(&iamv1.CreatePersonalAccessTokenResponse{
		Token:    &iamv1.PersonalAccessToken{Id: uuid.NewV7().String(), Scopes: req.Msg.GetScopes(), ScopedTeamId: req.Msg.GetScopedTeamId()},
		RawToken: h.m.narrowPAT,
	}), nil
}

func (mockCredHandler) RevokePersonalAccessToken(_ context.Context, _ *connect.Request[iamv1.RevokePersonalAccessTokenRequest]) (*connect.Response[iamv1.RevokePersonalAccessTokenResponse], error) {
	return connect.NewResponse(&iamv1.RevokePersonalAccessTokenResponse{}), nil
}

func (mockNotifHandler) UpdatePreferences(ctx context.Context, req *connect.Request[notifv1.UpdatePreferencesRequest]) (*connect.Response[notifv1.UpdatePreferencesResponse], error) {
	for _, p := range req.Msg.GetPatches() {
		for ch := range p.GetChannels() {
			if ch != notifpub.ChannelEmail && ch != notifpub.ChannelInApp {
				return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindInvalidInput, notifpub.CodeInvalidInput, "unknown channel"))
			}
		}
	}
	return connect.NewResponse(&notifv1.UpdatePreferencesResponse{}), nil
}

func (h mockStaffHandler) GetStaffMe(ctx context.Context, req *connect.Request[iamadminv1.GetStaffMeRequest]) (*connect.Response[iamadminv1.GetStaffMeResponse], error) {
	if h.m.unauthStaff {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, iampub.CodeInvalidStaffSession, "unauthenticated"))
	}
	now := timestamppb.Now()
	switch req.Header().Get(httpkit.HeaderAuthorization) {
	case "Bearer " + h.m.superadminToken:
		return connect.NewResponse(&iamadminv1.GetStaffMeResponse{
			Staff:       &iamadminv1.StaffUser{Id: h.m.superadminID, Role: iampub.StaffSuperadmin, Status: iampub.StaffStatusActive, CreatedAt: now, UpdatedAt: now},
			Permissions: []string{"staff:read", string(iampub.PermStaffGovernanceWrite)},
		}), nil
	case "Bearer " + h.m.opsToken:
		return connect.NewResponse(&iamadminv1.GetStaffMeResponse{
			Staff:       &iamadminv1.StaffUser{Id: h.m.opsID, Role: iampub.StaffOps, Status: iampub.StaffStatusActive, CreatedAt: now, UpdatedAt: now},
			Permissions: []string{"staff:read", string(iampub.PermStaffWrite)},
		}), nil
	default:
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, iampub.CodeInvalidStaffSession, "unauthenticated"))
	}
}

func (h mockStaffHandler) UpdateStaffUserStatus(ctx context.Context, req *connect.Request[iamadminv1.UpdateStaffUserStatusRequest]) (*connect.Response[iamadminv1.UpdateStaffUserStatusResponse], error) {
	if req.Header().Get(httpkit.HeaderAuthorization) == "Bearer "+h.m.opsToken {
		return nil, rpckit.ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "auth.forbidden", "ops denied"))
	}
	return connect.NewResponse(&iamadminv1.UpdateStaffUserStatusResponse{}), nil
}

func TestOSSSamplePayloadsCoverAllRegisteredTemplates(t *testing.T) {
	t.Parallel()

	mod := newNotificationsModule("")
	t.Cleanup(func() { _ = mod.Close() })

	registered := mod.RegisteredTemplateIDs()
	if len(registered) == 0 {
		t.Fatal("expected non-empty OSS RegisteredTemplateIDs()")
	}

	samples := ossSamplePayloads()
	for _, id := range registered {
		if _, ok := samples[id]; !ok {
			t.Errorf("registered OSS template %q has no sample payload in devsim", id)
		}
	}

	emails, inboxItems, err := renderAllOSSGallery(mod)
	if err != nil {
		t.Fatalf("renderAllOSSGallery failed: %v", err)
	}
	const wantLocales = 4
	if len(emails)+len(inboxItems) != len(registered)*wantLocales {
		t.Fatalf("rendered total = %d (emails=%d inbox=%d), want %d (%d templates x %d locales)",
			len(emails)+len(inboxItems), len(emails), len(inboxItems), len(registered)*wantLocales, len(registered), wantLocales)
	}

	for _, e := range emails {
		if strings.TrimSpace(e.Subject) == "" {
			t.Errorf("empty subject for (%s, %s)", e.TemplateID, e.Locale)
		}
		if strings.TrimSpace(e.TextBody) == "" {
			t.Errorf("empty text body for (%s, %s)", e.TemplateID, e.Locale)
		}
		if strings.TrimSpace(e.HTMLBody) == "" {
			t.Errorf("empty html body for (%s, %s)", e.TemplateID, e.Locale)
		}
		if !strings.Contains(e.HTMLBody, `style="`) {
			t.Errorf("rendered HTML for (%s, %s) missing inline style attributes", e.TemplateID, e.Locale)
		}
		if e.HTMLBytes <= 0 || e.HTMLBytes >= 90*1024 {
			t.Errorf("rendered HTML size for (%s, %s) = %d bytes, want (0, 90KB)", e.TemplateID, e.Locale, e.HTMLBytes)
		}
	}
	for _, in := range inboxItems {
		if strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.TextBody) == "" {
			t.Errorf("empty inbox output for (%s, %s): %+v", in.TemplateID, in.Locale, in)
		}
	}
}

func TestMailpitAuditParsingAndThreshold(t *testing.T) {
	t.Parallel()

	rendered := []simlib.RenderedEmailItem{
		{
			TemplateID: "auth.otp.v1",
			Locale:     "en-US",
			Subject:    "Your sign-in code",
			HTMLBody:   `<div style="color:#111">482910</div>`,
			HTMLBytes:  35,
		},
		{
			TemplateID: "team.invited.v1",
			Locale:     "ja-JP",
			Subject:    "Team Invitation",
			HTMLBody:   `<div style="color:#111">Join</div>`,
			HTMLBytes:  33,
		},
	}

	runMockAudit := func(t *testing.T, scores map[string]float64, minScore float64) (galleryAuditReport, error) {
		t.Helper()
		const runID = "gal-test0001"
		mux := http.NewServeMux()
		mux.HandleFunc("GET /api/v1/messages", func(w http.ResponseWriter, _ *http.Request) {
			resp := simlib.MailpitMessagesResponse{
				Total:         2,
				MessagesCount: 2,
				Messages: []simlib.MailpitMessageSummary{
					{ID: "msg-otp", Subject: simlib.GallerySubjectMarker(runID, "auth.otp.v1", "en-US") + " Your sign-in code"},
					{ID: "msg-inv", Subject: simlib.GallerySubjectMarker(runID, "team.invited.v1", "ja-JP") + " Team Invitation"},
				},
			}
			raw, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		})
		mux.HandleFunc("GET /api/v1/message/{id}/html-check", func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			supported := scores[id]
			resp := simlib.MailpitHTMLCheckResponse{
				Total: simlib.MailpitHTMLCheckTotal{
					Nodes:       42,
					Tests:       20,
					Supported:   supported,
					Partial:     2.0,
					Unsupported: 100.0 - supported - 2.0,
				},
				Warnings: []simlib.MailpitHTMLCheckWarning{
					{
						Slug:     "css-border-radius",
						Title:    "border-radius",
						Category: "css",
						URL:      "https://www.caniemail.com/features/css-border-radius/",
						Score: simlib.MailpitHTMLWarningScore{
							Found:       2,
							Supported:   88.0,
							Partial:     4.0,
							Unsupported: 8.0,
						},
					},
				},
			}
			raw, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		})
		mux.HandleFunc("GET /api/v1/message/{id}/link-check", func(w http.ResponseWriter, _ *http.Request) {
			resp := simlib.MailpitLinkCheckResponse{
				Errors: 0,
				Links: []simlib.MailpitCheckedLink{
					{URL: "http://127.0.0.1:3000/teams/invites/devsim-invite-token", StatusCode: 200, Status: "200 OK"},
				},
			}
			raw, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		})

		srv := httptest.NewTestServer(t, mux)
		srv.Start()
		mp := simlib.NewMailpitClient(srv.URL, srv.Client(), simlib.DefaultMailpitListLimit)
		return simlib.AuditRenderedGallery(t.Context(), mp, runID, rendered, nil, minScore, true)
	}

	t.Run("pass_above_threshold", func(t *testing.T) {
		t.Parallel()
		rep, err := runMockAudit(t, map[string]float64{"msg-otp": 97.5, "msg-inv": 92.0}, 85.0)
		if err != nil {
			t.Fatalf("expected audit above threshold to pass, got %v", err)
		}
		if !rep.Passed || rep.FailedCount != 0 || len(rep.Emails) != 2 {
			t.Fatalf("unexpected passing audit report: %+v", rep)
		}
		if rep.Emails[0].HTMLScore != 97.5 || len(rep.Emails[0].Warnings) != 1 || rep.Emails[0].LinkCount != 1 {
			t.Fatalf("unexpected parsed audit details: %+v", rep.Emails[0])
		}
	})

	t.Run("fail_below_threshold", func(t *testing.T) {
		t.Parallel()
		rep, err := runMockAudit(t, map[string]float64{"msg-otp": 96.0, "msg-inv": 72.5}, 85.0)
		if !errors.Is(err, simlib.ErrHTMLScoreBelowThreshold) {
			t.Fatalf("expected %v, got %v", simlib.ErrHTMLScoreBelowThreshold, err)
		}
		if rep.Passed || rep.FailedCount != 1 {
			t.Fatalf("expected FailedCount=1 and Passed=false, got %+v", rep)
		}
		if rep.Emails[1].Passed || rep.Emails[1].HTMLScore != 72.5 {
			t.Fatalf("expected msg-inv to fail with score 72.5, got %+v", rep.Emails[1])
		}
	})
}

func TestRefusesRemoteTargetWithoutFlag(t *testing.T) {
	t.Parallel()

	baseLoopback := simOptions{
		baseURL:     "http://127.0.0.1:18080",
		adminURL:    "http://localhost:18081",
		internalURL: "http://[::1]:19090",
		mailpitURL:  "http://127.0.0.1:18025",
		smtpAddr:    "127.0.0.1:11025",
	}
	if err := validateTargetSafety(baseLoopback); err != nil {
		t.Fatalf("expected loopback targets to pass without -allow-remote, got %v", err)
	}

	remoteCases := map[string]func(*simOptions){
		"remote_base_url":     func(o *simOptions) { o.baseURL = "https://api.memoh.example" },
		"remote_admin_url":    func(o *simOptions) { o.adminURL = "https://admin.memoh.example" },
		"remote_internal_url": func(o *simOptions) { o.internalURL = "http://10.0.0.5:19090" },
		"remote_mailpit_url":  func(o *simOptions) { o.mailpitURL = "http://mailpit.internal:8025" },
		"remote_smtp_addr":    func(o *simOptions) { o.smtpAddr = "smtp.memoh.example:587" },
	}
	for name, mutate := range remoteCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := baseLoopback
			mutate(&opts)
			if err := validateTargetSafety(opts); !errors.Is(err, errRemoteTargetRefused) {
				t.Fatalf("validateTargetSafety(%s) = %v, want %v", name, err, errRemoteTargetRefused)
			}

			opts.allowRemote = true
			if err := validateTargetSafety(opts); err != nil {
				t.Fatalf("validateTargetSafety(%s, allowRemote=true) unexpectedly failed: %v", name, err)
			}
		})
	}
}

func TestSecurityScenarioEndToEndWithMockServer(t *testing.T) {
	t.Parallel()

	t.Run("with_explicit_seed_json_runs_staff_checks", func(t *testing.T) {
		t.Parallel()
		mock := newMockSecurityBackend(false)
		pubSrv := httptest.NewTestServer(t, mock.publicHandler())
		pubSrv.Start()
		admSrv := httptest.NewTestServer(t, mock.adminHandler())
		admSrv.Start()
		mpSrv := httptest.NewTestServer(t, mock.mailpitHandler())
		mpSrv.Start()

		seedJSON := fmt.Sprintf(
			`{"superadmin_staff_id":"01900000-0000-7000-8000-000000000020","credentials":{"superadmin_staff_token":%q,"ops_staff_token":%q}}`,
			mock.superadminToken, mock.opsToken,
		)
		opts := simOptions{
			scenario:   scenarioSecurity,
			baseURL:    pubSrv.URL,
			adminURL:   admSrv.URL,
			mailpitURL: mpSrv.URL,
			seedJSON:   seedJSON,
		}
		logger := slog.New(slog.DiscardHandler)
		rep, err := executeSimMode(t.Context(), opts, simlib.NewMailpitClient(mpSrv.URL, mpSrv.Client(), simlib.DefaultMailpitListLimit), logger)
		if err != nil {
			t.Fatalf("executeSimMode(security) failed: %v", err)
		}
		if rep.Security == nil || !rep.Security.StaffChecked || len(rep.Security.Steps) < 12 {
			t.Fatalf("unexpected security report: %+v", rep.Security)
		}
		var out bytes.Buffer
		if writeErr := writeSimSummary(&out, rep); writeErr != nil {
			t.Fatalf("writeSimSummary failed: %v", writeErr)
		}
		if !strings.Contains(out.String(), "staff_checked=true") {
			t.Fatalf("summary missing staff_checked=true:\n%s", out.String())
		}
	})

	t.Run("skips_staff_checks_gracefully_when_unseeded", func(t *testing.T) {
		t.Parallel()
		mock := newMockSecurityBackend(true)
		pubSrv := httptest.NewTestServer(t, mock.publicHandler())
		pubSrv.Start()
		admSrv := httptest.NewTestServer(t, mock.adminHandler())
		admSrv.Start()
		mpSrv := httptest.NewTestServer(t, mock.mailpitHandler())
		mpSrv.Start()

		rep, err := runSecurityScenario(t.Context(), simOptions{
			baseURL:    pubSrv.URL,
			adminURL:   admSrv.URL,
			mailpitURL: mpSrv.URL,
		}, simlib.NewMailpitClient(mpSrv.URL, mpSrv.Client(), simlib.DefaultMailpitListLimit))
		if err != nil {
			t.Fatalf("runSecurityScenario(unseeded) failed: %v", err)
		}
		if rep.StaffChecked {
			t.Fatalf("expected StaffChecked=false when admin unseeded, got %+v", rep)
		}
	})

	t.Run("rejects_unknown_scenario_and_parses_seed_file", func(t *testing.T) {
		t.Parallel()
		logger := slog.New(slog.DiscardHandler)
		_, err := executeSimMode(t.Context(), simOptions{scenario: "nonexistent"}, simlib.NewMailpitClient("http://127.0.0.1:18025", nil, simlib.DefaultMailpitListLimit), logger)
		if !errors.Is(err, errInvalidScenario) {
			t.Fatalf("executeSimMode(nonexistent) = %v, want %v", err, errInvalidScenario)
		}

		seedFile := filepath.Join(t.TempDir(), "seed.json")
		raw := `{"superadmin_staff_id":"01900000-0000-7000-8000-000000000020","credentials":{"superadmin_staff_token":"sa-tok","ops_staff_token":"ops-tok"}}`
		if writeErr := os.WriteFile(seedFile, []byte(raw), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		creds, err := resolveSecurityStaffCreds(simOptions{seedJSON: seedFile})
		if err != nil {
			t.Fatalf("resolveSecurityStaffCreds(file) failed: %v", err)
		}
		if !creds.explicit || creds.superadminBearer != "sa-tok" || creds.opsBearer != "ops-tok" || !strings.HasPrefix(creds.superadminID, "stf_") {
			t.Fatalf("unexpected parsed seed creds: %+v", creds)
		}
	})
}
