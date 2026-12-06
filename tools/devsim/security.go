package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/tools/devsim/simlib"
)

const (
	secEvilOrigin        = "https://evil.example"
	secUnregisteredPath  = "/memoh.nonexistent.v1.FakeService/Nope"
	secStaffAuditReason  = "devsim security verification"
	secMaxProbeBodyBytes = 16 << 10
)

var secInviteTokenRe = regexp.MustCompile(`/teams/invites/([[:alnum:]_]+)`)

type securityReport struct {
	Email        string      `json:"email"`
	UserID       string      `json:"user_id"`
	TeamID       string      `json:"team_id"`
	StaffChecked bool        `json:"staff_checked"`
	Steps        []stepTrace `json:"steps"`
}

type securityClients struct {
	baseURL    string
	adminURL   string
	httpClient *http.Client
	rawHTTP    *http.Client
	auth       iamv1connect.AuthServiceClient
	account    iamv1connect.AccountServiceClient
	team       iamv1connect.TeamServiceClient
	cred       iamv1connect.CredentialServiceClient
	notif      notificationsv1connect.NotificationServiceClient
	machine    iamv1connect.TeamServiceClient
	staff      iamadminv1connect.StaffServiceClient
}

type securityStaffCreds struct {
	explicit         bool
	superadminBearer string
	opsBearer        string
	superadminID     string
}

type ossSeedJSONDoc struct {
	SuperadminStaffID string `json:"superadmin_staff_id"`
	Credentials       struct {
		SuperadminStaffToken string `json:"superadmin_staff_token"`
		OpsStaffToken        string `json:"ops_staff_token"`
	} `json:"credentials"`
}

func newSecurityClients(baseURL, adminURL string) (securityClients, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return securityClients{}, fmt.Errorf("create security cookie jar: %w", err)
	}
	browserHTTP := &http.Client{Jar: jar, Timeout: simlib.DefaultHTTPTimeout}
	rawHTTP := &http.Client{Timeout: simlib.DefaultHTTPTimeout}
	out := securityClients{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		adminURL:   strings.TrimRight(strings.TrimSpace(adminURL), "/"),
		httpClient: browserHTTP,
		rawHTTP:    rawHTTP,
		auth:       iamv1connect.NewAuthServiceClient(browserHTTP, baseURL),
		account:    iamv1connect.NewAccountServiceClient(browserHTTP, baseURL),
		team:       iamv1connect.NewTeamServiceClient(browserHTTP, baseURL),
		cred:       iamv1connect.NewCredentialServiceClient(browserHTTP, baseURL),
		notif:      notificationsv1connect.NewNotificationServiceClient(browserHTTP, baseURL),
		machine:    iamv1connect.NewTeamServiceClient(rawHTTP, baseURL),
	}
	if out.adminURL != "" {
		out.staff = iamadminv1connect.NewStaffServiceClient(rawHTTP, out.adminURL)
	}
	return out, nil
}

func runSecurityScenario(
	ctx context.Context,
	opts simOptions,
	mp *mailpitClient,
) (securityReport, error) {
	clients, err := newSecurityClients(opts.baseURL, opts.adminURL)
	if err != nil {
		return securityReport{}, err
	}
	shortID := strings.ReplaceAll(uuid.NewV4().String(), "-", "")[:10]
	email := fmt.Sprintf("sim-sec-%s@dev.memoh.local", shortID)
	report := securityReport{Email: email}

	loginMsgID, err := runSecurityAuthAndTeamChecks(ctx, clients, mp, &report)
	if err != nil {
		return report, err
	}
	if err := runSecurityInviteAndEmailChecks(ctx, clients, mp, shortID, loginMsgID, &report); err != nil {
		return report, err
	}
	if err := runSecurityEdgeAndHygieneChecks(ctx, clients, opts.cfgPath, &report); err != nil {
		return report, err
	}
	if err := runSecurityStaffChecks(ctx, clients, opts, &report); err != nil {
		return report, err
	}
	return report, nil
}

func runSecurityAuthAndTeamChecks(
	ctx context.Context,
	c securityClients,
	mp *mailpitClient,
	report *securityReport,
) (string, error) {
	challengeID, step1, err := simlib.StepSendEmailOTP(ctx, c.auth, report.Email)
	if err != nil {
		return "", err
	}
	report.Steps = append(report.Steps, step1)

	otpCode, loginMsgID, step2, err := mp.WaitForPattern(ctx, report.Email, "", simlib.OTPExplicitRegex, simlib.OTPDigitsRegex, "WaitLoginOTP")
	if err != nil {
		return "", err
	}
	report.Steps = append(report.Steps, step2)

	userID, teamID, step3, err := simlib.StepVerifyEmailOTP(ctx, c.auth, report.Email, challengeID, otpCode)
	if err != nil {
		return "", err
	}
	report.UserID, report.TeamID = userID, teamID
	report.Steps = append(report.Steps, step3)

	stepTeam, err := stepVerifyCurrentTeamAndMembers(ctx, c.team, report.TeamID, report.Email)
	if err != nil {
		return "", err
	}
	report.Steps = append(report.Steps, stepTeam)
	return loginMsgID, nil
}

func runSecurityInviteAndEmailChecks(
	ctx context.Context,
	c securityClients,
	mp *mailpitClient,
	shortID, loginMsgID string,
	report *securityReport,
) error {
	invStep, err := stepVerifyDuplicateAndResendInvite(ctx, c.team, mp, report.TeamID, fmt.Sprintf("sim-sec-inv-%s@dev.memoh.local", shortID))
	if err != nil {
		return err
	}
	report.Steps = append(report.Steps, invStep)

	abortStep, err := stepVerifyAbortPendingEmailChange(ctx, c.account, mp, report.Email, fmt.Sprintf("sim-sec-next-%s@dev.memoh.local", shortID), loginMsgID)
	if err != nil {
		return err
	}
	report.Steps = append(report.Steps, abortStep)
	return nil
}

func runSecurityEdgeAndHygieneChecks(
	ctx context.Context,
	c securityClients,
	cfgPath string,
	report *securityReport,
) error {
	steps := []func() (stepTrace, error){
		func() (stepTrace, error) {
			return stepVerifyNarrowPATDenial(ctx, c, report.TeamID, resolveSimCredEnv(cfgPath))
		},
		func() (stepTrace, error) { return stepVerifyCSRFRejected(ctx, c) },
		func() (stepTrace, error) { return stepVerifyUnregisteredRoute404(ctx, c) },
		func() (stepTrace, error) { return stepVerifyNULByteRejected(ctx, c.account) },
		func() (stepTrace, error) { return stepVerifyNegativeLimitRejected(ctx, c.team, report.TeamID) },
		func() (stepTrace, error) { return stepVerifyFabricatedChannelRejected(ctx, c.notif) },
	}
	for _, fn := range steps {
		st, err := fn()
		if err != nil {
			return err
		}
		report.Steps = append(report.Steps, st)
	}
	return nil
}

func stepVerifyCurrentTeamAndMembers(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	teamID, email string,
) (stepTrace, error) {
	start := time.Now()
	teamReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	teamReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	teamResp, err := teamClient.GetCurrentTeam(ctx, teamReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security GetCurrentTeam: %w", err)
	}
	if valErr := validateCurrentTeamResponse(teamResp.Msg, teamID); valErr != nil {
		return stepTrace{}, valErr
	}

	memReq := connect.NewRequest(&iamv1.ListTeamMembersRequest{Limit: 20})
	memReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	memResp, err := teamClient.ListTeamMembers(ctx, memReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security ListTeamMembers: %w", err)
	}
	if valErr := validateHydratedOwnerMember(memResp.Msg.GetItems(), email); valErr != nil {
		return stepTrace{}, valErr
	}
	return stepTrace{
		Name:       "TeamAndMemberHydration",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    teamResp.Header().Get(httpkit.HeaderTraceID),
		Note:       fmt.Sprintf("role=%s perms=%d", teamResp.Msg.GetMyRole(), len(teamResp.Msg.GetPermissions())),
	}, nil
}

func validateCurrentTeamResponse(msg *iamv1.GetCurrentTeamResponse, teamID string) error {
	gotID := msg.GetTeam().GetId()
	if !strings.HasPrefix(gotID, "tm_") || gotID != teamID {
		return fmt.Errorf("security GetCurrentTeam id = %q, want tm_ prefix matching %q", gotID, teamID)
	}
	if msg.GetMyRole() != string(iampub.RoleOwner) {
		return fmt.Errorf("security GetCurrentTeam my_role = %q, want OWNER", msg.GetMyRole())
	}
	if !slices.Contains(msg.GetPermissions(), string(iampub.PermTeamRead)) {
		return fmt.Errorf("security GetCurrentTeam permissions missing %s: %v", iampub.PermTeamRead, msg.GetPermissions())
	}
	return nil
}

func validateHydratedOwnerMember(items []*iamv1.TeamMember, email string) error {
	for _, m := range items {
		if strings.EqualFold(m.GetEmail(), email) {
			if strings.TrimSpace(m.GetDisplayName()) == "" || m.GetUserStatus() != string(iampub.UserActive) {
				return fmt.Errorf("security TeamMember hydration incomplete: %+v", m)
			}
			return nil
		}
	}
	return fmt.Errorf("security ListTeamMembers missing owner %s (got %d items)", email, len(items))
}

func stepVerifyDuplicateAndResendInvite(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	mp *mailpitClient,
	teamID, inviteeEmail string,
) (stepTrace, error) {
	start := time.Now()
	invID, firstMsgID, oldToken, err := createAndExtractInvite(ctx, teamClient, mp, teamID, inviteeEmail)
	if err != nil {
		return stepTrace{}, err
	}
	dupReq := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{Email: inviteeEmail, Role: string(iampub.RoleMember), Locale: simlib.DefaultLocale})
	dupReq.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	dupReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	_, dupErr := teamClient.CreateTeamInvitation(ctx, dupReq)
	if checkErr := simlib.RequireConnectCode(dupErr, connect.CodeAlreadyExists, iampub.CodeInvitationAlreadyPending, "duplicate pending invite"); checkErr != nil {
		return stepTrace{}, checkErr
	}

	resendReq := connect.NewRequest(&iamv1.ResendTeamInvitationRequest{InvitationId: invID, Locale: simlib.DefaultLocale})
	resendReq.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	resendReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	resendResp, err := teamClient.ResendTeamInvitation(ctx, resendReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security ResendTeamInvitation: %w", err)
	}
	newToken, _, _, err := mp.WaitForPattern(ctx, inviteeEmail, firstMsgID, secInviteTokenRe, nil, "WaitResendInvite")
	if err != nil {
		return stepTrace{}, err
	}
	if newToken == oldToken {
		return stepTrace{}, errors.New("security ResendTeamInvitation did not rotate invite token")
	}
	if checkErr := verifyRotatedInviteTokens(ctx, teamClient, oldToken, newToken); checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "InviteDupAndResend",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resendResp.Header().Get(httpkit.HeaderTraceID),
		Note:       "dup=409 rotated_token_verified",
	}, nil
}

func createAndExtractInvite(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	mp *mailpitClient,
	teamID, inviteeEmail string,
) (string, string, string, error) {
	req := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{
		Email:  inviteeEmail,
		Role:   string(iampub.RoleMember),
		Locale: simlib.DefaultLocale,
	})
	req.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	req.Header().Set(httpkit.DefaultTeamHeader, teamID)
	resp, err := teamClient.CreateTeamInvitation(ctx, req)
	if err != nil {
		return "", "", "", fmt.Errorf("security CreateTeamInvitation: %w", err)
	}
	tok, msgID, _, err := mp.WaitForPattern(ctx, inviteeEmail, "", secInviteTokenRe, nil, "WaitInitialInvite")
	if err != nil {
		return "", "", "", err
	}
	return resp.Msg.GetInvitation().GetId(), msgID, tok, nil
}

func verifyRotatedInviteTokens(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	oldToken, newToken string,
) error {
	_, oldErr := teamClient.InspectInvitation(ctx, connect.NewRequest(&iamv1.InspectInvitationRequest{Token: oldToken}))
	if err := simlib.RequireConnectCode(oldErr, connect.CodeNotFound, iampub.CodeInviteNotFound, "inspect rotated-out invite token"); err != nil {
		return err
	}
	newResp, err := teamClient.InspectInvitation(ctx, connect.NewRequest(&iamv1.InspectInvitationRequest{Token: newToken}))
	if err != nil {
		return fmt.Errorf("security InspectInvitation(newToken): %w", err)
	}
	if newResp.Msg.GetStatus() != string(iampub.InvitationPending) {
		return fmt.Errorf("security InspectInvitation(newToken) status = %q, want PENDING", newResp.Msg.GetStatus())
	}
	return nil
}

func stepVerifyAbortPendingEmailChange(
	ctx context.Context,
	acct iamv1connect.AccountServiceClient,
	mp *mailpitClient,
	currentEmail, nextEmail, loginMsgID string,
) (stepTrace, error) {
	start := time.Now()
	if err := completeEmailStepUp(ctx, acct, mp, currentEmail, loginMsgID); err != nil {
		return stepTrace{}, err
	}
	beginReq := connect.NewRequest(&iamv1.BeginEmailChangeRequest{NewEmail: nextEmail})
	beginReq.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	beginResp, err := acct.BeginEmailChange(ctx, beginReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security BeginEmailChange: %w", err)
	}
	pendingBefore, err := acct.GetPendingEmailChange(ctx, connect.NewRequest(&iamv1.GetPendingEmailChangeRequest{}))
	if err != nil {
		return stepTrace{}, fmt.Errorf("security GetPendingEmailChange before abort: %w", err)
	}
	if pendingBefore.Msg.GetPending().GetRequestId() != beginResp.Msg.GetRequestId() {
		return stepTrace{}, fmt.Errorf("security GetPendingEmailChange before abort mismatch: got %q, want %q", pendingBefore.Msg.GetPending().GetRequestId(), beginResp.Msg.GetRequestId())
	}

	abortReq := connect.NewRequest(&iamv1.AbortPendingEmailChangeRequest{})
	abortReq.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	abortResp, err := acct.AbortPendingEmailChange(ctx, abortReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security AbortPendingEmailChange: %w", err)
	}
	pendingAfter, err := acct.GetPendingEmailChange(ctx, connect.NewRequest(&iamv1.GetPendingEmailChangeRequest{}))
	if err != nil {
		return stepTrace{}, fmt.Errorf("security GetPendingEmailChange after abort: %w", err)
	}
	if pendingAfter.Msg.GetPending() != nil {
		return stepTrace{}, fmt.Errorf("security pending email change remained after abort: %+v", pendingAfter.Msg.GetPending())
	}
	meResp, err := acct.GetMe(ctx, connect.NewRequest(&iamv1.GetMeRequest{}))
	if err != nil {
		return stepTrace{}, fmt.Errorf("security GetMe after AbortPendingEmailChange: %w", err)
	}
	if !strings.EqualFold(meResp.Msg.GetUser().GetEmail(), currentEmail) {
		return stepTrace{}, fmt.Errorf("security GetMe email after abort = %q, want %q", meResp.Msg.GetUser().GetEmail(), currentEmail)
	}
	return stepTrace{
		Name:       "AbortPendingEmailChange",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    abortResp.Header().Get(httpkit.HeaderTraceID),
		Note:       "aborted_session_preserved",
	}, nil
}

func completeEmailStepUp(
	ctx context.Context,
	acct iamv1connect.AccountServiceClient,
	mp *mailpitClient,
	email, excludeMsgID string,
) error {
	req := connect.NewRequest(&iamv1.BeginStepUpRequest{})
	req.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	resp, err := acct.BeginStepUp(ctx, req)
	if err != nil {
		return fmt.Errorf("security BeginStepUp: %w", err)
	}
	code, _, _, err := mp.WaitForPattern(ctx, email, excludeMsgID, simlib.OTPExplicitRegex, simlib.OTPDigitsRegex, "WaitStepUpOTP")
	if err != nil {
		return err
	}
	verifyReq := connect.NewRequest(&iamv1.VerifyStepUpRequest{
		ChallengeId: resp.Msg.GetChallengeId(),
		OtpCode:     code,
	})
	verifyReq.Header().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	if _, err := acct.VerifyStepUp(ctx, verifyReq); err != nil {
		return fmt.Errorf("security VerifyStepUp: %w", err)
	}
	return nil
}
