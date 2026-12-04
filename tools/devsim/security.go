package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	secEvilOrigin           = "https://evil.example"
	secUnregisteredPath     = "/memoh.nonexistent.v1.FakeService/Nope"
	secSeedBase62Chars      = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	secSeedNamespace        = "memoh-oss-dev-seed-v1:"
	secDefaultSuperadminUID = "01900000-0000-7000-8000-000000000020"
	secStaffAuditReason     = "devsim security verification"
	secMaxProbeBodyBytes    = 16 << 10
)

var (
	secInviteTokenRe = regexp.MustCompile(`/teams/invites/([[:alnum:]_]+)`)
	secStepUpOTPRe   = regexp.MustCompile(`Your verification code is:\s*([0-9]{6})`)
)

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
	browserHTTP := &http.Client{Jar: jar, Timeout: simHTTPTimeout}
	rawHTTP := &http.Client{Timeout: simHTTPTimeout}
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
	challengeID, step1, err := stepSendEmailOTP(ctx, c.auth, report.Email)
	if err != nil {
		return "", err
	}
	report.Steps = append(report.Steps, step1)

	otpCode, loginMsgID, step2, err := stepWaitMailpitPattern(ctx, mp, report.Email, "", otpExplicitRe, otpDigitsRe, "WaitLoginOTP")
	if err != nil {
		return "", err
	}
	report.Steps = append(report.Steps, step2)

	userID, teamID, step3, err := stepVerifyEmailOTP(ctx, c.auth, report.Email, challengeID, otpCode)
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
	dupReq := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{Email: inviteeEmail, Role: string(iampub.RoleMember), Locale: defaultSimLocale})
	dupReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	dupReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	_, dupErr := teamClient.CreateTeamInvitation(ctx, dupReq)
	if checkErr := requireConnectCode(dupErr, connect.CodeAlreadyExists, iampub.CodeInvitationAlreadyPending, "duplicate pending invite"); checkErr != nil {
		return stepTrace{}, checkErr
	}

	resendReq := connect.NewRequest(&iamv1.ResendTeamInvitationRequest{InvitationId: invID, Locale: defaultSimLocale})
	resendReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	resendReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	resendResp, err := teamClient.ResendTeamInvitation(ctx, resendReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security ResendTeamInvitation: %w", err)
	}
	newToken, _, _, err := stepWaitMailpitPattern(ctx, mp, inviteeEmail, firstMsgID, secInviteTokenRe, nil, "WaitResendInvite")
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
		Locale: defaultSimLocale,
	})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	req.Header().Set(httpkit.DefaultTeamHeader, teamID)
	resp, err := teamClient.CreateTeamInvitation(ctx, req)
	if err != nil {
		return "", "", "", fmt.Errorf("security CreateTeamInvitation: %w", err)
	}
	tok, msgID, _, err := stepWaitMailpitPattern(ctx, mp, inviteeEmail, "", secInviteTokenRe, nil, "WaitInitialInvite")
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
	if err := requireConnectCode(oldErr, connect.CodeNotFound, iampub.CodeInviteNotFound, "inspect rotated-out invite token"); err != nil {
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
	beginReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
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
	abortReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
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
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	resp, err := acct.BeginStepUp(ctx, req)
	if err != nil {
		return fmt.Errorf("security BeginStepUp: %w", err)
	}
	code, _, _, err := stepWaitMailpitPattern(ctx, mp, email, excludeMsgID, secStepUpOTPRe, otpDigitsRe, "WaitStepUpOTP")
	if err != nil {
		return err
	}
	verifyReq := connect.NewRequest(&iamv1.VerifyStepUpRequest{
		ChallengeId: resp.Msg.GetChallengeId(),
		OtpCode:     code,
	})
	verifyReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	if _, err := acct.VerifyStepUp(ctx, verifyReq); err != nil {
		return fmt.Errorf("security VerifyStepUp: %w", err)
	}
	return nil
}

func stepVerifyNarrowPATDenial(
	ctx context.Context,
	c securityClients,
	teamID, credEnv string,
) (stepTrace, error) {
	start := time.Now()
	createReq := connect.NewRequest(&iamv1.CreatePersonalAccessTokenRequest{
		Name:         "devsim-sec-narrow-read",
		ScopedTeamId: teamID,
		Scopes:       []string{string(iampub.PermTeamRead)},
		Environment:  credEnv,
	})
	createReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	created, err := c.cred.CreatePersonalAccessToken(ctx, createReq)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security CreatePersonalAccessToken: %w", err)
	}
	rawPAT := created.Msg.GetRawToken()
	defer func() {
		revReq := connect.NewRequest(&iamv1.RevokePersonalAccessTokenRequest{TokenId: created.Msg.GetToken().GetId()})
		revReq.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
		_, _ = c.cred.RevokePersonalAccessToken(ctx, revReq)
	}()

	readReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	readReq.Header().Set(httpkit.HeaderAuthorization, "Bearer "+rawPAT)
	readReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	if _, err := c.machine.GetCurrentTeam(ctx, readReq); err != nil {
		return stepTrace{}, fmt.Errorf("security narrow PAT GetCurrentTeam failed: %w", err)
	}

	mutReq := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{
		Email: "sim-sec-pat-denied@dev.memoh.local",
		Role:  string(iampub.RoleMember),
	})
	mutReq.Header().Set(httpkit.HeaderAuthorization, "Bearer "+rawPAT)
	mutReq.Header().Set(httpkit.DefaultTeamHeader, teamID)
	_, mutErr := c.machine.CreateTeamInvitation(ctx, mutReq)
	if err := requireConnectCode(mutErr, connect.CodePermissionDenied, "", "narrow-scope PAT mutation"); err != nil {
		return stepTrace{}, err
	}
	return stepTrace{
		Name:       "NarrowScopePATDenial",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    created.Header().Get(httpkit.HeaderTraceID),
		Note:       "read=200 mutate=403",
	}, nil
}

func stepVerifyCSRFRejected(ctx context.Context, c securityClients) (stepTrace, error) {
	start := time.Now()
	parsed, err := url.Parse(c.baseURL)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security parse baseURL: %w", err)
	}
	if len(c.httpClient.Jar.Cookies(parsed)) == 0 {
		return stepTrace{}, errors.New("security CSRF check: browser cookie jar has no session cookie")
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+iamv1connect.AccountServiceUpdateMyProfileProcedure,
		bytes.NewBufferString(`{"displayName":"csrf-denied"}`),
	)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security build CSRF request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set(httpkit.HeaderOrigin, secEvilOrigin)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security CSRF probe: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, secMaxProbeBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		return stepTrace{}, fmt.Errorf("security CSRF probe status = %d, want 403 (body=%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return stepTrace{
		Name:       "CSRFEvilOrigin",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header.Get(httpkit.HeaderTraceID),
		Note:       "status=403",
	}, nil
}

func stepVerifyUnregisteredRoute404(ctx context.Context, c securityClients) (stepTrace, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+secUnregisteredPath,
		bytes.NewBufferString(`{}`),
	)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security build unregistered route request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set(httpkit.HeaderAuthorization, "Bearer bad")

	resp, err := c.rawHTTP.Do(req)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security unregistered route probe: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, secMaxProbeBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		return stepTrace{}, fmt.Errorf("security unregistered path with invalid Bearer: HTTP %d, want 404 (body=%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return stepTrace{
		Name:       "RouteBeforeAuthn404",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header.Get(httpkit.HeaderTraceID),
		Note:       "status=404",
	}, nil
}

func stepVerifyNULByteRejected(ctx context.Context, acct iamv1connect.AccountServiceClient) (stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&iamv1.UpdateMyProfileRequest{DisplayName: new("sim\x00evil")})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	_, err := acct.UpdateMyProfile(ctx, req)
	if checkErr := requireConnectCode(err, connect.CodeInvalidArgument, rpckit.CodeInvalidString, "NUL byte wire hygiene"); checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NULByteWireHygiene",
		DurationMS: time.Since(start).Milliseconds(),
		Note:       "code=400 detail=" + rpckit.CodeInvalidString,
	}, nil
}

func stepVerifyNegativeLimitRejected(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	teamID string,
) (stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&iamv1.ListTeamMembersRequest{Limit: -1})
	req.Header().Set(httpkit.DefaultTeamHeader, teamID)
	_, err := teamClient.ListTeamMembers(ctx, req)
	if checkErr := requireConnectCode(err, connect.CodeInvalidArgument, pagination.CodeInvalidLimit, "negative pagination limit"); checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NegativeLimitRejected",
		DurationMS: time.Since(start).Milliseconds(),
		Note:       "code=400 detail=" + pagination.CodeInvalidLimit,
	}, nil
}

func stepVerifyFabricatedChannelRejected(
	ctx context.Context,
	notifClient notificationsv1connect.NotificationServiceClient,
) (stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&notifv1.UpdatePreferencesRequest{
		Patches: []*notifv1.PreferencePatch{
			{
				Category: string(notifpub.CategoryTeam),
				Channels: map[string]bool{"evil_key": true},
			},
		},
	})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	_, err := notifClient.UpdatePreferences(ctx, req)
	if checkErr := requireConnectCode(err, connect.CodeInvalidArgument, notifpub.CodeInvalidInput, "fabricated notification channel key"); checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NotifFabricatedChannel",
		DurationMS: time.Since(start).Milliseconds(),
		Note:       "code=400 detail=" + notifpub.CodeInvalidInput,
	}, nil
}

func runSecurityStaffChecks(
	ctx context.Context,
	c securityClients,
	opts simOptions,
	report *securityReport,
) error {
	if c.staff == nil {
		return nil
	}
	creds, err := resolveSecurityStaffCreds(opts)
	if err != nil {
		return err
	}
	if creds.superadminBearer == "" && creds.opsBearer == "" {
		return nil
	}

	start := time.Now()
	targetStaffID, ok, err := verifySeededSuperadminMe(ctx, c.staff, creds)
	if err != nil {
		return err
	}
	if !ok {
		report.Steps = append(report.Steps, stepTrace{
			Name:       "StaffGovernanceChecks",
			DurationMS: time.Since(start).Milliseconds(),
			Note:       "skipped (no seeded staff credentials active)",
		})
		return nil
	}
	if creds.opsBearer != "" {
		if err := verifySeededOpsDenied(ctx, c.staff, creds.opsBearer, targetStaffID, creds.explicit); err != nil {
			return err
		}
	}
	report.StaffChecked = true
	report.Steps = append(report.Steps, stepTrace{
		Name:       "StaffGovernanceChecks",
		DurationMS: time.Since(start).Milliseconds(),
		Note:       "GetStaffMe=stf_ok ops_update_status=403",
	})
	return nil
}

func verifySeededSuperadminMe(
	ctx context.Context,
	staff iamadminv1connect.StaffServiceClient,
	creds securityStaffCreds,
) (string, bool, error) {
	probeBearer := creds.superadminBearer
	if probeBearer == "" {
		probeBearer = creds.opsBearer
	}
	req := connect.NewRequest(&iamadminv1.GetStaffMeRequest{Reason: secStaffAuditReason})
	req.Header().Set(httpkit.HeaderAuthorization, "Bearer "+probeBearer)
	resp, err := staff.GetStaffMe(ctx, req)
	if err != nil {
		if !creds.explicit && connect.CodeOf(err) == connect.CodeUnauthenticated {
			return "", false, nil
		}
		return "", false, fmt.Errorf("security GetStaffMe: %w", err)
	}
	if err := validateStaffMeResponse(resp.Msg); err != nil {
		return "", false, err
	}
	targetID := creds.superadminID
	if targetID == "" {
		targetID = resp.Msg.GetStaff().GetId()
	}
	return targetID, true, nil
}

func verifySeededOpsDenied(
	ctx context.Context,
	staff iamadminv1connect.StaffServiceClient,
	opsBearer, targetStaffID string,
	explicit bool,
) error {
	meReq := connect.NewRequest(&iamadminv1.GetStaffMeRequest{Reason: secStaffAuditReason})
	meReq.Header().Set(httpkit.HeaderAuthorization, "Bearer "+opsBearer)
	meResp, err := staff.GetStaffMe(ctx, meReq)
	if err != nil {
		if !explicit && connect.CodeOf(err) == connect.CodeUnauthenticated {
			return nil
		}
		return fmt.Errorf("security OPS GetStaffMe: %w", err)
	}
	if err := validateStaffMeResponse(meResp.Msg); err != nil {
		return err
	}
	mutReq := connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: targetStaffID,
		Status:      iampub.StaffStatusDisabled,
		Reason:      secStaffAuditReason,
	})
	mutReq.Header().Set(httpkit.HeaderAuthorization, "Bearer "+opsBearer)
	_, mutErr := staff.UpdateStaffUserStatus(ctx, mutReq)
	return requireConnectCode(mutErr, connect.CodePermissionDenied, "", "OPS UpdateStaffUserStatus")
}

func validateStaffMeResponse(msg *iamadminv1.GetStaffMeResponse) error {
	st := msg.GetStaff()
	if !strings.HasPrefix(st.GetId(), "stf_") {
		return fmt.Errorf("security GetStaffMe id = %q, want stf_ prefix", st.GetId())
	}
	if _, err := iampub.ParseStaffID(st.GetId()); err != nil {
		return fmt.Errorf("security GetStaffMe invalid staff id %q: %w", st.GetId(), err)
	}
	if len(msg.GetPermissions()) == 0 {
		return errors.New("security GetStaffMe returned empty permissions[]")
	}
	return nil
}

func resolveSecurityStaffCreds(opts simOptions) (securityStaffCreds, error) {
	source := strings.TrimSpace(opts.seedJSON)
	if source == "" {
		source = strings.TrimSpace(os.Getenv(seedJSONEnvVar))
	}
	if source != "" {
		return loadSeedJSONStaffCreds(source)
	}
	return securityStaffCreds{
		explicit:         false,
		superadminBearer: deriveDevSeedBase62(secSeedNamespace+"session:staff-superadmin", iampub.SessionTokenLength),
		opsBearer:        deriveDevSeedBase62(secSeedNamespace+"session:staff-ops", iampub.SessionTokenLength),
		superadminID:     iampub.FormatStaffID(uuid.MustParse(secDefaultSuperadminUID)),
	}, nil
}

func loadSeedJSONStaffCreds(source string) (securityStaffCreds, error) {
	var raw []byte
	if strings.HasPrefix(source, "{") {
		raw = []byte(source)
	} else {
		clean := filepath.Clean(source)
		//nolint:gosec // -seed-json / DEVSIM_SEED_JSON explicitly accepts an operator-provided local file path.
		data, err := os.ReadFile(clean)
		if err != nil {
			return securityStaffCreds{}, fmt.Errorf("read seed json %s: %w", clean, err)
		}
		raw = data
	}
	var doc ossSeedJSONDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return securityStaffCreds{}, fmt.Errorf("parse seed json: %w", err)
	}
	return securityStaffCreds{
		explicit:         true,
		superadminBearer: strings.TrimSpace(doc.Credentials.SuperadminStaffToken),
		opsBearer:        strings.TrimSpace(doc.Credentials.OpsStaffToken),
		superadminID:     normalizeSeedStaffID(doc.SuperadminStaffID),
	}, nil
}

func normalizeSeedStaffID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "stf_") {
		return trimmed
	}
	if parsed, err := uuid.Parse(trimmed); err == nil && parsed != uuid.Nil() {
		return iampub.FormatStaffID(parsed)
	}
	return trimmed
}

func resolveSimCredEnv(cfgPath string) string {
	trimmed := strings.TrimSpace(cfgPath)
	if trimmed == "" {
		return iampub.EnvLive
	}
	if _, err := os.Stat(trimmed); err != nil {
		return iampub.EnvLive
	}
	loaded, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{trimmed}, "")
	if err != nil {
		return iampub.EnvLive
	}
	if env := strings.TrimSpace(loaded.IAM.CredentialEnvironment); iampub.ValidEnvironment(env) {
		return env
	}
	return iampub.EnvLive
}

func stepWaitMailpitPattern(
	ctx context.Context,
	mp *mailpitClient,
	email, excludeMsgID string,
	primaryRe, fallbackRe *regexp.Regexp,
	stepName string,
) (string, string, stepTrace, error) {
	start := time.Now()
	msg, err := mp.waitForMessage(ctx, otpPollTimeout, func(m mailpitMessageSummary) bool {
		if excludeMsgID != "" && m.ID == excludeMsgID {
			return false
		}
		for _, recipient := range m.To {
			if strings.EqualFold(strings.TrimSpace(recipient.Address), email) {
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", "", stepTrace{}, fmt.Errorf("%s for %s: %w", stepName, email, err)
	}
	detail, err := mp.getMessage(ctx, msg.ID)
	if err != nil {
		return "", "", stepTrace{}, fmt.Errorf("%s fetch %s: %w", stepName, msg.ID, err)
	}
	match, err := extractRegexCapture(detail.Text, primaryRe, fallbackRe)
	if err != nil {
		return "", "", stepTrace{}, fmt.Errorf("%s extract from %s: %w", stepName, msg.ID, err)
	}
	return match, msg.ID, stepTrace{
		Name:       stepName,
		DurationMS: time.Since(start).Milliseconds(),
		Note:       "mailpit_id=" + msg.ID,
	}, nil
}

func extractRegexCapture(body string, primaryRe, fallbackRe *regexp.Regexp) (string, error) {
	if primaryRe != nil {
		if m := primaryRe.FindStringSubmatch(body); len(m) == 2 {
			return m[1], nil
		}
	}
	if fallbackRe != nil {
		if m := fallbackRe.FindStringSubmatch(body); len(m) == 2 {
			return m[1], nil
		}
	}
	return "", errors.New("expected pattern not found in email text body")
}

func requireConnectCode(err error, wantCode connect.Code, wantDetail, label string) error {
	if err == nil {
		return fmt.Errorf("security %s: expected error %v, got nil", label, wantCode)
	}
	if connect.CodeOf(err) != wantCode {
		return fmt.Errorf("security %s: Connect code = %v, want %v (%w)", label, connect.CodeOf(err), wantCode, err)
	}
	if wantDetail != "" {
		d, ok := rpckit.ExtractErrorDetail(err)
		if !ok || d.GetCode() != wantDetail {
			return fmt.Errorf("security %s: error detail = %q, want %q (%w)", label, d.GetCode(), wantDetail, err)
		}
	}
	return nil
}

func deriveDevSeedBase62(seed string, length int) string {
	out := make([]byte, 0, length)
	var counter uint32
	for len(out) < length {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], counter)
		counter++
		h := sha256.New()
		_, _ = h.Write([]byte(seed))
		_, _ = h.Write(buf[:])
		for _, b := range h.Sum(nil) {
			if len(out) == length {
				break
			}
			out = append(out, secSeedBase62Chars[int(b)%len(secSeedBase62Chars)])
		}
	}
	return string(out)
}
