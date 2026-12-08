package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect/v2"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/cmd/seed/seedlib"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/tools/devsim/simlib"
)

func stepVerifyNarrowPATDenial(
	ctx context.Context,
	c securityClients,
	teamID, credEnv string,
) (stepTrace, error) {
	start := time.Now()
	createCtx, createInfo := connect.NewClientContext(ctx)
	createInfo.RequestHeader().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	created, err := c.cred.CreatePersonalAccessToken(createCtx, &iamv1.CreatePersonalAccessTokenRequest{
		Name:         "devsim-sec-narrow-read",
		ScopedTeamId: teamID,
		Scopes:       []string{string(iampub.PermTeamRead)},
		Environment:  credEnv,
	})
	if err != nil {
		return stepTrace{}, fmt.Errorf("security CreatePersonalAccessToken: %w", err)
	}
	rawPAT := created.GetRawToken()
	defer func() {
		revCtx, revInfo := connect.NewClientContext(ctx)
		revInfo.RequestHeader().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
		_, _ = c.cred.RevokePersonalAccessToken(revCtx, &iamv1.RevokePersonalAccessTokenRequest{TokenId: created.GetToken().GetId()})
	}()

	readCtx, readInfo := connect.NewClientContext(ctx)
	readInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer "+rawPAT)
	readInfo.RequestHeader().Set(httpkit.DefaultTeamHeader, teamID)
	if _, err := c.machine.GetCurrentTeam(readCtx, &iamv1.GetCurrentTeamRequest{}); err != nil {
		return stepTrace{}, fmt.Errorf("security narrow PAT GetCurrentTeam failed: %w", err)
	}

	mutCtx, mutInfo := connect.NewClientContext(ctx)
	mutInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer "+rawPAT)
	mutInfo.RequestHeader().Set(httpkit.DefaultTeamHeader, teamID)
	_, mutErr := c.machine.CreateTeamInvitation(mutCtx, &iamv1.CreateTeamInvitationRequest{
		Email: "sim-sec-pat-denied@dev.memoh.local",
		Role:  string(iampub.RoleMember),
	})
	if err := simlib.RequireConnectCode(mutErr, connect.CodePermissionDenied, "", "narrow-scope PAT mutation"); err != nil {
		return stepTrace{}, err
	}
	return stepTrace{
		Name:       "NarrowScopePATDenial",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    createInfo.ResponseHeader().Get(httpkit.HeaderTraceID),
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
	req.Header.Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return stepTrace{}, fmt.Errorf("security CSRF probe: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, secMaxProbeBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		return stepTrace{}, fmt.Errorf("security CSRF probe status = %d, want 403 (body=%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	_, traceID, corrErr := simlib.RequireResponseCorrelation(resp.Header, simlib.SpoofedRequestID, "CSRF evil origin")
	if corrErr != nil {
		return stepTrace{}, corrErr
	}
	return stepTrace{
		Name:       "CSRFEvilOrigin",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    traceID,
		Note:       "status=403",
	}, nil
}

func stepVerifyUnregisteredRoute404(ctx context.Context, c securityClients) (stepTrace, error) {
	start := time.Now()
	if err := probeUnregisteredConnect404(ctx, c); err != nil {
		return stepTrace{}, err
	}
	problem, err := probeUnregisteredHTTPProblem404(ctx, c)
	if err != nil {
		return stepTrace{}, err
	}
	return stepTrace{
		Name:       "RouteBeforeAuthn404",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    problem.TraceID,
		Note:       "connect=404 http_problem=" + problem.Type,
	}, nil
}

func probeUnregisteredConnect404(ctx context.Context, c securityClients) error {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+secUnregisteredPath,
		bytes.NewBufferString(`{}`),
	)
	if err != nil {
		return fmt.Errorf("security build unregistered route request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set(httpkit.HeaderAuthorization, "Bearer bad")
	req.Header.Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)

	resp, err := c.rawHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("security unregistered route probe: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, secMaxProbeBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("security unregistered path with invalid Bearer: HTTP %d, want 404 (body=%s)", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	_, _, err = simlib.RequireResponseCorrelation(resp.Header, simlib.SpoofedRequestID, "unregistered Connect route 404")
	return err
}

func probeUnregisteredHTTPProblem404(ctx context.Context, c securityClients) (httpkit.ProblemDetail, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+secUnregisteredHTTPPath, nil)
	if err != nil {
		return httpkit.ProblemDetail{}, fmt.Errorf("security build unregistered HTTP 404 request: %w", err)
	}
	req.Header.Set(httpkit.HeaderAuthorization, "Bearer bad")
	req.Header.Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)

	resp, err := c.rawHTTP.Do(req)
	if err != nil {
		return httpkit.ProblemDetail{}, fmt.Errorf("security unregistered HTTP 404 probe: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, secMaxProbeBodyBytes))
	_ = resp.Body.Close()
	return simlib.RequireProblemDetail(resp, body, simlib.ProblemDetailCheck{
		Label:            "unregistered HTTP route 404",
		Status:           http.StatusNotFound,
		Code:             httpkit.CodeRouteNotFound,
		SpoofedRequestID: simlib.SpoofedRequestID,
	})
}

func stepVerifyNULByteRejected(ctx context.Context, acct iamv1connect.AccountServiceClient) (stepTrace, error) {
	start := time.Now()
	callCtx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	info.RequestHeader().Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)
	_, err := acct.UpdateMyProfile(callCtx, &iamv1.UpdateMyProfileRequest{DisplayName: new("sim\x00evil")})
	detail, checkErr := simlib.RequireConnectViolation(err, info.ResponseHeader(), simlib.ConnectViolationCheck{
		Label:            "NUL byte wire hygiene",
		Code:             connect.CodeInvalidArgument,
		DetailCode:       rpckit.CodeInvalidString,
		Field:            "display_name",
		ViolationCode:    apperr.ViolationInvalidCharacters,
		SpoofedRequestID: simlib.SpoofedRequestID,
	})
	if checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NULByteWireHygiene",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    detail.GetTraceId(),
		Note:       "code=400 detail=" + rpckit.CodeInvalidString,
	}, nil
}

func stepVerifyNegativeLimitRejected(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	teamID string,
) (stepTrace, error) {
	start := time.Now()
	callCtx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set(httpkit.DefaultTeamHeader, teamID)
	info.RequestHeader().Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)
	_, err := teamClient.ListTeamMembers(callCtx, &iamv1.ListTeamMembersRequest{Limit: -1})
	detail, checkErr := simlib.RequireConnectViolation(err, info.ResponseHeader(), simlib.ConnectViolationCheck{
		Label:            "negative pagination limit",
		Code:             connect.CodeInvalidArgument,
		DetailCode:       pagination.CodeInvalidLimit,
		Field:            "limit",
		ViolationCode:    apperr.ViolationMinValue,
		SpoofedRequestID: simlib.SpoofedRequestID,
	})
	if checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NegativeLimitRejected",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    detail.GetTraceId(),
		Note:       "code=400 detail=" + pagination.CodeInvalidLimit,
	}, nil
}

func stepVerifyFabricatedChannelRejected(
	ctx context.Context,
	notifClient notificationsv1connect.NotificationServiceClient,
) (stepTrace, error) {
	start := time.Now()
	callCtx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	info.RequestHeader().Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)
	_, err := notifClient.UpdatePreferences(callCtx, &notifv1.UpdatePreferencesRequest{
		Patches: []*notifv1.ChannelPreferencePatch{
			{
				Category: string(notifpub.CategoryTeam),
				Channel:  "evil_key",
				Action:   &notifv1.ChannelPreferencePatch_Enabled{Enabled: true},
			},
		},
	})
	detail, checkErr := simlib.RequireConnectViolation(err, info.ResponseHeader(), simlib.ConnectViolationCheck{
		Label:            "fabricated notification channel key",
		Code:             connect.CodeInvalidArgument,
		DetailCode:       notifpub.CodeInvalidInput,
		Field:            "patches[0].channel",
		ViolationCode:    apperr.ViolationNotAllowed,
		SpoofedRequestID: simlib.SpoofedRequestID,
	})
	if checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NotifFabricatedChannel",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    detail.GetTraceId(),
		Note:       "code=400 detail=" + notifpub.CodeInvalidInput,
	}, nil
}

func stepVerifyMandatoryCategoryProtected(
	ctx context.Context,
	notifClient notificationsv1connect.NotificationServiceClient,
) (stepTrace, error) {
	start := time.Now()
	callCtx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set(httpkit.HeaderOrigin, simlib.DefaultOrigin)
	info.RequestHeader().Set(httpkit.HeaderRequestID, simlib.SpoofedRequestID)
	_, err := notifClient.UpdatePreferences(callCtx, &notifv1.UpdatePreferencesRequest{
		Patches: []*notifv1.ChannelPreferencePatch{
			{
				Category: string(notifpub.CategorySecurity),
				Channel:  string(notifpub.ChannelInApp),
				Action:   &notifv1.ChannelPreferencePatch_Enabled{Enabled: false},
			},
		},
	})
	detail, checkErr := simlib.RequireConnectViolation(err, info.ResponseHeader(), simlib.ConnectViolationCheck{
		Label:            "mandatory notification category disable",
		Code:             connect.CodeInvalidArgument,
		DetailCode:       notifpub.CodeMandatoryCategory,
		Field:            "patches[0].category",
		ViolationCode:    apperr.ViolationNotAllowed,
		SpoofedRequestID: simlib.SpoofedRequestID,
	})
	if checkErr != nil {
		return stepTrace{}, checkErr
	}
	return stepTrace{
		Name:       "NotifMandatoryCategory",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    detail.GetTraceId(),
		Note:       "code=400 detail=" + notifpub.CodeMandatoryCategory,
	}, nil
}

func runSecurityStaffChecks(
	ctx context.Context,
	c securityClients,
	creds simSeedCreds,
	report *securityReport,
) error {
	if c.staff == nil {
		return nil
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
			Note:       "skipped (admin plane disabled or no seeded staff credentials active)",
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
	creds simSeedCreds,
) (string, bool, error) {
	probeBearer := creds.superadminBearer
	if probeBearer == "" {
		probeBearer = creds.opsBearer
	}
	callCtx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer "+probeBearer)
	resp, err := staff.GetStaffMe(callCtx, &iamadminv1.GetStaffMeRequest{})
	if err != nil {
		if !creds.explicit && (connect.CodeOf(err) == connect.CodeUnauthenticated || isAdminPlaneUnreachable(err)) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("security GetStaffMe: %w", err)
	}
	if err := validateStaffMeResponse(resp); err != nil {
		return "", false, err
	}
	targetID := creds.superadminID
	if targetID == "" {
		targetID = resp.GetStaff().GetId()
	}
	return targetID, true, nil
}

func verifySeededOpsDenied(
	ctx context.Context,
	staff iamadminv1connect.StaffServiceClient,
	opsBearer, targetStaffID string,
	explicit bool,
) error {
	meCtx, meInfo := connect.NewClientContext(ctx)
	meInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer "+opsBearer)
	meResp, err := staff.GetStaffMe(meCtx, &iamadminv1.GetStaffMeRequest{})
	if err != nil {
		if !explicit && connect.CodeOf(err) == connect.CodeUnauthenticated {
			return nil
		}
		return fmt.Errorf("security OPS GetStaffMe: %w", err)
	}
	if err := validateStaffMeResponse(meResp); err != nil {
		return err
	}
	mutCtx, mutInfo := connect.NewClientContext(ctx)
	mutInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer "+opsBearer)
	_, mutErr := staff.UpdateStaffUserStatus(mutCtx, &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: targetStaffID,
		Status:      iampub.StaffStatusDisabled,
		Reason:      secStaffAuditReason,
	})
	return simlib.RequireConnectCode(mutErr, connect.CodePermissionDenied, "", "OPS UpdateStaffUserStatus")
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

func resolveSeedCreds(opts simOptions) (simSeedCreds, error) {
	source := strings.TrimSpace(opts.seedJSON)
	if source == "" {
		source = strings.TrimSpace(os.Getenv(seedJSONEnvVar))
	}
	if source != "" {
		return loadSeedJSONCreds(source)
	}
	return simSeedCreds{
		explicit:             false,
		customerSessionToken: seedlib.DeriveDevSessionSecret("customer-founder").Plaintext,
		superadminBearer:     seedlib.DeriveDevSessionSecret("staff-superadmin").Plaintext,
		opsBearer:            seedlib.DeriveDevSessionSecret("staff-ops").Plaintext,
		superadminID:         iampub.FormatStaffID(seedlib.SuperadminStaffID),
	}, nil
}

func loadSeedJSONCreds(source string) (simSeedCreds, error) {
	raw, err := simlib.ReadSeedJSONSource(source)
	if err != nil {
		return simSeedCreds{}, err
	}
	var doc ossSeedJSONDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return simSeedCreds{}, fmt.Errorf("parse seed json: %w", err)
	}
	customerToken := strings.TrimSpace(doc.Credentials.CustomerSessionToken)
	if customerToken == "" {
		customerToken = seedlib.DeriveDevSessionSecret("customer-founder").Plaintext
	}
	return simSeedCreds{
		explicit:             true,
		customerSessionToken: customerToken,
		superadminBearer:     strings.TrimSpace(doc.Credentials.SuperadminStaffToken),
		opsBearer:            strings.TrimSpace(doc.Credentials.OpsStaffToken),
		superadminID:         simlib.NormalizeSeedStaffID(doc.SuperadminStaffID),
	}, nil
}

func isAdminPlaneUnreachable(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "dial" {
		return true
	}
	return false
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
