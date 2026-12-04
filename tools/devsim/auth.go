package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	defaultSimOrigin   = "http://127.0.0.1:3000"
	defaultSimLocale   = "en-US"
	otpPollTimeout     = 15 * time.Second
	simHTTPTimeout     = 15 * time.Second
	simUserDisplayName = "DevSim Onboarding User"
)

var (
	otpExplicitRe = regexp.MustCompile(`Your verification code is:\s*([0-9]{6})`)
	otpDigitsRe   = regexp.MustCompile(`\b([0-9]{6})\b`)
)

type stepTrace struct {
	Name       string `json:"name"`
	DurationMS int64  `json:"duration_ms"`
	TraceID    string `json:"trace_id,omitzero"`
	Note       string `json:"note,omitzero"`
}

type authOnboardingReport struct {
	Email        string      `json:"email"`
	UserID       string      `json:"user_id"`
	TeamID       string      `json:"team_id"`
	InvitationID string      `json:"invitation_id"`
	InboxCount   int         `json:"inbox_count"`
	Steps        []stepTrace `json:"steps"`
}

type onboardingClients struct {
	auth  iamv1connect.AuthServiceClient
	team  iamv1connect.TeamServiceClient
	notif notificationsv1connect.NotificationServiceClient
}

func newOnboardingClients(baseURL string) (onboardingClients, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return onboardingClients{}, fmt.Errorf("create cookie jar: %w", err)
	}
	client := &http.Client{Jar: jar, Timeout: simHTTPTimeout}
	return onboardingClients{
		auth:  iamv1connect.NewAuthServiceClient(client, baseURL),
		team:  iamv1connect.NewTeamServiceClient(client, baseURL),
		notif: notificationsv1connect.NewNotificationServiceClient(client, baseURL),
	}, nil
}

func runAuthOnboarding(
	ctx context.Context,
	opts simOptions,
	mp *mailpitClient,
) (authOnboardingReport, error) {
	clients, err := newOnboardingClients(opts.baseURL)
	if err != nil {
		return authOnboardingReport{}, err
	}

	shortID := strings.ReplaceAll(uuid.NewV4().String(), "-", "")[:10]
	email := fmt.Sprintf("devsim-onboard-%s@dev.memoh.local", shortID)
	report := authOnboardingReport{Email: email}

	if err := runOnboardingAuthSteps(ctx, clients.auth, mp, &report); err != nil {
		return report, err
	}
	if err := runOnboardingWorkspaceSteps(ctx, clients, shortID, &report); err != nil {
		return report, err
	}
	return report, nil
}

func runOnboardingAuthSteps(
	ctx context.Context,
	authClient iamv1connect.AuthServiceClient,
	mp *mailpitClient,
	report *authOnboardingReport,
) error {
	challengeID, step1, err := stepSendEmailOTP(ctx, authClient, report.Email)
	if err != nil {
		return err
	}
	report.Steps = append(report.Steps, step1)

	otpCode, step2, err := stepExtractOTPFromMailpit(ctx, mp, report.Email)
	if err != nil {
		return err
	}
	report.Steps = append(report.Steps, step2)

	userID, teamID, step3, err := stepVerifyEmailOTP(ctx, authClient, report.Email, challengeID, otpCode)
	if err != nil {
		return err
	}
	report.UserID = userID
	report.TeamID = teamID
	report.Steps = append(report.Steps, step3)
	return nil
}

func runOnboardingWorkspaceSteps(
	ctx context.Context,
	clients onboardingClients,
	shortID string,
	report *authOnboardingReport,
) error {
	teamSlug := "devsim-" + shortID
	inviteeEmail := fmt.Sprintf("devsim-invitee-%s@dev.memoh.local", shortID)

	createdTeamID, step4, err := stepCreateTeam(ctx, clients.team, teamSlug, "DevSim Team "+shortID, report.TeamID)
	if err != nil {
		return err
	}
	report.TeamID = createdTeamID
	report.Steps = append(report.Steps, step4)

	invID, step5, err := stepCreateTeamInvitation(ctx, clients.team, report.TeamID, inviteeEmail)
	if err != nil {
		return err
	}
	report.InvitationID = invID
	report.Steps = append(report.Steps, step5)

	inboxCount, step6, err := stepListInboxItems(ctx, clients.notif)
	if err != nil {
		return err
	}
	report.InboxCount = inboxCount
	report.Steps = append(report.Steps, step6)
	return nil
}

func stepSendEmailOTP(
	ctx context.Context,
	authClient iamv1connect.AuthServiceClient,
	email string,
) (string, stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&iamv1.SendEmailOTPRequest{
		Email:  email,
		Locale: defaultSimLocale,
	})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	resp, err := authClient.SendEmailOTP(ctx, req)
	if err != nil {
		return "", stepTrace{}, fmt.Errorf("SendEmailOTP: %w", err)
	}
	return resp.Msg.GetChallengeId(), stepTrace{
		Name:       "SendEmailOTP",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header().Get(httpkit.HeaderTraceID),
	}, nil
}

func stepExtractOTPFromMailpit(
	ctx context.Context,
	mp *mailpitClient,
	email string,
) (string, stepTrace, error) {
	start := time.Now()
	msg, err := mp.waitForMessage(ctx, otpPollTimeout, func(m mailpitMessageSummary) bool {
		for _, recipient := range m.To {
			if strings.EqualFold(strings.TrimSpace(recipient.Address), email) {
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", stepTrace{}, fmt.Errorf("wait OTP email for %s: %w", email, err)
	}
	detail, err := mp.getMessage(ctx, msg.ID)
	if err != nil {
		return "", stepTrace{}, fmt.Errorf("fetch OTP email %s: %w", msg.ID, err)
	}
	code, err := extractOTPCode(detail.Text)
	if err != nil {
		return "", stepTrace{}, err
	}
	return code, stepTrace{
		Name:       "WaitMailpitOTP",
		DurationMS: time.Since(start).Milliseconds(),
		Note:       "mailpit_id=" + msg.ID,
	}, nil
}

func stepVerifyEmailOTP(
	ctx context.Context,
	authClient iamv1connect.AuthServiceClient,
	email, challengeID, code string,
) (string, string, stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&iamv1.VerifyEmailOTPRequest{
		Email:           email,
		ChallengeId:     challengeID,
		Code:            code,
		UserDisplayName: simUserDisplayName,
	})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	resp, err := authClient.VerifyEmailOTP(ctx, req)
	if err != nil {
		return "", "", stepTrace{}, fmt.Errorf("VerifyEmailOTP: %w", err)
	}
	if resp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		return "", "", stepTrace{}, fmt.Errorf("VerifyEmailOTP unexpected outcome: %v", resp.Msg.GetOutcome())
	}
	return resp.Msg.GetUser().GetId(), resp.Msg.GetActiveTeamId(), stepTrace{
		Name:       "VerifyEmailOTP",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header().Get(httpkit.HeaderTraceID),
	}, nil
}

func stepCreateTeam(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	slug, displayName, fallbackTeamID string,
) (string, stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&iamv1.CreateTeamRequest{
		Slug:        slug,
		DisplayName: displayName,
	})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	resp, err := teamClient.CreateTeam(ctx, req)
	if err != nil {
		if d, ok := rpckit.ExtractErrorDetail(err); ok && d.GetCode() == iampub.CodeTeamLimitExceeded && fallbackTeamID != "" {
			return fallbackTeamID, stepTrace{
				Name:       "CreateTeam",
				DurationMS: time.Since(start).Milliseconds(),
				Note:       "max_teams_per_user quota respected; using provisioned team",
			}, nil
		}
		return "", stepTrace{}, fmt.Errorf("CreateTeam: %w", err)
	}
	return resp.Msg.GetMembership().GetTeam().GetId(), stepTrace{
		Name:       "CreateTeam",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header().Get(httpkit.HeaderTraceID),
	}, nil
}

func stepCreateTeamInvitation(
	ctx context.Context,
	teamClient iamv1connect.TeamServiceClient,
	teamID, inviteeEmail string,
) (string, stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{
		Email:  inviteeEmail,
		Role:   string(iampub.RoleMember),
		Locale: defaultSimLocale,
	})
	req.Header().Set(httpkit.HeaderOrigin, defaultSimOrigin)
	req.Header().Set(httpkit.DefaultTeamHeader, teamID)
	resp, err := teamClient.CreateTeamInvitation(ctx, req)
	if err != nil {
		return "", stepTrace{}, fmt.Errorf("CreateTeamInvitation: %w", err)
	}
	return resp.Msg.GetInvitation().GetId(), stepTrace{
		Name:       "CreateTeamInvitation",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header().Get(httpkit.HeaderTraceID),
	}, nil
}

func stepListInboxItems(
	ctx context.Context,
	notifClient notificationsv1connect.NotificationServiceClient,
) (int, stepTrace, error) {
	start := time.Now()
	req := connect.NewRequest(&notifv1.ListInboxItemsRequest{Limit: 20})
	resp, err := notifClient.ListInboxItems(ctx, req)
	if err != nil {
		return 0, stepTrace{}, fmt.Errorf("ListInboxItems: %w", err)
	}
	return len(resp.Msg.GetItems()), stepTrace{
		Name:       "ListInboxItems",
		DurationMS: time.Since(start).Milliseconds(),
		TraceID:    resp.Header().Get(httpkit.HeaderTraceID),
	}, nil
}

func extractOTPCode(body string) (string, error) {
	if m := otpExplicitRe.FindStringSubmatch(body); len(m) == 2 {
		return m[1], nil
	}
	if m := otpDigitsRe.FindStringSubmatch(body); len(m) == 2 {
		return m[1], nil
	}
	return "", errors.New("devsim: could not extract 6-digit OTP code from email text body")
}
