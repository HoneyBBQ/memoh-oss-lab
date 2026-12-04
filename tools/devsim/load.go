package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/cookiejar"
	"slices"
	"time"

	"connectrpc.com/connect"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	sitev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1/sitev1connect"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const (
	simLoadEmail          = "sim-load@dev.memoh.local"
	simLoadTeamSlug       = "sim-load"
	simLoadTeamName       = "DevSim Isolated Load Tenant"
	invalidInviteProbeArg = "invalid-devsim-load-probe"
)

type loadReport struct {
	TenantSlug       string  `json:"tenant_slug"`
	TenantTeamID     string  `json:"tenant_team_id,omitzero"`
	TargetRPS        float64 `json:"target_rps"`
	AchievedRPS      float64 `json:"achieved_rps"`
	ElapsedSeconds   float64 `json:"elapsed_seconds"`
	TotalRequests    int     `json:"total_requests"`
	Succeeded        int     `json:"succeeded"`
	Expected4xx      int     `json:"expected_4xx"`
	UnexpectedErrors int     `json:"unexpected_errors"`
	P50LatencyMS     float64 `json:"p50_latency_ms"`
	P95LatencyMS     float64 `json:"p95_latency_ms"`
	P99LatencyMS     float64 `json:"p99_latency_ms"`
}

type loadClients struct {
	auth  iamv1connect.AuthServiceClient
	team  iamv1connect.TeamServiceClient
	notif notificationsv1connect.NotificationServiceClient
	site  sitev1connect.SiteServiceClient
}

func runContinuousLoad(
	ctx context.Context,
	opts simOptions,
	mp *mailpitClient,
) (loadReport, error) {
	if opts.rps <= 0 {
		return loadReport{}, errors.New("devsim: -rps must be positive")
	}
	if opts.duration <= 0 {
		return loadReport{}, errors.New("devsim: -duration must be positive")
	}

	clients, err := newLoadClients(opts.baseURL)
	if err != nil {
		return loadReport{}, err
	}
	teamID, err := bootstrapSimLoadTenant(ctx, clients, mp)
	if err != nil {
		return loadReport{}, fmt.Errorf("bootstrap sim-load tenant: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.duration)
	defer cancel()

	interval := max(time.Duration(float64(time.Second)/opts.rps), time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	started := time.Now()
	var (
		latencies        []float64
		succeeded        int
		expected4xx      int
		unexpectedErrors int
		seq              int
	)
	for {
		select {
		case <-runCtx.Done():
			elapsed := time.Since(started).Seconds()
			return buildLoadReport(teamID, opts.rps, elapsed, latencies, succeeded, expected4xx, unexpectedErrors), nil
		case <-ticker.C:
			seq++
			durMS, exp4xx, reqErr := executeLoadOp(runCtx, clients, teamID, seq)
			if errors.Is(reqErr, context.Canceled) || errors.Is(reqErr, context.DeadlineExceeded) {
				continue
			}
			latencies = append(latencies, durMS)
			switch {
			case reqErr == nil:
				succeeded++
			case exp4xx:
				expected4xx++
			default:
				unexpectedErrors++
			}
		}
	}
}

func newLoadClients(baseURL string) (loadClients, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return loadClients{}, fmt.Errorf("create load cookie jar: %w", err)
	}
	httpClient := &http.Client{Jar: jar, Timeout: simHTTPTimeout}
	return loadClients{
		auth:  iamv1connect.NewAuthServiceClient(httpClient, baseURL),
		team:  iamv1connect.NewTeamServiceClient(httpClient, baseURL),
		notif: notificationsv1connect.NewNotificationServiceClient(httpClient, baseURL),
		site:  sitev1connect.NewSiteServiceClient(httpClient, baseURL),
	}, nil
}

func bootstrapSimLoadTenant(
	ctx context.Context,
	clients loadClients,
	mp *mailpitClient,
) (string, error) {
	challengeID, _, err := stepSendEmailOTP(ctx, clients.auth, simLoadEmail)
	if err != nil {
		return "", err
	}
	code, _, err := stepExtractOTPFromMailpit(ctx, mp, simLoadEmail)
	if err != nil {
		return "", err
	}
	_, activeTeamID, _, err := stepVerifyEmailOTP(ctx, clients.auth, simLoadEmail, challengeID, code)
	if err != nil {
		return "", err
	}
	if teamID, _, createErr := stepCreateTeam(ctx, clients.team, simLoadTeamSlug, simLoadTeamName, activeTeamID); createErr == nil && teamID != "" {
		return teamID, nil
	}
	return activeTeamID, nil
}

func executeLoadOp(
	ctx context.Context,
	clients loadClients,
	teamID string,
	seq int,
) (float64, bool, error) {
	start := time.Now()
	slot := seq % 20
	var (
		err    error
		exp4xx bool
	)
	switch {
	case slot == 19:
		// 5% intentional client 4xx for observability error-rate traces.
		exp4xx = true
		_, err = clients.team.InspectInvitation(ctx, connect.NewRequest(&iamv1.InspectInvitationRequest{
			Token: invalidInviteProbeArg,
		}))
	case slot >= 16:
		// 15% interactive account/team reads on dedicated sim-load tenant.
		req := connect.NewRequest(&notifv1.GetUnreadCountRequest{ScopeTeamId: teamID})
		_, err = clients.notif.GetUnreadCount(ctx, req)
	case slot%4 == 0:
		_, err = clients.site.GetSiteMeta(ctx, connect.NewRequest(&sitev1.GetSiteMetaRequest{}))
	case slot%4 == 1:
		_, err = clients.notif.ListActiveAnnouncements(ctx, connect.NewRequest(&notifv1.ListActiveAnnouncementsRequest{}))
	case slot%4 == 2:
		_, err = clients.notif.ListInboxItems(ctx, connect.NewRequest(&notifv1.ListInboxItemsRequest{Limit: 10}))
	default:
		req := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
		req.Header().Set(httpkit.DefaultTeamHeader, teamID)
		_, err = clients.team.GetCurrentTeam(ctx, req)
	}
	durMS := float64(time.Since(start).Microseconds()) / 1000.0
	return durMS, exp4xx && isClient4xxConnectError(err), err
}

func isClient4xxConnectError(err error) bool {
	if err == nil {
		return false
	}
	switch connect.CodeOf(err) {
	case connect.CodeInvalidArgument, connect.CodeNotFound, connect.CodeFailedPrecondition, connect.CodePermissionDenied:
		return true
	default:
		return false
	}
}

func buildLoadReport(
	teamID string,
	targetRPS, elapsedSec float64,
	latencies []float64,
	succeeded, expected4xx, unexpectedErrors int,
) loadReport {
	total := len(latencies)
	achieved := 0.0
	if elapsedSec > 0 {
		achieved = float64(total) / elapsedSec
	}
	sorted := slices.Clone(latencies)
	slices.Sort(sorted)
	return loadReport{
		TenantSlug:       simLoadTeamSlug,
		TenantTeamID:     teamID,
		TargetRPS:        targetRPS,
		AchievedRPS:      round2(achieved),
		ElapsedSeconds:   round2(elapsedSec),
		TotalRequests:    total,
		Succeeded:        succeeded,
		Expected4xx:      expected4xx,
		UnexpectedErrors: unexpectedErrors,
		P50LatencyMS:     round2(percentile(sorted, 0.50)),
		P95LatencyMS:     round2(percentile(sorted, 0.95)),
		P99LatencyMS:     round2(percentile(sorted, 0.99)),
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := max(int(math.Ceil(p*float64(len(sorted))))-1, 0)
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
