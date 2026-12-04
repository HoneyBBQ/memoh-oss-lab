// Command devsim runs on-demand OSS development scenarios, real-renderer email-gallery Mailpit audits,
// and opt-in bounded continuous load against local development services.
package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	scenarioAuthOnboarding = "auth-onboarding"
	scenarioEmailGallery   = "email-gallery"
	scenarioSecurity       = "security"
	scenarioAll            = "all"

	seedJSONEnvVar = "DEVSIM_SEED_JSON"

	defaultBaseURL      = "http://127.0.0.1:18080"
	defaultAdminURL     = "http://127.0.0.1:18081"
	defaultInternalURL  = "http://127.0.0.1:19090"
	defaultMailpitURL   = "http://127.0.0.1:18025"
	defaultSMTPAddr     = "127.0.0.1:11025"
	defaultMinHTMLScore = 85.0
	defaultLoadRPS      = 2.0
	defaultLoadDuration = 30 * time.Second
	defaultOSSConfig    = "deploy/dev/configs/oss.yaml"
)

var (
	errRemoteTargetRefused = errors.New("devsim refused: non-loopback target requires explicit -allow-remote=true")
	errInvalidScenario     = errors.New("devsim: unsupported scenario (want auth-onboarding, email-gallery, security, or all)")
)

type simOptions struct {
	scenario     string
	baseURL      string
	adminURL     string
	internalURL  string
	mailpitURL   string
	smtpAddr     string
	allowRemote  bool
	jsonOut      bool
	checkLinks   bool
	minHTMLScore float64
	continuous   bool
	rps          float64
	duration     time.Duration
	cfgPath      string
	seedJSON     string
	stdout       io.Writer
	stderr       io.Writer
}

type simReport struct {
	Scenario       string                `json:"scenario"`
	Continuous     bool                  `json:"continuous,omitzero"`
	AuthOnboarding *authOnboardingReport `json:"auth_onboarding,omitempty"`
	EmailGallery   *galleryAuditReport   `json:"email_gallery,omitempty"`
	Security       *securityReport       `json:"security,omitempty"`
	Load           *loadReport           `json:"load,omitempty"`
}

func main() {
	opts := parseFlags()
	logger := telemetry.NewLogger(os.Stderr, slog.LevelInfo)
	if err := runSim(context.Background(), opts, logger); err != nil {
		logger.ErrorContext(context.Background(), "devsim_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func parseFlags() simOptions {
	var opts simOptions
	flag.StringVar(&opts.scenario, "scenario", scenarioAll, "scenario to execute: auth-onboarding, email-gallery, security, or all")
	flag.StringVar(&opts.baseURL, "base-url", defaultBaseURL, "public customer API base URL")
	flag.StringVar(&opts.adminURL, "admin-url", defaultAdminURL, "admin staff API base URL")
	flag.StringVar(&opts.internalURL, "internal-url", defaultInternalURL, "internal RPC base URL")
	flag.StringVar(&opts.mailpitURL, "mailpit-url", defaultMailpitURL, "Mailpit HTTP API base URL")
	flag.StringVar(&opts.smtpAddr, "smtp-addr", defaultSMTPAddr, "Mailpit SMTP listen host:port")
	flag.BoolVar(&opts.allowRemote, "allow-remote", false, "explicitly allow targeting non-loopback hosts")
	flag.BoolVar(&opts.jsonOut, "json", false, "emit structured JSON report to stdout")
	flag.BoolVar(&opts.checkLinks, "check-links", false, "also run Mailpit live outbound HTTP /link-check crawl (disabled by default for deterministic offline audits)")
	flag.Float64Var(&opts.minHTMLScore, "min-html-score", defaultMinHTMLScore, "minimum Mailpit caniemail HTML support score (0-100)")
	flag.BoolVar(&opts.continuous, "continuous", false, "run opt-in bounded load against dedicated sim-load tenant")
	flag.Float64Var(&opts.rps, "rps", defaultLoadRPS, "target requests per second in -continuous mode")
	flag.DurationVar(&opts.duration, "duration", defaultLoadDuration, "maximum run duration in -continuous mode")
	flag.StringVar(&opts.cfgPath, "config", defaultOSSConfig, "path to OSS YAML configuration file")
	flag.StringVar(&opts.seedJSON, "seed-json", "", "optional path or inline JSON from cmd/seed -json (or env DEVSIM_SEED_JSON)")
	flag.Parse()
	opts.stdout = os.Stdout
	opts.stderr = os.Stderr
	return opts
}

func runSim(parent context.Context, opts simOptions, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := validateTargetSafety(opts); err != nil {
		return err
	}
	mp := newMailpitClient(opts.mailpitURL, nil)
	report, runErr := executeSimMode(ctx, opts, mp, logger)

	if opts.stdout == nil {
		opts.stdout = os.Stdout
	}
	if opts.jsonOut || report.EmailGallery != nil {
		if writeErr := writeSimJSON(opts.stdout, report); writeErr != nil && runErr == nil {
			return writeErr
		}
	} else if runErr == nil {
		if writeErr := writeSimSummary(opts.stdout, report); writeErr != nil {
			return writeErr
		}
	}
	return runErr
}

func executeSimMode(
	ctx context.Context,
	opts simOptions,
	mp *mailpitClient,
	logger *slog.Logger,
) (simReport, error) {
	if opts.continuous {
		logger.InfoContext(ctx, "devsim_continuous_starting",
			slog.Float64("rps", opts.rps),
			slog.Duration("duration", opts.duration),
		)
		res, err := runContinuousLoad(ctx, opts, mp)
		return simReport{Scenario: "continuous", Continuous: true, Load: &res}, err
	}

	scenario := strings.ToLower(strings.TrimSpace(opts.scenario))
	switch scenario {
	case scenarioAuthOnboarding, scenarioEmailGallery, scenarioSecurity, scenarioAll:
	default:
		return simReport{}, fmt.Errorf("%w: %q", errInvalidScenario, opts.scenario)
	}

	report := simReport{Scenario: scenario}
	var errs []error
	if scenario == scenarioAuthOnboarding || scenario == scenarioAll {
		logger.InfoContext(ctx, "devsim_scenario_starting", slog.String("scenario", scenarioAuthOnboarding))
		authRes, err := runAuthOnboarding(ctx, opts, mp)
		report.AuthOnboarding = &authRes
		if err != nil {
			errs = append(errs, err)
		}
	}
	if scenario == scenarioEmailGallery || scenario == scenarioAll {
		logger.InfoContext(ctx, "devsim_scenario_starting", slog.String("scenario", scenarioEmailGallery))
		galRes, err := runEmailGallery(ctx, opts, mp)
		report.EmailGallery = &galRes
		if err != nil {
			errs = append(errs, err)
		}
	}
	if scenario == scenarioSecurity || scenario == scenarioAll {
		logger.InfoContext(ctx, "devsim_scenario_starting", slog.String("scenario", scenarioSecurity))
		secRes, err := runSecurityScenario(ctx, opts, mp)
		report.Security = &secRes
		if err != nil {
			errs = append(errs, err)
		}
	}
	return report, errors.Join(errs...)
}

func validateTargetSafety(opts simOptions) error {
	if opts.allowRemote {
		return nil
	}
	for label, rawURL := range map[string]string{
		"base-url":     opts.baseURL,
		"admin-url":    opts.adminURL,
		"internal-url": opts.internalURL,
		"mailpit-url":  opts.mailpitURL,
	} {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("devsim: invalid %s %q", label, rawURL)
		}
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("%w: %s=%q", errRemoteTargetRefused, label, rawURL)
		}
	}
	if trimmedSMTP := strings.TrimSpace(opts.smtpAddr); trimmedSMTP != "" {
		host, _, err := net.SplitHostPort(trimmedSMTP)
		if err != nil || host == "" {
			return fmt.Errorf("devsim: invalid smtp-addr %q", opts.smtpAddr)
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("%w: smtp-addr=%q", errRemoteTargetRefused, opts.smtpAddr)
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	trimmed := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func writeSimJSON(w io.Writer, report simReport) error {
	raw, err := json.Marshal(report, jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("marshal devsim json: %w", err)
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

func writeSimSummary(w io.Writer, report simReport) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Memoh OSS devsim (%s) ===\n", report.Scenario)
	if report.AuthOnboarding != nil {
		fmt.Fprintf(&sb, "Onboarding: email=%s user=%s team=%s invite=%s inbox=%d\n",
			report.AuthOnboarding.Email,
			report.AuthOnboarding.UserID,
			report.AuthOnboarding.TeamID,
			report.AuthOnboarding.InvitationID,
			report.AuthOnboarding.InboxCount,
		)
		for _, st := range report.AuthOnboarding.Steps {
			fmt.Fprintf(&sb, "  - %-22s %4dms trace=%s %s\n", st.Name, st.DurationMS, st.TraceID, st.Note)
		}
	}
	if report.Security != nil {
		fmt.Fprintf(&sb, "Security: email=%s user=%s team=%s staff_checked=%t checks=%d\n",
			report.Security.Email,
			report.Security.UserID,
			report.Security.TeamID,
			report.Security.StaffChecked,
			len(report.Security.Steps),
		)
		for _, st := range report.Security.Steps {
			fmt.Fprintf(&sb, "  - %-26s %4dms trace=%s %s\n", st.Name, st.DurationMS, st.TraceID, st.Note)
		}
	}
	if report.Load != nil {
		fmt.Fprintf(&sb, "Load (%s): total=%d ok=%d expected_4xx=%d err=%d rps=%.2f p50=%.1fms p95=%.1fms p99=%.1fms\n",
			report.Load.TenantSlug,
			report.Load.TotalRequests,
			report.Load.Succeeded,
			report.Load.Expected4xx,
			report.Load.UnexpectedErrors,
			report.Load.AchievedRPS,
			report.Load.P50LatencyMS,
			report.Load.P95LatencyMS,
			report.Load.P99LatencyMS,
		)
	}
	_, err := io.WriteString(w, sb.String())
	return err
}
