// Command seed runs OSS database migrations and populates deterministic idempotent IAM and Notifications development fixtures.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	envPrefix      = "MEMOH_"
	profileMinimal = seedProfile("minimal")
	profileRich    = seedProfile("rich")

	defaultMailpitURL   = "http://127.0.0.1:18025"
	defaultS3ConsoleURL = "http://127.0.0.1:19001"
	defaultMockOIDCURL  = "http://127.0.0.1:18095/default"
	defaultGrafanaURL   = "http://127.0.0.1:13000"
)

var (
	errSeedNonDevRefused = errors.New("seed refused: seed may only run in dev, development, local, or test environments")
	errInvalidProfile    = errors.New("seed: unsupported profile (want minimal or rich)")
)

type seedProfile string

type seedOptions struct {
	cfgPath   string
	envPrefix string
	profile   seedProfile
	jsonOut   bool
	stdout    io.Writer
	stderr    io.Writer
}

type seedConns struct {
	app     *pgx.Conn
	adminRW *pgx.Conn
	worker  *pgx.Conn
}

func main() {
	cfgPath := flag.String("config", "deploy/dev/configs/oss.yaml", "path to OSS YAML configuration file")
	rawProfile := flag.String("profile", string(profileMinimal), "seed fixture profile (minimal or rich)")
	jsonOut := flag.Bool("json", false, "output machine-readable JSON credentials and URLs to stdout")
	flag.Parse()

	bootLogger := telemetry.NewLogger(os.Stderr, slog.LevelInfo)
	profile, err := parseProfile(*rawProfile)
	if err != nil {
		bootLogger.ErrorContext(context.Background(), "seed_invalid_args", slog.String("error", err.Error()))
		os.Exit(1)
	}

	if err := runWithOptions(context.Background(), seedOptions{
		cfgPath:   *cfgPath,
		envPrefix: envPrefix,
		profile:   profile,
		jsonOut:   *jsonOut,
		stdout:    os.Stdout,
		stderr:    os.Stderr,
	}); err != nil {
		bootLogger.ErrorContext(context.Background(), "seed_failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func (c seedConns) Close(ctx context.Context) {
	closeCtx := context.WithoutCancel(ctx)
	if c.worker != nil && c.worker != c.app && c.worker != c.adminRW {
		_ = c.worker.Close(closeCtx)
	}
	if c.adminRW != nil && c.adminRW != c.app {
		_ = c.adminRW.Close(closeCtx)
	}
	if c.app != nil {
		_ = c.app.Close(closeCtx)
	}
}

func parseProfile(raw string) (seedProfile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(profileMinimal):
		return profileMinimal, nil
	case string(profileRich):
		return profileRich, nil
	default:
		return "", fmt.Errorf("%w: %q", errInvalidProfile, raw)
	}
}

func runWithOptions(parent context.Context, opts seedOptions) error {
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if _, err := parseProfile(string(opts.profile)); err != nil {
		return err
	}
	cfg, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{opts.cfgPath}, opts.envPrefix)
	if err != nil {
		return err
	}
	if !cfg.IsDevEnv() {
		return errSeedNonDevRefused
	}
	if strings.TrimSpace(cfg.Telemetry.Environment) == "" {
		cfg.Telemetry.Environment = cfg.Env
	}

	logger := buildSeedLogger(opts, cfg)
	logger.InfoContext(ctx, "oss_seed_starting",
		slog.String("env", cfg.Env),
		slog.String("profile", string(opts.profile)),
	)

	if migErr := bootstrap.RunMigrations(ctx, cfg.Migrator); migErr != nil {
		return migErr
	}
	conns, err := openSeedConns(ctx, cfg)
	if err != nil {
		return err
	}
	defer conns.Close(ctx)

	report, err := seedFixtures(ctx, conns, cfg, opts.profile, time.Now().UTC())
	if err != nil {
		return err
	}
	return emitSeedOutput(ctx, logger, opts, report)
}

func buildSeedLogger(opts seedOptions, cfg bootstrap.AllInOneConfig) *slog.Logger {
	logOut := opts.stderr
	if logOut == nil {
		logOut = os.Stderr
	}
	base := telemetry.NewLoggerFromConfig(logOut, cfg.Telemetry)
	attrs := []any{slog.String("env", cfg.Env)}
	if trimmed := strings.TrimSpace(cfg.CellID); trimmed != "" {
		attrs = append(attrs, slog.String("cell_id", trimmed))
	}
	return base.With(attrs...)
}

func openSeedConns(ctx context.Context, cfg bootstrap.AllInOneConfig) (seedConns, error) {
	appDSN := firstNonEmptyDSN(cfg.DB.DSN.ExposeSecret(), cfg.Migrator.DSN.ExposeSecret())
	adminDSN := firstNonEmptyDSN(cfg.AdminRWDB.DSN.ExposeSecret(), cfg.Migrator.DSN.ExposeSecret())
	workerDSN := firstNonEmptyDSN(cfg.WorkerDB.DSN.ExposeSecret(), cfg.Migrator.DSN.ExposeSecret())

	appConn, err := pgx.Connect(ctx, appDSN)
	if err != nil {
		return seedConns{}, fmt.Errorf("connect app db: %w", err)
	}
	adminConn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		_ = appConn.Close(context.WithoutCancel(ctx))
		return seedConns{}, fmt.Errorf("connect admin_rw db: %w", err)
	}
	workerConn, err := pgx.Connect(ctx, workerDSN)
	if err != nil {
		_ = adminConn.Close(context.WithoutCancel(ctx))
		_ = appConn.Close(context.WithoutCancel(ctx))
		return seedConns{}, fmt.Errorf("connect worker db: %w", err)
	}
	return seedConns{app: appConn, adminRW: adminConn, worker: workerConn}, nil
}

func seedFixtures(
	ctx context.Context,
	conns seedConns,
	cfg bootstrap.AllInOneConfig,
	profile seedProfile,
	now time.Time,
) (seedReport, error) {
	credEnv := resolveCredentialEnv(cfg.IAM.CredentialEnvironment)
	iamRes, err := seedIAMFixtures(ctx, conns, profile, credEnv, now)
	if err != nil {
		return seedReport{}, err
	}

	var notifRes notifSeedSummary
	if profile == profileRich {
		pepper := []byte(cfg.Notifications.SuppressionPepper.ExposeSecret())
		notifRes, err = seedNotificationFixtures(ctx, conns, pepper, now)
		if err != nil {
			return seedReport{}, err
		}
	}
	return buildSeedReport(cfg, profile, credEnv, iamRes, notifRes), nil
}

func buildSeedReport(
	cfg bootstrap.AllInOneConfig,
	profile seedProfile,
	credEnv string,
	iamRes iamSeedSummary,
	notifRes notifSeedSummary,
) seedReport {
	userTypeID, teamTypeID := formatSeedIDs(iamRes.founderID, iamRes.devTeamID)
	return seedReport{
		Profile:           string(profile),
		Env:               cfg.Env,
		FounderUserID:     userTypeID,
		FounderUserUUID:   iamRes.founderID,
		FounderEmail:      founderEmail,
		DevTeamID:         teamTypeID,
		DevTeamUUID:       iamRes.devTeamID,
		DevTeamSlug:       devTeamSlug,
		SuperadminStaffID: iamRes.superadminID,
		SuperadminEmail:   superadminEmail,
		SuperadminRole:    iampub.StaffSuperadmin,
		CredentialEnv:     credEnv,
		URLs:              buildSeedURLs(cfg),
		Credentials: seedCredentials{
			CustomerSessionCookie: iampub.LocalSessionCookieName + "=" + iamRes.customerSessionTok,
			CustomerSessionToken:  iamRes.customerSessionTok,
			PersonalAccessToken:   iamRes.patToken,
			TeamAPIKey:            iamRes.teamAPIKeyToken,
			SuperadminStaffToken:  iamRes.superadminToken,
			OpsStaffToken:         iamRes.opsToken,
			ReadOnlyStaffToken:    iamRes.readonlyToken,
		},
		Counts: seedCounts{
			Users:           iamRes.users,
			Teams:           iamRes.teams,
			Invitations:     iamRes.invitations,
			WaitlistEntries: iamRes.waitlistEntries,
			StaffUsers:      iamRes.staffUsers,
			TeamAPIKeys:     iamRes.teamAPIKeys,
			PATs:            iamRes.pats,
			SecurityEvents:  iamRes.securityEvents,
			InboxItems:      notifRes.inboxItems,
			Announcements:   notifRes.announcements,
			Preferences:     notifRes.preferences,
			Deliveries:      notifRes.deliveries,
			Suppressions:    notifRes.suppressions,
		},
	}
}

func buildSeedURLs(cfg bootstrap.AllInOneConfig) seedURLs {
	urls := seedURLs{
		PublicAPI:   formatListenURL(cfg.PublicHTTP.Addr, "http://127.0.0.1:18080"),
		AdminAPI:    formatListenURL(cfg.AdminHTTP.Addr, "http://127.0.0.1:18081"),
		InternalRPC: formatListenURL(cfg.InternalRPC.HTTP.Addr, "http://127.0.0.1:19090"),
		Mailpit:     defaultMailpitURL,
		S3Console:   defaultS3ConsoleURL,
		MockOIDC:    defaultMockOIDCURL,
		Grafana:     defaultGrafanaURL,
	}
	if cfg.Diagnostics.PprofEnabled {
		urls.Pprof = formatListenURL(cfg.Diagnostics.PprofAddr, "http://127.0.0.1:6060") + "/debug/pprof/"
	}
	return urls
}

func emitSeedOutput(ctx context.Context, logger *slog.Logger, opts seedOptions, report seedReport) error {
	out := opts.stdout
	if out == nil {
		out = os.Stdout
	}
	if opts.jsonOut {
		return writeJSONReport(out, report)
	}
	logger.InfoContext(ctx, "oss_seed_completed",
		slog.String("profile", report.Profile),
		slog.String("founder_user_id", report.FounderUserID),
		slog.String("founder_email", report.FounderEmail),
		slog.String("dev_team_id", report.DevTeamID),
		slog.String("dev_team_slug", report.DevTeamSlug),
		slog.String("superadmin_staff_id", report.SuperadminStaffID.String()),
		slog.Int("users", report.Counts.Users),
		slog.Int("teams", report.Counts.Teams),
		slog.Int("inbox_items", report.Counts.InboxItems),
	)
	return writeCheatSheet(out, report)
}

func firstNonEmptyDSN(candidates ...string) string {
	for _, raw := range candidates {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func formatListenURL(addr, fallback string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return fallback
	}
	if strings.HasPrefix(trimmed, ":") {
		return "http://127.0.0.1" + trimmed
	}
	if strings.Contains(trimmed, "://") {
		return trimmed
	}
	return "http://" + trimmed
}
