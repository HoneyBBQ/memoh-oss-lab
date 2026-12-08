// Command seed runs OSS database migrations and populates deterministic idempotent IAM and Notifications development fixtures.
package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/cmd/seed/seedlib"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	envPrefix       = seedlib.EnvPrefix
	profileMinimal  = seedlib.ProfileMinimal
	profileRich     = seedlib.ProfileRich
	founderEmail    = seedlib.FounderEmail
	devTeamSlug     = seedlib.DevTeamSlug
	superadminEmail = seedlib.SuperadminEmail
	opsStaffEmail   = seedlib.OpsStaffEmail
)

var (
	errSeedNonDevRefused = seedlib.ErrNonDevRefused
	errInvalidProfile    = seedlib.ErrInvalidProfile
)

type (
	seedProfile = seedlib.Profile
	seedConns   = seedlib.Conns
)

type seedOptions struct {
	cfgPath   string
	envPrefix string
	profile   seedProfile
	jsonOut   bool
	stdout    io.Writer
	stderr    io.Writer
}

func main() {
	cfgPath := flag.String("config", "deploy/configs/oss.yaml", "path to OSS YAML configuration file")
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

func parseProfile(raw string) (seedProfile, error) {
	return seedlib.ParseProfile(raw)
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

	logger := seedlib.BuildLogger(opts.stderr, cfg.Telemetry, cfg.Env, cfg.CellID)
	logger.InfoContext(ctx, "oss_seed_starting",
		slog.String("profile", string(opts.profile)),
	)

	if migErr := bootstrap.RunMigrations(ctx, cfg.EffectiveMigratorConfig()); migErr != nil {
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

func openSeedConns(ctx context.Context, cfg bootstrap.AllInOneConfig) (seedConns, error) {
	fallback := cfg.EffectiveMigratorConfig().DSN.ExposeSecret()
	return seedlib.OpenOptionalConns(
		ctx,
		cfg.DB.DSN.ExposeSecret(),
		cfg.AdminRWDB.DSN.ExposeSecret(),
		cfg.WorkerDB.DSN.ExposeSecret(),
		fallback,
	)
}

func seedFixtures(
	ctx context.Context,
	conns seedConns,
	cfg bootstrap.AllInOneConfig,
	profile seedProfile,
	now time.Time,
) (seedReport, error) {
	credEnv := seedlib.ResolveCredentialEnv(cfg.IAM.CredentialEnvironment)
	iamRes, err := seedlib.SeedIAMFixtures(ctx, conns, profile, credEnv, now, seedlib.IAMOptions{
		SingleTenant: cfg.IAM.Tenancy.Mode == iampub.TenancyModeSingle,
	})
	if err != nil {
		return seedReport{}, err
	}

	var notifRes seedlib.NotificationsSummary
	if profile == profileRich {
		notifRes, err = seedlib.SeedNotificationFixtures(ctx, conns, seedlib.NotificationsOptions{})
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
	iamRes seedlib.IAMSummary,
	notifRes seedlib.NotificationsSummary,
) seedReport {
	userTypeID, teamTypeID := seedlib.FormatSeedIDs(iamRes.FounderID, iamRes.DevTeamID)
	var saEmail, saRole string
	if iamRes.SuperadminID != uuid.Nil() {
		saEmail = superadminEmail
		saRole = iampub.StaffSuperadmin
	}
	return seedReport{
		Profile:           string(profile),
		Env:               cfg.Env,
		FounderUserID:     userTypeID,
		FounderUserUUID:   iamRes.FounderID,
		FounderEmail:      founderEmail,
		DevTeamID:         teamTypeID,
		DevTeamUUID:       iamRes.DevTeamID,
		DevTeamSlug:       devTeamSlug,
		SuperadminStaffID: iamRes.SuperadminID,
		SuperadminEmail:   saEmail,
		SuperadminRole:    saRole,
		CredentialEnv:     credEnv,
		URLs:              buildSeedURLs(cfg),
		Credentials: seedCredentials{
			CustomerSessionCookie: iampub.LocalSessionCookieName + "=" + iamRes.CustomerSessionToken,
			CustomerSessionToken:  iamRes.CustomerSessionToken,
			PersonalAccessToken:   iamRes.PATToken,
			TeamAPIKey:            iamRes.TeamAPIKeyToken,
			SuperadminStaffToken:  iamRes.SuperadminToken,
			OpsStaffToken:         iamRes.OpsToken,
			ReadOnlyStaffToken:    iamRes.ReadOnlyToken,
		},
		Counts: seedlib.NewCoreCounts(iamRes, notifRes),
	}
}

func buildSeedURLs(cfg bootstrap.AllInOneConfig) seedURLs {
	urls := seedURLs{
		PublicAPI: seedlib.FormatListenURL(cfg.PublicHTTP.Addr, "http://127.0.0.1:18080"),
		Mailpit:   seedlib.DefaultMailpitURL,
		S3Console: seedlib.DefaultS3ConsoleURL,
		MockOIDC:  seedlib.DefaultMockOIDCURL,
		Grafana:   seedlib.DefaultGrafanaURL,
	}
	if cfg.AdminHTTP.Enabled {
		urls.AdminAPI = seedlib.FormatListenURL(cfg.AdminHTTP.Addr, "http://127.0.0.1:18081")
	}
	if cfg.InternalRPC.Enabled {
		urls.InternalRPC = seedlib.FormatListenURL(cfg.InternalRPC.HTTP.Addr, "http://127.0.0.1:19090")
	}
	if cfg.Diagnostics.PprofEnabled {
		urls.Pprof = seedlib.FormatListenURL(cfg.Diagnostics.PprofAddr, "http://127.0.0.1:6060") + "/debug/pprof/"
	}
	return urls
}

func emitSeedOutput(ctx context.Context, logger *slog.Logger, opts seedOptions, report seedReport) error {
	out := opts.stdout
	if out == nil {
		out = os.Stdout
	}
	if opts.jsonOut {
		return seedlib.WriteJSONReport(out, report)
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
