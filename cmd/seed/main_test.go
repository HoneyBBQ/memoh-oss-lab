package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notifadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1/notificationsadminv1connect"
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

func TestSeedRefusesNonDevEnvironments(t *testing.T) {
	t.Parallel()

	for _, env := range []string{"prod", "staging", "production"} {
		t.Run(env, func(t *testing.T) {
			t.Parallel()
			cfgPath := filepath.Join(t.TempDir(), env+".yaml")
			yamlBody := `env: ` + env + `
public_http:
  addr: ":18080"
admin_http:
  addr: ":18081"
internal_rpc:
  http:
    addr: ":19090"
  shared_secret: "prod-internal-rpc-secret-minimum-length"
db:
  dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=require"
migrator:
  dsn: "postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=require"
redis:
  addrs:
    - "redis.memoh.example:6379"
  tls_enabled: true
iam:
  public_base_url: "https://api.memoh.example"
  admin_base_url: "https://admin-api.memoh.example"
  frontend_base_url: "https://app.memoh.example"
  admin_frontend_base_url: "https://admin.memoh.example"
  webauthn:
    rp_id: "app.memoh.example"
    rp_display_name: "Memoh"
    rp_origins:
      - "https://app.memoh.example"
  otp_pepper: "prod-otp-pepper-minimum-16-chars"
  totp_encryption_key: "prod-totp-encryption-key-32-chars"
notifications:
  provider: smtp
  public_base_url: "https://api.memoh.example"
  frontend_base_url: "https://app.memoh.example"
  suppression_pepper: "prod-suppression-pepper-secret-32"
  unsubscribe_secret: "prod-unsubscribe-secret-32-chars"
  job_payload_encryption_key: "prod-job-payload-encryption-key-32"
  smtp:
    host: "smtp.memoh.example"
    port: 587
    tls_policy: mandatory
`
			if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
				t.Fatal(err)
			}
			err := runWithOptions(t.Context(), seedOptions{
				cfgPath: cfgPath,
				profile: profileMinimal,
				stdout:  &bytes.Buffer{},
				stderr:  &bytes.Buffer{},
			})
			if !errors.Is(err, errSeedNonDevRefused) {
				t.Fatalf("runWithOptions(%s) = %v, want %v", env, err, errSeedNonDevRefused)
			}
		})
	}
}

func TestSeedRejectsUnknownProfile(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"", "full", "staging", "enterprise"} {
		if _, err := parseProfile(bad); !errors.Is(err, errInvalidProfile) {
			t.Fatalf("parseProfile(%q) = %v, want %v", bad, err, errInvalidProfile)
		}
	}
}

func TestSeedMinimalAndRichIdempotentJSONAndLiveAuthPG18(t *testing.T) {
	t.Parallel()
	dbtest.RequirePostgres(t)

	cluster, err := dbtest.StartTemplatePostgres(t.Context(), dbtest.ClusterSpec{
		Migrate: bootstrap.RunMigrations,
	})
	if err != nil {
		t.Fatalf("StartTemplatePostgres: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := cluster.Close(context.WithoutCancel(t.Context())); closeErr != nil {
			t.Errorf("cluster.Close: %v", closeErr)
		}
	})

	t.Run("minimal_profile_2x_idempotent", func(t *testing.T) {
		t.Parallel()
		testDB := cluster.NewDatabase(t)
		cfg := buildTestAllInOneConfig(t, testDB)
		conns, err := openSeedConns(t.Context(), cfg)
		if err != nil {
			t.Fatalf("openSeedConns: %v", err)
		}
		t.Cleanup(func() { conns.Close(t.Context()) })

		now := time.Now().UTC()
		first, err := seedFixtures(t.Context(), conns, cfg, profileMinimal, now)
		if err != nil {
			t.Fatalf("first minimal seed: %v", err)
		}
		second, err := seedFixtures(t.Context(), conns, cfg, profileMinimal, now)
		if err != nil {
			t.Fatalf("second minimal seed: %v", err)
		}
		if first != second {
			t.Fatalf("non-idempotent minimal seed: first=%+v second=%+v", first, second)
		}
		if first.Counts.Users != 1 || first.Counts.Teams != 1 || first.Counts.StaffUsers != 1 ||
			first.Counts.PATs != 1 || first.Counts.TeamAPIKeys != 1 {
			t.Fatalf("unexpected minimal counts: %+v", first.Counts)
		}
		if !iampub.IsSessionTokenShape(first.Credentials.CustomerSessionToken) ||
			!iampub.IsSessionTokenShape(first.Credentials.SuperadminStaffToken) ||
			first.Credentials.PersonalAccessToken == "" ||
			first.Credentials.TeamAPIKey == "" {
			t.Fatalf("minimal seed produced invalid credential shapes: %+v", first.Credentials)
		}
	})

	t.Run("rich_profile_2x_idempotent_json_and_live_auth", func(t *testing.T) {
		t.Parallel()
		testDB := cluster.NewDatabase(t)
		cfgPath := writeTestDevYAML(t, testDB)

		// Run 1 with -json=true.
		var out1, err1 bytes.Buffer
		if err := runWithOptions(t.Context(), seedOptions{
			cfgPath: cfgPath,
			profile: profileRich,
			jsonOut: true,
			stdout:  &out1,
			stderr:  &err1,
		}); err != nil {
			t.Fatalf("first rich runWithOptions(-json): %v", err)
		}
		var rep1 seedReport
		if err := json.Unmarshal(out1.Bytes(), &rep1); err != nil {
			t.Fatalf("unmarshal rich JSON output 1: %v\nraw:\n%s", err, out1.String())
		}

		// Run 2 with -json=true (2x idempotency).
		var out2, err2 bytes.Buffer
		if err := runWithOptions(t.Context(), seedOptions{
			cfgPath: cfgPath,
			profile: profileRich,
			jsonOut: true,
			stdout:  &out2,
			stderr:  &err2,
		}); err != nil {
			t.Fatalf("second rich runWithOptions(-json): %v", err)
		}
		var rep2 seedReport
		if err := json.Unmarshal(out2.Bytes(), &rep2); err != nil {
			t.Fatalf("unmarshal rich JSON output 2: %v\nraw:\n%s", err, out2.String())
		}
		if rep1 != rep2 {
			t.Fatalf("non-idempotent rich seed report:\nfirst=%+v\nsecond=%+v", rep1, rep2)
		}
		if rep1.Counts.Users != 4 || rep1.Counts.Teams != 4 || rep1.Counts.Invitations != 3 ||
			rep1.Counts.WaitlistEntries != 25 || rep1.Counts.StaffUsers != 3 ||
			rep1.Counts.TeamAPIKeys != 2 || rep1.Counts.PATs != 2 || rep1.Counts.SecurityEvents < 25 ||
			rep1.Counts.InboxItems < 25 || rep1.Counts.Announcements != 3 ||
			rep1.Counts.Preferences < 2 || rep1.Counts.Deliveries < 15 || rep1.Counts.Suppressions != 3 {
			t.Fatalf("unexpected rich seed counts: %+v", rep1.Counts)
		}

		// Run 3 with -json=false verifies Dev Cheat Sheet output.
		var cheatOut, cheatErr bytes.Buffer
		if err := runWithOptions(t.Context(), seedOptions{
			cfgPath: cfgPath,
			profile: profileRich,
			jsonOut: false,
			stdout:  &cheatOut,
			stderr:  &cheatErr,
		}); err != nil {
			t.Fatalf("third rich runWithOptions(cheat sheet): %v", err)
		}
		cheat := cheatOut.String()
		for _, want := range []string{
			"Memoh OSS Dev Seed Cheat Sheet",
			rep1.Credentials.CustomerSessionCookie,
			rep1.Credentials.PersonalAccessToken,
			rep1.Credentials.TeamAPIKey,
			rep1.Credentials.SuperadminStaffToken,
			rep1.Credentials.OpsStaffToken,
		} {
			if !strings.Contains(cheat, want) {
				t.Errorf("cheat sheet missing %q", want)
			}
		}

		// Live Auth Proof against real bootstrap.Assemble + NewHTTPServers!
		verifyLiveSeededCredentials(t, testDB, rep1)
	})
}

func verifyLiveSeededCredentials(t *testing.T, testDB *dbtest.TestDatabase, rep seedReport) {
	t.Helper()

	cfg := buildTestAllInOneConfig(t, testDB)
	apiCfg := cfg.ToAPIConfig()

	appPool := openTestPool(t, apiCfg.DB)
	adminROPool := openTestPool(t, apiCfg.AdminDB)
	adminRWPool := openTestPool(t, apiCfg.AdminRWDB)
	workerPool := openTestPool(t, cfg.WorkerDB)

	asm, err := bootstrap.Assemble(apiCfg, bootstrap.InfraDeps{
		Pool:          appPool,
		AdminROPool:   adminROPool,
		AdminRWPool:   adminRWPool,
		WorkerPool:    workerPool,
		SystemReader:  workerPool,
		Env:           apiCfg.Env,
		I18N:          &apiCfg.I18N,
		IAM:           &apiCfg.IAM,
		Notifications: &apiCfg.Notifications,
	})
	if err != nil {
		t.Fatalf("bootstrap.Assemble: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	servers := bootstrap.NewHTTPServers(apiCfg, asm, nil)
	pubSrv := httptest.NewTestServer(t, servers.Public.Handler)
	pubSrv.Start()
	adminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	adminSrv.Start()

	// 1. Real Customer Session Cookie -> AccountService.GetMe + NotificationService.ListInboxItems (HTTP 200).
	acctClient := iamv1connect.NewAccountServiceClient(pubSrv.Client(), pubSrv.URL)
	meReq := connect.NewRequest(&iamv1.GetMeRequest{})
	meReq.Header().Set("Cookie", rep.Credentials.CustomerSessionCookie)
	meResp, err := acctClient.GetMe(t.Context(), meReq)
	if err != nil {
		t.Fatalf("Customer Session Cookie GetMe failed: %v", err)
	}
	if meResp.Msg.GetUser().GetEmail() != founderEmail {
		t.Fatalf("GetMe email = %q, want %q", meResp.Msg.GetUser().GetEmail(), founderEmail)
	}

	notifClient := notificationsv1connect.NewNotificationServiceClient(pubSrv.Client(), pubSrv.URL)
	inboxReq := connect.NewRequest(&notifv1.ListInboxItemsRequest{Limit: 10})
	inboxReq.Header().Set("Cookie", rep.Credentials.CustomerSessionCookie)
	inboxResp, err := notifClient.ListInboxItems(t.Context(), inboxReq)
	if err != nil {
		t.Fatalf("Customer Session Cookie ListInboxItems failed: %v", err)
	}
	if len(inboxResp.Msg.GetItems()) != 10 || inboxResp.Msg.GetNextPageToken() == "" {
		t.Fatalf("expected paginated seeded inbox items, got count=%d next=%q", len(inboxResp.Msg.GetItems()), inboxResp.Msg.GetNextPageToken())
	}

	// 2. Real PAT -> TeamService.GetCurrentTeam (HTTP 200).
	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.Client(), pubSrv.URL)
	patReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	patReq.Header().Set("Authorization", "Bearer "+rep.Credentials.PersonalAccessToken)
	patReq.Header().Set(httpkit.DefaultTeamHeader, rep.DevTeamID)
	patResp, err := teamClient.GetCurrentTeam(t.Context(), patReq)
	if err != nil {
		t.Fatalf("PAT GetCurrentTeam failed: %v", err)
	}
	if patResp.Msg.GetTeam().GetSlug() != devTeamSlug {
		t.Fatalf("PAT GetCurrentTeam slug = %q, want %q", patResp.Msg.GetTeam().GetSlug(), devTeamSlug)
	}

	// 3. Real Team API Key -> TeamService.GetCurrentTeam (HTTP 200).
	tkReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	tkReq.Header().Set("Authorization", "Bearer "+rep.Credentials.TeamAPIKey)
	tkResp, err := teamClient.GetCurrentTeam(t.Context(), tkReq)
	if err != nil {
		t.Fatalf("Team API Key GetCurrentTeam failed: %v", err)
	}
	if tkResp.Msg.GetTeam().GetSlug() != devTeamSlug {
		t.Fatalf("Team API Key GetCurrentTeam slug = %q, want %q", tkResp.Msg.GetTeam().GetSlug(), devTeamSlug)
	}

	// 4. Real Superadmin Staff Session -> Admin StaffService.GetStaffMe + Waitlist pagination (HTTP 200).
	staffClient := iamadminv1connect.NewStaffServiceClient(adminSrv.Client(), adminSrv.URL)
	saReq := connect.NewRequest(&iamadminv1.GetStaffMeRequest{})
	saReq.Header().Set("Authorization", "Bearer "+rep.Credentials.SuperadminStaffToken)
	saResp, err := staffClient.GetStaffMe(t.Context(), saReq)
	if err != nil {
		t.Fatalf("Superadmin Staff Session GetStaffMe failed: %v", err)
	}
	if saResp.Msg.GetStaff().GetEmail() != superadminEmail || saResp.Msg.GetStaff().GetRole() != iampub.StaffSuperadmin {
		t.Fatalf("unexpected superadmin profile: %+v", saResp.Msg.GetStaff())
	}

	adminAuthClient := iamadminv1connect.NewAuthServiceClient(adminSrv.Client(), adminSrv.URL)
	wlReq := connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{Limit: 10, Reason: "seed live verification"})
	wlReq.Header().Set("Authorization", "Bearer "+rep.Credentials.SuperadminStaffToken)
	wlResp, err := adminAuthClient.ListWaitlistEntries(t.Context(), wlReq)
	if err != nil {
		t.Fatalf("Superadmin ListWaitlistEntries failed: %v", err)
	}
	if len(wlResp.Msg.GetItems()) != 10 || wlResp.Msg.GetNextPageToken() == "" {
		t.Fatalf("expected paginated seeded waitlist, got count=%d next=%q", len(wlResp.Msg.GetItems()), wlResp.Msg.GetNextPageToken())
	}

	// 5. Real Ops Staff Session -> Admin StaffService.GetStaffMe + NotificationService.ListDeliveries (HTTP 200).
	opsReq := connect.NewRequest(&iamadminv1.GetStaffMeRequest{})
	opsReq.Header().Set("Authorization", "Bearer "+rep.Credentials.OpsStaffToken)
	opsResp, err := staffClient.GetStaffMe(t.Context(), opsReq)
	if err != nil {
		t.Fatalf("Ops Staff Session GetStaffMe failed: %v", err)
	}
	if opsResp.Msg.GetStaff().GetEmail() != opsStaffEmail || opsResp.Msg.GetStaff().GetRole() != iampub.StaffOps {
		t.Fatalf("unexpected ops staff profile: %+v", opsResp.Msg.GetStaff())
	}

	adminNotifClient := notificationsadminv1connect.NewNotificationServiceClient(adminSrv.Client(), adminSrv.URL)
	delReq := connect.NewRequest(&notifadminv1.ListDeliveriesRequest{Limit: 10, Reason: "seed live verification"})
	delReq.Header().Set("Authorization", "Bearer "+rep.Credentials.OpsStaffToken)
	delResp, err := adminNotifClient.ListDeliveries(t.Context(), delReq)
	if err != nil {
		t.Fatalf("Ops ListDeliveries failed: %v", err)
	}
	if len(delResp.Msg.GetItems()) != 10 || delResp.Msg.GetNextPageToken() == "" {
		t.Fatalf("expected paginated seeded deliveries, got count=%d next=%q", len(delResp.Msg.GetItems()), delResp.Msg.GetNextPageToken())
	}

	// 6. Verify HTTP status 200 directly on raw HTTP probe and rejection of synthetic Bearer dev: token.
	badReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, pubSrv.URL+iamv1connect.TeamServiceGetCurrentTeamProcedure, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Authorization", "Bearer dev:"+rep.FounderUserUUID.String()+":"+rep.DevTeamUUID.String()+":OWNER")
	badResp, err := pubSrv.Client().Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode == http.StatusOK {
		t.Fatal("expected synthetic Bearer dev: token to be rejected, got HTTP 200")
	}
}

func buildTestAllInOneConfig(t *testing.T, testDB *dbtest.TestDatabase) bootstrap.AllInOneConfig {
	t.Helper()
	ossYAML := filepath.Join("..", "..", "deploy", "dev", "configs", "oss.yaml")
	cfg, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{ossYAML}, "")
	if err != nil {
		t.Fatalf("load oss.yaml: %v", err)
	}
	cfg.Env = "test"
	cfg.DB.DSN = config.NewSecret(testDB.App)
	cfg.DB.MaxConns = 8
	cfg.DB.MinConns = 0
	cfg.DB.DisablePoolStats = true
	cfg.AdminDB.DSN = config.NewSecret(testDB.AdminRO)
	cfg.AdminDB.MaxConns = 4
	cfg.AdminDB.MinConns = 0
	cfg.AdminDB.DisablePoolStats = true
	cfg.AdminRWDB.DSN = config.NewSecret(testDB.AdminRW)
	cfg.AdminRWDB.MaxConns = 4
	cfg.AdminRWDB.MinConns = 0
	cfg.AdminRWDB.DisablePoolStats = true
	cfg.WorkerDB.DSN = config.NewSecret(testDB.Worker)
	cfg.WorkerDB.MaxConns = 4
	cfg.WorkerDB.MinConns = 0
	cfg.WorkerDB.DisablePoolStats = true
	cfg.Migrator.DSN = config.NewSecret(testDB.Migrator)
	return cfg
}

func writeTestDevYAML(t *testing.T, testDB *dbtest.TestDatabase) string {
	t.Helper()
	ossYAML := filepath.Join("..", "..", "deploy", "dev", "configs", "oss.yaml")
	raw, err := os.ReadFile(ossYAML)
	if err != nil {
		t.Fatalf("read oss.yaml: %v", err)
	}
	content := string(raw)
	replacer := strings.NewReplacer(
		"postgres://role_app_tenant:app_tenant_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.App,
		"postgres://role_admin_ro:admin_ro_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.AdminRO,
		"postgres://role_admin_rw:admin_rw_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.AdminRW,
		"postgres://role_worker:worker_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.Worker,
		"postgres://role_migrator:migrator_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.Migrator,
	)
	tmpDir := t.TempDir()
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("open temp root: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := root.WriteFile("oss-test.yaml", []byte(replacer.Replace(content)), 0o600); err != nil {
		t.Fatalf("write test yaml: %v", err)
	}
	return filepath.Join(tmpDir, "oss-test.yaml")
}

func openTestPool(t *testing.T, cfg db.PoolConfig) *db.Pool {
	t.Helper()
	p, err := db.Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}
