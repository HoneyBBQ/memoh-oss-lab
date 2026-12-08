package main

import (
	"bytes"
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
	notifv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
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
security:
  secret_key: "prod-master-secret-key-at-least-32-chars!"
  transport_mode: private_network
db:
  dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=disable"
iam:
  public_base_url: "http://memoh.internal:18080"
  frontend_base_url: "http://memoh.internal:3000"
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

	cluster := dbtest.StartCluster(t, dbtest.ClusterSpec{
		Migrate: bootstrap.RunMigrations,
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
		if rep1.Counts.Users != 26 || rep1.Counts.Teams != 24 || rep1.Counts.Invitations != 3 ||
			rep1.Counts.WaitlistEntries != 38 || rep1.Counts.StaffUsers != 3 ||
			rep1.Counts.TeamAPIKeys != 2 || rep1.Counts.PATs != 2 || rep1.Counts.SecurityEvents < 25 ||
			rep1.Counts.InboxItems < 25 || rep1.Counts.Preferences < 2 {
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

	t.Run("novice_oss_yaml_single_tenant_no_admin", func(t *testing.T) {
		t.Parallel()
		testDB := cluster.NewDatabase(t)
		cfgPath := writeTestNoviceOSSYAML(t, testDB)

		var out1, err1 bytes.Buffer
		if err := runWithOptions(t.Context(), seedOptions{
			cfgPath: cfgPath,
			profile: profileRich,
			jsonOut: true,
			stdout:  &out1,
			stderr:  &err1,
		}); err != nil {
			t.Fatalf("first novice oss.yaml runWithOptions: %v", err)
		}
		var rep1 seedReport
		if err := json.Unmarshal(out1.Bytes(), &rep1); err != nil {
			t.Fatalf("unmarshal novice JSON 1: %v\nraw:\n%s", err, out1.String())
		}

		var out2, err2 bytes.Buffer
		if err := runWithOptions(t.Context(), seedOptions{
			cfgPath: cfgPath,
			profile: profileRich,
			jsonOut: true,
			stdout:  &out2,
			stderr:  &err2,
		}); err != nil {
			t.Fatalf("second novice oss.yaml runWithOptions: %v", err)
		}
		var rep2 seedReport
		if err := json.Unmarshal(out2.Bytes(), &rep2); err != nil {
			t.Fatalf("unmarshal novice JSON 2: %v\nraw:\n%s", err, out2.String())
		}
		if rep1 != rep2 {
			t.Fatalf("non-idempotent novice seed report:\nfirst=%+v\nsecond=%+v", rep1, rep2)
		}
		if rep1.Counts.Teams != 1 || rep1.Counts.StaffUsers != 0 || rep1.Counts.WaitlistEntries != 0 ||
			rep1.URLs.AdminAPI != "" || rep1.URLs.InternalRPC != "" {
			t.Fatalf("unexpected novice single-tenant seed report: %+v", rep1)
		}

		verifyLiveNoviceSeededCredentials(t, testDB, cfgPath, rep1)
	})
}

func verifyLiveSeededCredentials(t *testing.T, testDB *dbtest.TestDatabase, rep seedReport) {
	t.Helper()

	cfg := buildTestAllInOneConfig(t, testDB)
	apiCfg := cfg.ToAPIConfig()

	pools := testDB.OpenRolePools(t)

	asm, err := bootstrap.Assemble(apiCfg, bootstrap.InfraDeps{
		Pool:          pools.App,
		AdminROPool:   pools.AdminRO,
		AdminRWPool:   pools.AdminRW,
		WorkerPool:    pools.Worker,
		SystemReader:  pools.Worker,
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

	prefReq := connect.NewRequest(&notifv1.GetPreferencesRequest{})
	prefReq.Header().Set("Cookie", rep.Credentials.CustomerSessionCookie)
	prefResp, err := notifClient.GetPreferences(t.Context(), prefReq)
	if err != nil {
		t.Fatalf("Customer Session Cookie GetPreferences failed: %v", err)
	}
	if len(prefResp.Msg.GetPreferences()) == 0 {
		t.Fatal("expected non-empty 4NF notification preferences")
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
	wlReq := connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{Limit: 10})
	wlReq.Header().Set("Authorization", "Bearer "+rep.Credentials.SuperadminStaffToken)
	wlResp, err := adminAuthClient.ListWaitlistEntries(t.Context(), wlReq)
	if err != nil {
		t.Fatalf("Superadmin ListWaitlistEntries failed: %v", err)
	}
	if len(wlResp.Msg.GetItems()) != 10 || wlResp.Msg.GetNextPageToken() == "" {
		t.Fatalf("expected paginated seeded waitlist, got count=%d next=%q", len(wlResp.Msg.GetItems()), wlResp.Msg.GetNextPageToken())
	}

	// 5. Real Ops Staff Session -> Admin StaffService.GetStaffMe + AuthService.ListAuthSecurityEvents (HTTP 200).
	opsReq := connect.NewRequest(&iamadminv1.GetStaffMeRequest{})
	opsReq.Header().Set("Authorization", "Bearer "+rep.Credentials.OpsStaffToken)
	opsResp, err := staffClient.GetStaffMe(t.Context(), opsReq)
	if err != nil {
		t.Fatalf("Ops Staff Session GetStaffMe failed: %v", err)
	}
	if opsResp.Msg.GetStaff().GetEmail() != opsStaffEmail || opsResp.Msg.GetStaff().GetRole() != iampub.StaffOps {
		t.Fatalf("unexpected ops staff profile: %+v", opsResp.Msg.GetStaff())
	}

	secReq := connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{Limit: 10})
	secReq.Header().Set("Authorization", "Bearer "+rep.Credentials.OpsStaffToken)
	secResp, err := adminAuthClient.ListAuthSecurityEvents(t.Context(), secReq)
	if err != nil {
		t.Fatalf("Ops ListAuthSecurityEvents failed: %v", err)
	}
	if len(secResp.Msg.GetItems()) != 10 || secResp.Msg.GetNextPageToken() == "" {
		t.Fatalf("expected paginated seeded auth security events, got count=%d next=%q", len(secResp.Msg.GetItems()), secResp.Msg.GetNextPageToken())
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

func verifyLiveNoviceSeededCredentials(t *testing.T, testDB *dbtest.TestDatabase, cfgPath string, rep seedReport) {
	t.Helper()

	cfg, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{cfgPath}, "")
	if err != nil {
		t.Fatalf("load novice test yaml: %v", err)
	}
	apiCfg := cfg.ToAPIConfig()
	appPool := testDB.OpenRolePool(t, dbtest.RoleAppTenant, 8)

	var stateCount int
	if scanErr := appPool.RawPool().QueryRow(t.Context(), `SELECT count(*) FROM public.iam_instance_state WHERE default_team_id = $1`, rep.DevTeamUUID).Scan(&stateCount); scanErr != nil {
		t.Fatalf("query iam_instance_state: %v", scanErr)
	}
	if stateCount != 1 {
		t.Fatalf("iam_instance_state count = %d, want 1", stateCount)
	}

	asm, err := bootstrap.Assemble(apiCfg, bootstrap.InfraDeps{
		Pool:          appPool,
		Env:           apiCfg.Env,
		I18N:          &apiCfg.I18N,
		IAM:           &apiCfg.IAM,
		Notifications: &apiCfg.Notifications,
	})
	if err != nil {
		t.Fatalf("bootstrap.Assemble(novice): %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	servers := bootstrap.NewHTTPServers(apiCfg, asm, nil)
	if servers.Admin != nil || servers.InternalRPC != nil {
		t.Fatalf("expected novice oss.yaml to disable admin/internal servers, got admin=%v internal=%v", servers.Admin != nil, servers.InternalRPC != nil)
	}
	pubSrv := httptest.NewTestServer(t, servers.Public.Handler)
	pubSrv.Start()

	// Implicit X-Memoh-Team-ID resolution works under real FORCE RLS without sending team header.
	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.Client(), pubSrv.URL)
	teamReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	teamReq.Header().Set("Cookie", rep.Credentials.CustomerSessionCookie)
	teamResp, err := teamClient.GetCurrentTeam(t.Context(), teamReq)
	if err != nil {
		t.Fatalf("novice implicit-team GetCurrentTeam failed: %v", err)
	}
	if teamResp.Msg.GetTeam().GetId() != rep.DevTeamID || teamResp.Msg.GetTeam().GetSlug() != devTeamSlug {
		t.Fatalf("novice GetCurrentTeam = %+v, want team %s (%s)", teamResp.Msg.GetTeam(), rep.DevTeamID, devTeamSlug)
	}

	notifClient := notificationsv1connect.NewNotificationServiceClient(pubSrv.Client(), pubSrv.URL)
	inboxReq := connect.NewRequest(&notifv1.ListInboxItemsRequest{Limit: 10})
	inboxReq.Header().Set("Cookie", rep.Credentials.CustomerSessionCookie)
	inboxResp, err := notifClient.ListInboxItems(t.Context(), inboxReq)
	if err != nil {
		t.Fatalf("novice ListInboxItems failed: %v", err)
	}
	if len(inboxResp.Msg.GetItems()) != 10 {
		t.Fatalf("novice ListInboxItems count = %d, want 10", len(inboxResp.Msg.GetItems()))
	}
}

func buildTestAllInOneConfig(t *testing.T, testDB *dbtest.TestDatabase) bootstrap.AllInOneConfig {
	t.Helper()
	ossYAML := filepath.Join("..", "..", "deploy", "configs", "oss.yaml")
	cfg, err := config.Load(bootstrap.DefaultAllInOneConfig(), []string{ossYAML}, "")
	if err != nil {
		t.Fatalf("load oss.yaml: %v", err)
	}
	cfg.Env = "test"
	cfg.AdminHTTP.Enabled = true
	cfg.InternalRPC.Enabled = true
	cfg.InternalRPC.SharedSecret = config.NewSecret(bootstrap.DevInternalRPCSharedSecret)
	cfg.IAM.Tenancy.Mode = iampub.TenancyModeMulti
	cfg.IAM.AdmissionMode = iampub.AdmissionOpen
	cfg.DB = testDB.PoolConfig(dbtest.RoleAppTenant, 8)
	cfg.AdminDB = testDB.PoolConfig(dbtest.RoleAdminRO, 4)
	cfg.AdminRWDB = testDB.PoolConfig(dbtest.RoleAdminRW, 4)
	cfg.WorkerDB = testDB.PoolConfig(dbtest.RoleWorker, 4)
	cfg.Migrator.DSN = config.NewSecret(testDB.Migrator)
	return cfg
}

func writeTestNoviceOSSYAML(t *testing.T, testDB *dbtest.TestDatabase) string {
	t.Helper()
	ossYAML := filepath.Join("..", "..", "deploy", "configs", "oss.yaml")
	raw, err := os.ReadFile(ossYAML)
	if err != nil {
		t.Fatalf("read oss.yaml: %v", err)
	}
	replacer := strings.NewReplacer(
		"postgres://role_app_tenant:app_tenant_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.App,
		"postgres://role_worker:worker_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.Worker,
		"postgres://role_migrator:migrator_dev@127.0.0.1:15432/memoh?sslmode=disable", testDB.Migrator,
	)
	return writeTempYAML(t, "oss-novice.yaml", replacer.Replace(string(raw)))
}

func writeTestDevYAML(t *testing.T, testDB *dbtest.TestDatabase) string {
	t.Helper()
	yamlBody := `env: local
security:
  secret_key: "dev-only-memoh-master-secret-key-32bytes!"
  transport_mode: private_network
edge:
  trusted_origins:
    - "http://localhost:3000"
    - "http://127.0.0.1:3000"
  allow_local_plain_http: true
admin_http:
  enabled: true
internal_rpc:
  enabled: true
  shared_secret: "` + bootstrap.DevInternalRPCSharedSecret + `"
db:
  dsn: "` + testDB.App + `"
admin_db:
  dsn: "` + testDB.AdminRO + `"
admin_rw_db:
  dsn: "` + testDB.AdminRW + `"
worker_db:
  dsn: "` + testDB.Worker + `"
migrator:
  dsn: "` + testDB.Migrator + `"
iam:
  public_base_url: "http://localhost:18080"
  admin_base_url: "http://localhost:18081"
  frontend_base_url: "http://localhost:3000"
  admin_frontend_base_url: "http://localhost:3001"
  tenancy:
    mode: multi_tenant
  admission_mode: OPEN
`
	return writeTempYAML(t, "oss-test.yaml", yamlBody)
}

func writeTempYAML(t *testing.T, name, content string) string {
	t.Helper()
	tmpDir := t.TempDir()
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("open temp root: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := root.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatalf("write test yaml: %v", err)
	}
	return filepath.Join(tmpDir, name)
}
