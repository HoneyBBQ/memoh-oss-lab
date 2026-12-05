package e2e_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/e2e/harness"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

const (
	idleTenantCount  = 500
	dirtyTenantCount = 2
)

type hotPathSeed struct {
	userID       uuid.UUID
	teamID       uuid.UUID
	teamIDStr    string
	sessionToken string
	patToken     string
	teamKeyToken string
}

func TestOSSIdleTenantMaintenanceZeroWriteAmplification(t *testing.T) {
	ctx := t.Context()
	stack := harness.Start(t)
	providers := telemetrytest.NewProviders(t)

	seedIdleAndDirtyTenants(t, stack.DB.Superuser, idleTenantCount, dirtyTenantCount)

	workerPool := harness.OpenInstrumentedPool(t, stack.DB, dbtest.RoleWorker, 4, providers)
	adminRO := stack.DB.OpenRolePool(t, dbtest.RoleAdminRO, 2)
	migratorConn := stack.DB.OpenMigrator(t)
	enq, err := jobs.NewEnqueuer(workerPool)
	if err != nil {
		t.Fatalf("NewEnqueuer(workerPool): %v", err)
	}

	wa, err := bootstrap.AssembleWorkers(bootstrap.InfraDeps{
		Pool:           workerPool,
		WorkerPool:     workerPool,
		SystemReader:   workerPool,
		Enqueuer:       enq,
		Env:            "test",
		IAM:            &stack.API.IAM,
		Notifications:  &stack.API.Notifications,
		MeterProvider:  providers.MeterProvider,
		TracerProvider: providers.TracerProvider,
	})
	if err != nil {
		t.Fatalf("AssembleWorkers: %v", err)
	}
	t.Cleanup(func() { _ = wa.Close() })

	periodicIDs := wa.Registry.PeriodicIDs()
	if len(periodicIDs) < 3 {
		t.Fatalf("expected >= 3 OSS periodic maintenance jobs, got %v", periodicIDs)
	}
	t.Logf("executing OSS periodic maintenance jobs: %v", periodicIDs)

	runAllPeriodic := func(runCtx context.Context) {
		for _, id := range periodicIDs {
			if runErr := wa.Registry.RunPeriodic(runCtx, id); runErr != nil {
				t.Fatalf("RunPeriodic(%q) failed: %v", id, runErr)
			}
		}
	}

	// Pass 1: 500 idle tenants + 2 dirty tenants (2 expired OTPs, 2 expired sessions, 2 past-due invites, 2 expired cooldowns).
	pass1 := harness.MeasureBudget(t, providers, migratorConn, []*db.Pool{workerPool}, runAllPeriodic)
	t.Logf("idle-maintenance pass1 (500 idle + 2 dirty): %s", pass1.Summary())

	pass1.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
	pass1.AssertMaxTx(t, harness.SpanWithinTeamRead, 0)
	pass1.AssertMaxWrites(t, 20)
	pass1.AssertZeroIdleWrites(t, "iam_otp_challenges", "iam_sessions", "iam_team_invitations", "notif_cooldowns")
	if pass1.TotalWrites() < int64(dirtyTenantCount*4) {
		t.Fatalf("expected at least %d dirty tuple cleanups in pass1, got %d (%s)", dirtyTenantCount*4, pass1.TotalWrites(), pass1.Summary())
	}

	// Verify all 500 idle tenants' active rows survived untouched (using role_admin_ro for FORCE RLS tables).
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_teams WHERE status = 'ACTIVE'`), idleTenantCount+dirtyTenantCount)
	harness.AssertCount(t, migratorConn.QueryRow(ctx, `SELECT count(*) FROM iam_sessions`), idleTenantCount)
	harness.AssertCount(t, migratorConn.QueryRow(ctx, `SELECT count(*) FROM iam_otp_challenges`), 0)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_team_invitations WHERE status = 'PENDING'`), idleTenantCount)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_team_invitations WHERE status = 'EXPIRED'`), dirtyTenantCount)
	harness.AssertCount(t, migratorConn.QueryRow(ctx, `SELECT count(*) FROM notif_cooldowns`), idleTenantCount)

	// Pass 2: all 502 tenants are now idle; periodic maintenance MUST write zero tuples and open zero tenant RLS transactions.
	pass2 := harness.MeasureBudget(t, providers, migratorConn, []*db.Pool{workerPool}, runAllPeriodic)
	t.Logf("idle-maintenance pass2 (502 idle + 0 dirty): %s", pass2.Summary())

	pass2.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
	pass2.AssertMaxTx(t, harness.SpanWithinTeamRead, 0)
	pass2.AssertMaxWrites(t, 0)
	pass2.AssertZeroIdleWrites(t)
}

func TestOSSHotPathQueryAndWriteBudgets(t *testing.T) {
	stack := harness.Start(t)
	providers := telemetrytest.NewProviders(t)

	appPool := harness.OpenInstrumentedPool(t, stack.DB, dbtest.RoleAppTenant, 8, providers)
	adminRO := harness.OpenInstrumentedPool(t, stack.DB, dbtest.RoleAdminRO, 4, providers)
	adminRW := harness.OpenInstrumentedPool(t, stack.DB, dbtest.RoleAdminRW, 4, providers)
	migratorConn := stack.DB.OpenMigrator(t)

	redisClient, err := redis.Open(stack.API.Redis)
	if err != nil {
		t.Fatalf("redis.Open: %v", err)
	}
	t.Cleanup(func() { _ = redisClient.Close() })
	enq, err := jobs.NewEnqueuer(appPool)
	if err != nil {
		t.Fatalf("jobs.NewEnqueuer: %v", err)
	}

	cfg := stack.API
	cfg.Env = "test"
	cfg.Edge.AllowLocalPlainHTTP = true
	cfg.IAM.CredentialEnvironment = "live"

	asm, err := bootstrap.Assemble(cfg, bootstrap.InfraDeps{
		Pool:           appPool,
		AdminROPool:    adminRO,
		AdminRWPool:    adminRW,
		Redis:          redisClient,
		Enqueuer:       enq,
		Flags:          flags.NewStore(nil),
		Env:            cfg.Env,
		I18N:           &cfg.I18N,
		IAM:            &cfg.IAM,
		Notifications:  &cfg.Notifications,
		MeterProvider:  providers.MeterProvider,
		TracerProvider: providers.TracerProvider,
	})
	if err != nil {
		t.Fatalf("bootstrap.Assemble: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })

	servers := bootstrap.NewHTTPServers(cfg, asm, nil)
	pubSrv := httptest.NewTestServer(t, servers.Public.Handler)
	pubSrv.Start()

	seed := seedHotPathFixture(t, stack.DB.Superuser)
	resolver := asm.IAM.CredentialResolver()
	pools := []*db.Pool{appPool, adminRO, adminRW}

	teamScopedCredCases := []struct {
		name       string
		label      string
		req        iampub.CredentialRequest
		touchTable string
		wantActor  uuid.UUID
	}{
		{
			name:  "ResolveCredential_Session_WithTeam",
			label: "session",
			req: iampub.CredentialRequest{
				Token:        seed.sessionToken,
				Kind:         authctx.CredentialSession,
				TeamID:       seed.teamID,
				TeamSupplied: true,
			},
			touchTable: "iam_sessions",
			wantActor:  seed.userID,
		},
		{
			name:  "ResolveCredential_PAT_WithTeam",
			label: "pat",
			req: iampub.CredentialRequest{
				Token:        seed.patToken,
				Kind:         authctx.CredentialPAT,
				TeamID:       seed.teamID,
				TeamSupplied: true,
			},
			touchTable: "iam_personal_access_tokens",
			wantActor:  seed.userID,
		},
		{
			name:  "ResolveCredential_TeamAPIKey_WithTeam",
			label: "team_api_key",
			req: iampub.CredentialRequest{
				Token:        seed.teamKeyToken,
				Kind:         authctx.CredentialTeamAPIKey,
				TeamID:       seed.teamID,
				TeamSupplied: true,
			},
			touchTable: "iam_team_api_keys",
		},
	}

	for _, tc := range teamScopedCredCases {
		t.Run(tc.name, func(t *testing.T) {
			first := harness.MeasureBudget(t, providers, migratorConn, pools, func(callCtx context.Context) {
				ac, resolveErr := resolver.ResolveCredential(callCtx, tc.req)
				if resolveErr != nil || ac.TeamID != seed.teamID || (tc.wantActor != uuid.Nil() && ac.ActorID != tc.wantActor) {
					t.Fatalf("1st %s resolve = (%+v, %v)", tc.label, ac, resolveErr)
				}
			})
			t.Logf("ResolveCredential(%s, 1st touch): %s", tc.label, first.Summary())
			first.AssertMaxWrites(t, 1)
			first.AssertZeroIdleWrites(t, tc.touchTable)

			second := harness.MeasureBudget(t, providers, migratorConn, pools, func(callCtx context.Context) {
				ac, resolveErr := resolver.ResolveCredential(callCtx, tc.req)
				if resolveErr != nil || ac.TeamID != seed.teamID || (tc.wantActor != uuid.Nil() && ac.ActorID != tc.wantActor) {
					t.Fatalf("2nd %s resolve = (%+v, %v)", tc.label, ac, resolveErr)
				}
			})
			t.Logf("ResolveCredential(%s, 2nd steady-state): %s", tc.label, second.Summary())
			second.AssertMaxWrites(t, 0)
			second.AssertZeroIdleWrites(t)
			second.AssertMaxTx(t, harness.SpanWithinTeamRead, 1)
			second.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
			second.AssertMaxTx(t, harness.SpanWithinGlobalTx, 0)
			second.AssertMaxTotalTx(t, 1)
			second.AssertMaxSQLQueries(t, 2)
		})
	}

	t.Run("ResolveCredential_TeamAPIKey_NoTeamHeader", func(t *testing.T) {
		subCtx := t.Context()
		req := iampub.CredentialRequest{
			Token:        seed.teamKeyToken,
			Kind:         authctx.CredentialTeamAPIKey,
			TeamSupplied: false,
		}
		// Warm connection CacheDescribe once before measuring steady-state SQL budget.
		if _, warmErr := resolver.ResolveCredential(subCtx, req); warmErr != nil {
			t.Fatalf("warm headerless team API key resolve: %v", warmErr)
		}
		snap := harness.MeasureBudget(t, providers, migratorConn, pools, func(callCtx context.Context) {
			ac, resolveErr := resolver.ResolveCredential(callCtx, req)
			if resolveErr != nil || ac.TeamID != seed.teamID {
				t.Fatalf("team API key headerless resolve = (%+v, %v)", ac, resolveErr)
			}
		})
		t.Logf("ResolveCredential(team_api_key, headerless steady-state): %s", snap.Summary())
		snap.AssertMaxWrites(t, 0)
		snap.AssertZeroIdleWrites(t)
		snap.AssertMaxTx(t, harness.SpanWithinGlobalTx, 1)
		snap.AssertMaxTx(t, harness.SpanWithinTeamRead, 1)
		snap.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
		snap.AssertMaxTotalTx(t, 2)
		snap.AssertMaxSQLQueries(t, 6)
	})

	cookieHeader := iampub.SessionCookieName(cfg.IAM.SessionCookieName, true) + "=" + seed.sessionToken
	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.Client(), pubSrv.URL)
	notifClient := notificationsv1connect.NewNotificationServiceClient(pubSrv.Client(), pubSrv.URL)

	t.Run("GetCurrentTeam", func(t *testing.T) {
		warmReq := harness.TeamRequest(seed.teamIDStr, &iamv1.GetCurrentTeamRequest{})
		warmReq.Header().Set("Cookie", cookieHeader)
		warmResp, warmErr := teamClient.GetCurrentTeam(t.Context(), warmReq)
		harness.Must(t, warmResp, warmErr)

		snap := harness.MeasureBudget(t, providers, migratorConn, pools, func(callCtx context.Context) {
			req := harness.TeamRequest(seed.teamIDStr, &iamv1.GetCurrentTeamRequest{})
			req.Header().Set("Cookie", cookieHeader)
			resp, rpcErr := teamClient.GetCurrentTeam(callCtx, req)
			got := harness.Must(t, resp, rpcErr)
			if got.GetTeam().GetId() != seed.teamIDStr {
				t.Fatalf("GetCurrentTeam team_id = %q, want %q", got.GetTeam().GetId(), seed.teamIDStr)
			}
		})
		t.Logf("GetCurrentTeam: %s", snap.Summary())
		snap.AssertMaxWrites(t, 0)
		snap.AssertZeroIdleWrites(t)
		snap.AssertMaxTx(t, harness.SpanWithinTeamRead, 2)
		snap.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
		snap.AssertMaxTx(t, harness.SpanWithinGlobalTx, 0)
		snap.AssertMaxTotalTx(t, 2)
		snap.AssertMaxSQLQueries(t, 5)
	})

	t.Run("GetUnreadCount", func(t *testing.T) {
		warmReq := connect.NewRequest(&notificationsv1.GetUnreadCountRequest{})
		warmReq.Header().Set("Cookie", cookieHeader)
		warmResp, warmErr := notifClient.GetUnreadCount(t.Context(), warmReq)
		harness.Must(t, warmResp, warmErr)

		snap := harness.MeasureBudget(t, providers, migratorConn, pools, func(callCtx context.Context) {
			req := connect.NewRequest(&notificationsv1.GetUnreadCountRequest{})
			req.Header().Set("Cookie", cookieHeader)
			resp, rpcErr := notifClient.GetUnreadCount(callCtx, req)
			got := harness.Must(t, resp, rpcErr)
			if got.GetUnreadCount() != 10 {
				t.Fatalf("GetUnreadCount = %d, want 10", got.GetUnreadCount())
			}
		})
		t.Logf("GetUnreadCount: %s", snap.Summary())
		snap.AssertMaxWrites(t, 0)
		snap.AssertZeroIdleWrites(t)
		snap.AssertMaxTx(t, harness.SpanWithinActorRead, 1)
		snap.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
		snap.AssertMaxTx(t, harness.SpanWithinGlobalTx, 0)
		snap.AssertMaxTotalTx(t, 1)
		snap.AssertMaxSQLQueries(t, 3)
	})

	t.Run("ListInboxItems", func(t *testing.T) {
		warmReq := connect.NewRequest(&notificationsv1.ListInboxItemsRequest{Limit: 20})
		warmReq.Header().Set("Cookie", cookieHeader)
		warmResp, warmErr := notifClient.ListInboxItems(t.Context(), warmReq)
		harness.Must(t, warmResp, warmErr)

		snap := harness.MeasureBudget(t, providers, migratorConn, pools, func(callCtx context.Context) {
			req := connect.NewRequest(&notificationsv1.ListInboxItemsRequest{Limit: 20})
			req.Header().Set("Cookie", cookieHeader)
			resp, rpcErr := notifClient.ListInboxItems(callCtx, req)
			got := harness.Must(t, resp, rpcErr)
			if len(got.GetItems()) != 15 {
				t.Fatalf("ListInboxItems count = %d, want 15", len(got.GetItems()))
			}
		})
		t.Logf("ListInboxItems: %s", snap.Summary())
		snap.AssertMaxWrites(t, 0)
		snap.AssertZeroIdleWrites(t)
		snap.AssertMaxTx(t, harness.SpanWithinActorRead, 1)
		snap.AssertMaxTx(t, harness.SpanWithinTeamTx, 0)
		snap.AssertMaxTx(t, harness.SpanWithinGlobalTx, 0)
		snap.AssertMaxTotalTx(t, 1)
		snap.AssertMaxSQLQueries(t, 3)
	})
}

func seedIdleAndDirtyTenants(t *testing.T, superDSN string, idleCount, dirtyCount int) {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, superDSN)
	if err != nil {
		t.Fatalf("connect superuser for idle-tenant seed: %v", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()

	now := time.Now().UTC().Truncate(time.Microsecond)
	total := idleCount + dirtyCount
	users := make([]uuid.UUID, total)
	teams := make([]uuid.UUID, total)
	userRows := make([][]any, total)
	teamRows := make([][]any, total)
	memberRows := make([][]any, total)
	sessionRows := make([][]any, 0, total)
	inviteRows := make([][]any, 0, total)
	otpRows := make([][]any, 0, dirtyCount)
	cooldownRows := make([][]any, 0, total)

	for i := range total {
		uid := uuid.NewV7()
		tid := uuid.NewV7()
		users[i] = uid
		teams[i] = tid
		email := fmt.Sprintf("tenant-%04d@example.test", i)
		userRows[i] = []any{uid, email, email, fmt.Sprintf("Owner %d", i), "ACTIVE", "en-US", now, now}
		teamRows[i] = []any{tid, fmt.Sprintf("tenant-slug-%04d", i), fmt.Sprintf("Tenant %d", i), "ACTIVE", (*time.Time)(nil), uid, now, now}
		memberRows[i] = []any{tid, uid, "OWNER", now}

		if i < idleCount {
			sessionRows = append(sessionRows, []any{
				uuid.NewV7(), uid, deterministicDigest("idle-sess", i), "idle-agent", "127.0.0.0", "AAL1",
				now, now, now.Add(24 * time.Hour), (*time.Time)(nil),
			})
			inviteRows = append(inviteRows, []any{
				uuid.NewV7(), tid, fmt.Sprintf("idle-inv-%04d@example.test", i), "MEMBER",
				deterministicDigest("idle-inv", i), uid, "PENDING", now.Add(48 * time.Hour), now,
			})
			cooldownRows = append(cooldownRows, []any{fmt.Sprintf("idle:cd:%04d", i), now.Add(24 * time.Hour)})
			continue
		}

		// Dirty tenant: expired OTP, expired session, past-due invitation, and expired cooldown.
		otpRows = append(otpRows, []any{
			uuid.NewV7(), email, "LOGIN", deterministicDigest("dirty-otp", i), 0, 5,
			now.Add(-2 * time.Hour), (*time.Time)(nil), "127.0.0.0", "en-US", now.Add(-3 * time.Hour),
		})
		sessionRows = append(sessionRows, []any{
			uuid.NewV7(), uid, deterministicDigest("dirty-sess", i), "dirty-agent", "127.0.0.0", "AAL1",
			now.Add(-48 * time.Hour), now.Add(-48 * time.Hour), now.Add(-2 * time.Hour), (*time.Time)(nil),
		})
		inviteRows = append(inviteRows, []any{
			uuid.NewV7(), tid, fmt.Sprintf("dirty-inv-%04d@example.test", i), "MEMBER",
			deterministicDigest("dirty-inv", i), uid, "PENDING", now.Add(-2 * time.Hour), now.Add(-24 * time.Hour),
		})
		cooldownRows = append(cooldownRows, []any{fmt.Sprintf("dirty:cd:%04d", i), now.Add(-2 * time.Hour)})
	}

	copyTable(t, conn, "iam_users", []string{"id", "email", "email_normalized", "display_name", "status", "locale", "created_at", "updated_at"}, userRows)
	copyTable(t, conn, "iam_teams", []string{"id", "slug", "display_name", "status", "delete_after", "created_by", "created_at", "updated_at"}, teamRows)
	copyTable(t, conn, "iam_team_members", []string{"team_id", "user_id", "role", "joined_at"}, memberRows)
	copyTable(t, conn, "iam_sessions", []string{"id", "user_id", "token_sha256", "user_agent_summary", "ip_masked", "aal", "created_at", "last_seen_at", "expires_at", "revoked_at"}, sessionRows)
	copyTable(t, conn, "iam_team_invitations", []string{"id", "team_id", "email_normalized", "role", "token_sha256", "invited_by_user_id", "status", "expires_at", "created_at"}, inviteRows)
	copyTable(t, conn, "iam_otp_challenges", []string{"id", "email_normalized", "purpose", "code_hmac", "attempts", "max_attempts", "expires_at", "consumed_at", "requester_ip_masked", "locale", "created_at"}, otpRows)
	copyTable(t, conn, "notif_cooldowns", []string{"cooldown_key", "expires_at"}, cooldownRows)

	if _, err := conn.Exec(ctx, "ANALYZE"); err != nil {
		t.Fatalf("ANALYZE idle-tenant seed: %v", err)
	}
}

func seedHotPathFixture(t *testing.T, superDSN string) hotPathSeed {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, superDSN)
	if err != nil {
		t.Fatalf("connect superuser for hot-path seed: %v", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()

	now := time.Now().UTC().Truncate(time.Microsecond)
	userID := uuid.NewV7()
	teamID := uuid.NewV7()
	teamIDStr := iampub.TeamIDFromUUID(teamID).String()

	sessionToken, err := crypto.RandomBase62(iampub.SessionTokenLength)
	if err != nil {
		t.Fatalf("generate session token: %v", err)
	}
	sessionDigest := crypto.SHA256Sum(sessionToken)

	patToken, patPrefix, patDigest, err := crypto.GenerateStructuredToken("mc_pat_live", 0)
	if err != nil {
		t.Fatalf("generate PAT token: %v", err)
	}
	teamKeyToken, keyPrefix, keyDigest, err := crypto.GenerateStructuredToken("mc_tk_live", 0)
	if err != nil {
		t.Fatalf("generate team API key: %v", err)
	}

	if _, err := conn.Exec(
		ctx,
		`INSERT INTO iam_users (id, email, email_normalized, display_name, status, locale, created_at, updated_at)
		 VALUES ($1, 'hotpath@example.test', 'hotpath@example.test', 'Hot Path User', 'ACTIVE', 'en-US', $2, $2)`,
		userID, now,
	); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := conn.Exec(
		ctx,
		`INSERT INTO iam_teams (id, slug, display_name, status, created_by, created_at, updated_at)
		 VALUES ($1, 'hotpath-team', 'Hot Path Team', 'ACTIVE', $2, $3, $3)`,
		teamID, userID, now,
	); err != nil {
		t.Fatalf("insert team: %v", err)
	}
	if _, err := conn.Exec(
		ctx,
		`INSERT INTO iam_team_members (team_id, user_id, role, joined_at) VALUES ($1, $2, 'OWNER', $3)`,
		teamID, userID, now,
	); err != nil {
		t.Fatalf("insert team member: %v", err)
	}
	staleSeen := now.Add(-5 * time.Minute)
	if _, err := conn.Exec(
		ctx,
		`INSERT INTO iam_sessions (id, user_id, token_sha256, user_agent_summary, ip_masked, aal, created_at, last_seen_at, expires_at)
		 VALUES ($1, $2, $3, 'hotpath', '127.0.0.0', 'AAL1', $4, $4, $5)`,
		uuid.NewV7(), userID, sessionDigest[:], staleSeen, now.Add(24*time.Hour),
	); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	if _, err := conn.Exec(
		ctx,
		`INSERT INTO iam_personal_access_tokens (id, user_id, name, token_prefix, token_sha256, scopes, environment, expires_at, created_at)
		 VALUES ($1, $2, 'hotpath-pat', $3, $4, $5, 'live', $6, $7)`,
		uuid.NewV7(), userID, patPrefix, patDigest[:], []string{string(iampub.PermTeamRead)}, now.Add(24*time.Hour), now,
	); err != nil {
		t.Fatalf("insert PAT: %v", err)
	}
	if _, err := conn.Exec(
		ctx,
		`INSERT INTO iam_team_api_keys (id, team_id, name, key_prefix, token_sha256, scopes, environment, created_by_user_id, created_at)
		 VALUES ($1, $2, 'hotpath-key', $3, $4, $5, 'live', $6, $7)`,
		uuid.NewV7(), teamID, keyPrefix, keyDigest[:], []string{string(iampub.PermTeamRead)}, userID, now,
	); err != nil {
		t.Fatalf("insert team API key: %v", err)
	}

	inboxRows := make([][]any, 15)
	for i := range 15 {
		created := now.Add(-time.Duration(i+1) * time.Minute)
		var readAt *time.Time
		if i >= 10 {
			r := created.Add(time.Second)
			readAt = &r
		}
		inboxRows[i] = []any{
			created, uuid.NewV7(), userID, &teamID, "TEAM", "INFO", "en-US",
			fmt.Sprintf("Hotpath Inbox %d", i), "Hotpath body", "/team", readAt, (*string)(nil),
		}
	}
	copyTable(
		t, conn, "notif_inbox_items",
		[]string{"created_at", "id", "recipient_user_id", "scope_team_id", "category", "severity", "locale", "title", "body", "action_path", "read_at", "dedup_key"},
		inboxRows,
	)
	if _, err := conn.Exec(ctx, "ANALYZE"); err != nil {
		t.Fatalf("ANALYZE hot-path fixture: %v", err)
	}

	return hotPathSeed{
		userID:       userID,
		teamID:       teamID,
		teamIDStr:    teamIDStr,
		sessionToken: sessionToken,
		patToken:     patToken,
		teamKeyToken: teamKeyToken,
	}
}

func copyTable(t *testing.T, conn *pgx.Conn, table string, cols []string, rows [][]any) {
	t.Helper()
	if len(rows) == 0 {
		return
	}
	if _, err := conn.CopyFrom(t.Context(), pgx.Identifier{table}, slices.Clone(cols), pgx.CopyFromRows(rows)); err != nil {
		t.Fatalf("copy %s: %v", table, err)
	}
}
