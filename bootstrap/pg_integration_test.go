package bootstrap_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/bootstrap/iamtest"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/admin/v1"
	iamauthzv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/authz/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/iam/authz/v1/iamauthzv1connect"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/iam/v1/iamv1connect"
	notifadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1"
	notifadminv1connect "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1/notificationsadminv1connect"
	notifv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type allowAllRateLimiter struct{}

type bootstrappedTeam struct {
	User          iampub.User
	Team          iampub.Team
	SessionCookie string
}

func (allowAllRateLimiter) Allow(_ context.Context, _ string, limit int64, _ time.Duration) (redis.RateLimitResult, error) {
	return redis.RateLimitResult{Allowed: true, Remaining: limit}, nil
}

func TestPostgres18ForceRLSOSSCoreAndOTelIntegration(t *testing.T) {
	ctx := t.Context()

	// Install the tracer provider before wiring the pools, RPC handlers, and workers.
	memExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(telemetry.NewAllowlistExporter(memExporter)),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(ctx))
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	stack := iamtest.StartEmpty(t)
	mainMig := stack.Migrator

	cfg := stack.API
	cfg.Env = "test"
	cfg.Edge.AllowLocalPlainHTTP = true
	cfg.InternalRPC.SharedSecret = config.NewSecret(bootstrap.DevInternalRPCSharedSecret)
	cfg.IAM.OTPPepper = config.NewSecret("dev-otp-pepper-16chars-minimum")
	cfg.Notifications.FrontendBaseURL = "http://localhost:3000"
	cfg.Notifications.SuppressionPepper = config.NewSecret("dev-suppression-pepper-32-chars!!")
	cfg.Notifications.UnsubscribeSecret = config.NewSecret("dev-unsubscribe-secret-32-chars!!")
	cfg.Notifications.JobPayloadEncryptionKey = config.NewSecret("dev-job-payload-encryption-key-32!!")

	if err := cfg.Validate(); err != nil {
		t.Fatalf("APIConfig.Validate failed: %v", err)
	}

	// Exercise concurrent RunMigrations against a fresh PG18 database to verify Goose session
	// advisory locking (SetMaxOpenConns(1) + lock.NewPostgresSessionLocker()) and River schema
	// migration advisory locking serialize cleanly without race errors.
	const concurrentMigrators = 6
	migErrs := make(chan error, concurrentMigrators)
	var migWG sync.WaitGroup
	for range concurrentMigrators {
		migWG.Go(func() {
			migErrs <- bootstrap.RunMigrations(ctx, mainMig)
		})
	}
	migWG.Wait()
	close(migErrs)
	for migErr := range migErrs {
		if migErr != nil {
			t.Fatalf("concurrent RunMigrations (primary OLTP + river) failed: %v", migErr)
		}
	}
	assertPureOSSDatabaseHasZeroCloudTables(t, mainMig.DSN)

	pools := stack.DB.OpenRolePools(t)
	pool := pools.App
	adminROPool := pools.AdminRO
	adminRWPool := pools.AdminRW
	workerPool := pools.Worker

	assertZeroSuperuserAndBypassRLS(t, adminROPool)

	enqueuer, err := jobs.NewEnqueuer(pool)
	if err != nil {
		t.Fatalf("NewEnqueuer(pool): %v", err)
	}

	var mu sync.Mutex
	var deliveredEvents []events.StoredEvent
	asm, err := bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{
		Pool:         pool,
		AdminROPool:  adminROPool,
		AdminRWPool:  adminRWPool,
		WorkerPool:   workerPool,
		SystemReader: workerPool,
		Limiter:      allowAllRateLimiter{},
		Enqueuer:     enqueuer,
	}, bootstrap.Extension{
		RegisterEventSubscribers: func(reg *events.SubscriberRegistry) {
			reg.Register(events.Subscriber{
				Name:       "test.oss_audit_capture",
				EventTypes: []string{iampub.EventTeamAuditRecordedV1},
				HandleTx: func(_ context.Context, _ db.Tx, evt events.StoredEvent) error {
					mu.Lock()
					deliveredEvents = append(deliveredEvents, evt)
					mu.Unlock()
					return nil
				},
			})
		},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}

	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		asm.PublicRouter,
		cfg.Edge,
		bootstrap.NewPublicAuthenticator(cfg, asm.IAM.CredentialResolver()),
		nil,
	))
	pubSrv.Start()

	adminEdge := httpkit.DefaultEdgeConfig()
	adminEdge.AllowLocalPlainHTTP = true
	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		asm.AdminRouter,
		adminEdge,
		bootstrap.NewAdminAuthenticator(cfg, asm.IAM.StaffSessionResolver()),
		nil,
	))
	adminSrv.Start()

	pubIAMClient := iamtest.NewPublicClients(pubSrv.Client(), pubSrv.URL)
	adminIAMClient := iamtest.NewStaffClients(adminSrv.Client(), adminSrv.URL)

	// Provision Team A & Team B end-to-end over real HTTP + EdgeMiddleware + ConnectRPC CreateTeam!
	teamARes := provisionTeamViaConnectRPC(t, pool, pubSrv.URL, pubIAMClient, "alice@alpha.example.com", "Alice Alpha", "team-alpha", "Alpha Team")

	// Duplicate slug must return Connect CodeAlreadyExists + structured ErrorDetail iam.team_slug_taken!
	dupUser := insertTestUser(t, pool, "other@alpha.example.com", "Other User")
	dupCookie := iamtest.IssueCustomerSessionCookie(t, pool, dupUser.ID, iampub.LocalSessionCookieName)
	dupReq := customerRequest(dupCookie, pubSrv.URL, "", &iamv1.CreateTeamRequest{
		Slug:        "team-alpha",
		DisplayName: "Duplicate Team",
	})
	_, dupErr := pubIAMClient.CreateTeam(ctx, dupReq)
	if connect.CodeOf(dupErr) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate slug code = %v, want %v (err=%v)", connect.CodeOf(dupErr), connect.CodeAlreadyExists, dupErr)
	}
	if ed, ok := rpckit.ExtractErrorDetail(dupErr); !ok || ed.GetCode() != iampub.CodeTeamSlugTaken {
		t.Fatalf("expected ErrorDetail %q on duplicate slug, got %+v (ok=%v)", iampub.CodeTeamSlugTaken, ed, ok)
	}

	teamBRes := provisionTeamViaConnectRPC(t, pool, pubSrv.URL, pubIAMClient, "bob@bravo.example.com", "Bob Bravo", "team-bravo", "Bravo Team")

	assertWorkerNoInheritAndWithinSystemRead(t, cfg.IAM, pool, workerPool)

	// CreateTeam publishes iam.team.created.v1, which has 0 OSS subscribers: sys_domain_events records 2 rows while river_job receives 0 jobs.
	var zeroSubJobs int
	if err := pool.RawPool().QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind LIKE 'kernel.domain_event%'`).Scan(&zeroSubJobs); err != nil {
		t.Fatalf("query river_job after 0-subscriber CreateTeam: %v", err)
	}
	if zeroSubJobs != 0 {
		t.Fatalf("expected 0 River domain event jobs for 0-subscriber CreateTeam, got %d", zeroSubJobs)
	}

	// Emit real iam.team.audit.v1 domain events for both teams via IAM writes and drain direct DeliverEventJobArgs on workerPool (role_worker).
	keyReqA := customerRequest(teamARes.SessionCookie, pubSrv.URL, teamARes.Team.ID.String(), &iamv1.CreateTeamAPIKeyRequest{
		Name: "alpha-audit-seed", Scopes: []string{string(iampub.PermTeamRead)}, Environment: iampub.EnvLive,
	})
	keyRespA, keyErr := pubIAMClient.CreateTeamAPIKey(ctx, keyReqA)
	if keyErr != nil {
		t.Fatalf("CreateTeamAPIKey(Team A) failed: %v", keyErr)
	}
	auditTraceIDA := strings.TrimSpace(keyRespA.Header().Get("X-Trace-Id"))
	keyReqB := customerRequest(teamBRes.SessionCookie, pubSrv.URL, teamBRes.Team.ID.String(), &iamv1.CreateTeamAPIKeyRequest{
		Name: "bravo-audit-seed", Scopes: []string{string(iampub.PermTeamRead)}, Environment: iampub.EnvLive,
	})
	keyRespB, keyErr := pubIAMClient.CreateTeamAPIKey(ctx, keyReqB)
	if keyErr != nil {
		t.Fatalf("CreateTeamAPIKey(Team B) failed: %v", keyErr)
	}
	auditTraceIDB := strings.TrimSpace(keyRespB.Header().Get("X-Trace-Id"))

	assertRiverDomainEventsDrainCleanly(t, workerPool, asm.Workers)

	mu.Lock()
	gotDelivered := len(deliveredEvents)
	mu.Unlock()
	if gotDelivered < 2 {
		t.Fatalf("expected >=2 delivered iam.team.audit.v1 events from CreateTeamAPIKey, got %d", gotDelivered)
	}

	// Verify domain-agnostic global RLS isolation on sys_domain_events (0 bare rows; arbitrary non-IAM PublishGlobalTx allowed only in WithinGlobalTx).
	assertSysDomainEventsGlobalRLSAndZeroLeakage(t, pool, asm.Publisher, teamARes.Team.ID.UUID())

	assertForceRLSCrossTeamIsolation(t, pubSrv.URL, pubIAMClient, pool, teamARes, teamBRes)

	assertAdminROCrossTeamReadAndWriteDenial(t, adminIAMClient, adminROPool, adminRWPool)

	assertStaffOpsLifelineAndInternalAccess(
		t, cfg, asm, pool, adminRWPool, pubSrv, adminSrv,
		pubIAMClient, adminIAMClient,
		teamARes, teamBRes, keyRespA.Msg.GetRawKey(), keyRespB.Msg.GetRawKey(),
	)

	assertEndToEndOTelSpansAndRiverLinks(t, adminROPool, memExporter, auditTraceIDA, auditTraceIDB)

	// Reapply migrations against existing data to confirm full idempotency.
	if err := bootstrap.RunMigrations(ctx, mainMig); err != nil {
		t.Fatalf("second RunMigrations failed (not idempotent): %v", err)
	}
}

func customerRequest[T any](sessionCookie, origin, teamID string, msg *T) *connect.Request[T] {
	req := iamtest.TeamRequest(teamID, msg)
	req.Header().Set("Cookie", sessionCookie)
	req.Header().Set("Origin", origin)
	return req
}

func insertTestUser(t *testing.T, pool *db.Pool, email, displayName string) iampub.User {
	t.Helper()
	ctx := t.Context()
	uid := iampub.NewUserID()
	now := time.Now().UTC().Truncate(time.Microsecond)
	normalized := strings.ToLower(strings.TrimSpace(email))
	if _, err := pool.RawPool().Exec(
		ctx,
		`INSERT INTO iam_users (id, email, email_normalized, display_name, status, locale, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, 'ACTIVE', 'en-US', $5, $5)`,
		uid.UUID(), email, normalized, displayName, now,
	); err != nil {
		t.Fatalf("insert test iam_users(%s): %v", email, err)
	}
	return iampub.User{
		ID:              uid,
		Email:           email,
		EmailNormalized: normalized,
		DisplayName:     displayName,
		Status:          iampub.UserActive,
		Locale:          "en-US",
		CreatedAt:       now,
	}
}

func provisionTeamViaConnectRPC(
	t *testing.T,
	pool *db.Pool,
	pubURL string,
	client iamtest.PublicClients,
	email, userDisplayName, teamSlug, teamDisplayName string,
) bootstrappedTeam {
	t.Helper()

	user := insertTestUser(t, pool, email, userDisplayName)
	sessionCookie := iamtest.IssueCustomerSessionCookie(t, pool, user.ID, iampub.LocalSessionCookieName)
	req := customerRequest(sessionCookie, pubURL, "", &iamv1.CreateTeamRequest{
		Slug:        teamSlug,
		DisplayName: teamDisplayName,
	})
	resp, err := client.CreateTeam(t.Context(), req)
	if err != nil {
		t.Fatalf("ConnectRPC CreateTeam(%s) failed: %v", teamSlug, err)
	}

	teamMsg := resp.Msg.GetMembership().GetTeam()
	teamID, err := iampub.ParseTeamID(teamMsg.GetId())
	if err != nil {
		t.Fatalf("ParseTeamID(%q): %v", teamMsg.GetId(), err)
	}

	return bootstrappedTeam{
		User:          user,
		SessionCookie: sessionCookie,
		Team: iampub.Team{
			ID:          teamID,
			Slug:        teamMsg.GetSlug(),
			DisplayName: teamMsg.GetDisplayName(),
			CreatedBy:   user.ID,
			CreatedAt:   teamMsg.GetCreatedAt().AsTime(),
		},
	}
}

func assertWorkerNoInheritAndWithinSystemRead(t *testing.T, iamCfg iam.Config, tenantPool, workerPool *db.Pool) {
	t.Helper()
	ctx := t.Context()

	// Verify role_worker has WITH INHERIT FALSE on role_system_ro in pg_auth_members.
	var inheritOpt bool
	if err := workerPool.RawPool().QueryRow(ctx, `
		SELECT m.inherit_option
		  FROM pg_auth_members m
		  JOIN pg_roles r ON r.oid = m.roleid
		  JOIN pg_roles member ON member.oid = m.member
		 WHERE r.rolname = 'role_system_ro'
		   AND member.rolname = 'role_worker'
	`).Scan(&inheritOpt); err != nil {
		t.Fatalf("query role_worker membership in role_system_ro: %v", err)
	}
	if inheritOpt {
		t.Fatal("role_worker MUST inherit role_system_ro WITH INHERIT FALSE")
	}

	// Bare query as role_worker without SET LOCAL ROLE role_system_ro must see 0 tenant rows under FORCE RLS.
	var bareCount int
	if err := workerPool.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_teams`).Scan(&bareCount); err != nil {
		t.Fatalf("bare role_worker count on iam_teams: %v", err)
	}
	if bareCount != 0 {
		t.Fatalf("expected 0 bare rows on iam_teams for role_worker (WITH INHERIT FALSE), got %d", bareCount)
	}

	// role_app_tenant must NOT be permitted to escalate via WithinSystemRead.
	if err := tenantPool.WithinSystemRead(ctx, func(context.Context, db.GlobalReader) error { return nil }); err == nil {
		t.Fatal("role_app_tenant must be denied SET LOCAL ROLE role_system_ro in WithinSystemRead")
	}

	// role_worker WithinSystemRead activates role_system_ro and reads across both teams cleanly.
	var teams []iampub.Team
	if err := workerPool.WithinSystemRead(ctx, func(txCtx context.Context, r db.GlobalReader) error {
		mod := iam.New(iamCfg, iam.Dependencies{AdminReader: r})
		defer func() { _ = mod.Close() }()
		var searchErr error
		teams, searchErr = mod.SearchTeamsAdmin(txCtx, "team-", 10)
		return searchErr
	}); err != nil {
		t.Fatalf("role_worker WithinSystemRead failed: %v", err)
	}
	if len(teams) < 2 {
		t.Fatalf("expected >=2 teams visible inside role_worker WithinSystemRead, got %d", len(teams))
	}
}

func assertPureOSSDatabaseHasZeroCloudTables(t *testing.T, migratorDSN config.Secret) {
	t.Helper()
	ctx := t.Context()

	conn, err := pgx.Connect(ctx, migratorDSN.ExposeSecret())
	if err != nil {
		t.Fatalf("connect migrator: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	var cloudTables int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = 'cloud'`).Scan(&cloudTables); err != nil {
		t.Fatalf("query cloud schema tables: %v", err)
	}
	if cloudTables != 0 {
		t.Fatalf("expected 0 tables in cloud schema on pure OSS database, got %d", cloudTables)
	}

	var publicCloudTables int
	if err := conn.QueryRow(
		ctx,
		`SELECT count(*) FROM information_schema.tables
		 WHERE table_schema = 'public'
		   AND (table_name LIKE 'bill\_%' ESCAPE '\'
		     OR table_name LIKE 'audit\_%' ESCAPE '\'
		     OR table_name LIKE 'ops\_%' ESCAPE '\'
		     OR table_name LIKE 'sup\_%' ESCAPE '\'
		     OR table_name IN ('sys_feature_flags', 'sys_flag_segments'))`,
	).Scan(&publicCloudTables); err != nil {
		t.Fatalf("query public cloud-only tables: %v", err)
	}
	if publicCloudTables != 0 {
		t.Fatalf("expected 0 Cloud-only tables in public schema on pure OSS database, got %d", publicCloudTables)
	}
}

func assertZeroSuperuserAndBypassRLS(t *testing.T, pool *db.Pool) {
	t.Helper()
	ctx := t.Context()

	requiredRoles := []string{
		"role_migrator",
		"role_app_tenant",
		"role_admin_ro",
		"role_admin_rw",
		"role_system_ro",
		"role_worker",
	}

	rows, err := pool.RawPool().Query(
		ctx,
		`SELECT rolname, rolsuper, rolbypassrls
		   FROM pg_roles
		  WHERE rolname = ANY($1::text[])
		  ORDER BY rolname`,
		requiredRoles,
	)
	if err != nil {
		t.Fatalf("query pg_roles: %v", err)
	}
	defer rows.Close()

	seen := make(map[string]bool, len(requiredRoles))
	for rows.Next() {
		var name string
		var isSuper, isBypassRLS bool
		if err := rows.Scan(&name, &isSuper, &isBypassRLS); err != nil {
			t.Fatalf("scan pg_roles: %v", err)
		}
		seen[name] = true
		if isSuper {
			t.Errorf("role %q MUST NOT have SUPERUSER", name)
		}
		if isBypassRLS {
			t.Errorf("role %q MUST NOT have BYPASSRLS", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pg_roles: %v", err)
	}

	for _, want := range requiredRoles {
		if !seen[want] {
			t.Errorf("expected runtime role %q to exist in pg_roles", want)
		}
	}
}

func assertForceRLSCrossTeamIsolation(
	t *testing.T,
	pubURL string,
	pubIAMClient iamtest.PublicClients,
	tenantPool *db.Pool,
	teamA bootstrappedTeam,
	teamB bootstrappedTeam,
) {
	t.Helper()
	ctx := t.Context()

	teamAUUID := teamA.Team.ID.UUID()
	teamBUUID := teamB.Team.ID.UUID()

	// Verify WithinTeamRead enforces non-nil TeamID and rejects nested transactions.
	if err := tenantPool.WithinTeamRead(ctx, uuid.Nil(), func(context.Context, db.ReadTx) error { return nil }); !errors.Is(err, db.ErrInvalidTeamID) {
		t.Fatalf("expected ErrInvalidTeamID, got %v", err)
	}
	err := tenantPool.WithinTeamRead(ctx, teamAUUID, func(innerCtx context.Context, _ db.ReadTx) error {
		return tenantPool.WithinTeamRead(innerCtx, teamBUUID, func(context.Context, db.ReadTx) error {
			return nil
		})
	})
	if !errors.Is(err, db.ErrNestedTx) {
		t.Fatalf("expected ErrNestedTx on nested WithinTeamRead, got %v", err)
	}

	// Verify unscoped queries as role_app_tenant return 0 rows (fail-closed FORCE RLS when app.team_id is unset).
	for _, check := range []struct{ table, sql string }{
		{"iam_teams", "SELECT count(*) FROM iam_teams"},
		{"iam_team_members", "SELECT count(*) FROM iam_team_members"},
		{"sys_domain_events", "SELECT count(*) FROM sys_domain_events"},
	} {
		var count int
		if qErr := tenantPool.RawPool().QueryRow(ctx, check.sql).Scan(&count); qErr != nil {
			t.Fatalf("unscoped count on %s failed: %v", check.table, qErr)
		}
		if count != 0 {
			t.Fatalf("expected 0 visible rows on %s without app.team_id set, got %d", check.table, count)
		}
	}

	// Verify Team A RLS scope sees ONLY Team A rows across iam_teams, iam_team_members, sys_domain_events.
	assertSingleTeamVisibleInRLSScope(t, tenantPool, teamAUUID, teamBUUID)
	assertSingleTeamVisibleInRLSScope(t, tenantPool, teamBUUID, teamAUUID)

	// Verify full HTTP + EdgeMiddleware + ConnectRPC + WithinTeamRead isolation for Customer A vs Customer B!
	teamReqA := customerRequest(teamA.SessionCookie, pubURL, teamA.Team.ID.String(), &iamv1.GetCurrentTeamRequest{})
	teamRespA, err := pubIAMClient.GetCurrentTeam(ctx, teamReqA)
	if err != nil || teamRespA.Msg.GetTeam().GetId() != teamA.Team.ID.String() || teamRespA.Msg.GetTeam().GetSlug() != "team-alpha" {
		t.Fatalf("GetCurrentTeam(Team A) unexpected result: %+v, err=%v", teamRespA, err)
	}

	teamReqB := customerRequest(teamB.SessionCookie, pubURL, teamB.Team.ID.String(), &iamv1.GetCurrentTeamRequest{})
	teamRespB, err := pubIAMClient.GetCurrentTeam(ctx, teamReqB)
	if err != nil || teamRespB.Msg.GetTeam().GetId() != teamB.Team.ID.String() || teamRespB.Msg.GetTeam().GetSlug() != "team-bravo" {
		t.Fatalf("GetCurrentTeam(Team B) unexpected result: %+v, err=%v", teamRespB, err)
	}

	// Verify Team A invitation write + cross-team isolation over ConnectRPC.
	invReq := customerRequest(teamA.SessionCookie, pubURL, teamA.Team.ID.String(), &iamv1.CreateTeamInvitationRequest{
		Email: teamB.User.Email,
		Role:  string(iampub.RoleMember),
	})
	invResp, err := pubIAMClient.CreateTeamInvitation(ctx, invReq)
	if err != nil || invResp.Msg.GetInvitation().GetTeamId() != teamA.Team.ID.String() {
		t.Fatalf("ConnectRPC CreateTeamInvitation failed: resp=%+v err=%v", invResp, err)
	}
	listBInv, err := pubIAMClient.ListTeamInvitations(ctx, customerRequest(teamB.SessionCookie, pubURL, teamB.Team.ID.String(), &iamv1.ListTeamInvitationsRequest{}))
	if err != nil || len(listBInv.Msg.GetItems()) != 0 {
		t.Fatalf("Team B unexpectedly saw Team A invitations: resp=%+v err=%v", listBInv, err)
	}
}

func assertSingleTeamVisibleInRLSScope(
	t *testing.T,
	tenantPool *db.Pool,
	activeTeam uuid.UUID,
	otherTeam uuid.UUID,
) {
	t.Helper()
	ctx := t.Context()

	roTx, err := tenantPool.RawPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatalf("begin read-only tx: %v", err)
	}
	defer func() { _ = roTx.Rollback(ctx) }()

	if _, err := roTx.Exec(ctx, "SELECT set_config('app.team_id', $1, true)", activeTeam.String()); err != nil {
		t.Fatalf("set_config app.team_id: %v", err)
	}

	queries := []struct {
		name string
		sql  string
	}{
		{name: "iam_teams", sql: "SELECT id FROM iam_teams"},
		{name: "iam_team_members", sql: "SELECT team_id FROM iam_team_members"},
		{name: "sys_domain_events", sql: "SELECT team_id FROM sys_domain_events"},
	}

	for _, q := range queries {
		rows, qErr := roTx.Query(ctx, q.sql)
		if qErr != nil {
			t.Fatalf("query %s under team %s: %v", q.name, activeTeam, qErr)
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if scanErr := rows.Scan(&id); scanErr != nil {
				rows.Close()
				t.Fatalf("scan %s: %v", q.name, scanErr)
			}
			ids = append(ids, id)
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			t.Fatalf("rows err %s: %v", q.name, rowsErr)
		}
		rows.Close()

		if len(ids) == 0 {
			t.Fatalf("expected >=1 row in %s for active team %s, got 0", q.name, activeTeam)
		}
		for _, gotID := range ids {
			if gotID == otherTeam {
				t.Fatalf("CROSS-TEAM RLS BREACH in %s: active team %s saw row belonging to %s", q.name, activeTeam, otherTeam)
			}
			if gotID != activeTeam {
				t.Fatalf("unexpected team ID %s in %s when active team is %s", gotID, q.name, activeTeam)
			}
		}
	}
}

func assertAdminROCrossTeamReadAndWriteDenial(
	t *testing.T,
	adminIAMClient iamtest.StaffClients,
	adminROPool *db.Pool,
	adminRWPool *db.Pool,
) {
	t.Helper()
	ctx := t.Context()

	staffToken := iamtest.IssueStaffSession(t, adminRWPool, "readonly-pg@memoh.test", "READONLY")

	// AccountService.ListUsers sees both User A and User B via role_admin_ro.
	usersReq := connect.NewRequest(&iamadminv1.ListUsersRequest{Limit: 20, Reason: "verify cross-team admin read"})
	usersReq.Header().Set("Authorization", staffToken)
	usersResp, err := adminIAMClient.ListUsers(ctx, usersReq)
	if err != nil {
		t.Fatalf("AccountService.ListUsers failed: %v", err)
	}
	if len(usersResp.Msg.GetItems()) < 2 {
		t.Fatalf("expected at least 2 users on admin plane, got %+v", usersResp.Msg.GetItems())
	}

	// Attempting INSERT as role_admin_ro MUST fail with SQLSTATE 42501.
	_, insertErr := adminROPool.RawPool().Exec(
		ctx,
		`INSERT INTO iam_users (id, email, display_name) VALUES ($1, 'illegal@example.com', 'Illegal Write')`,
		uuid.NewV7(),
	)
	if insertErr == nil {
		t.Fatal("expected INSERT as role_admin_ro to fail with permission denied")
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](insertErr); !ok || pgErr.Code != "42501" {
		t.Fatalf("expected SQLSTATE 42501 for role_admin_ro INSERT, got %v", insertErr)
	}
}

func assertRiverDomainEventsDrainCleanly(
	t *testing.T,
	workerPool *db.Pool,
	workerReg *jobs.Registry,
) {
	t.Helper()
	ctx := t.Context()

	workerCfg := jobs.DefaultWorkerConfig()
	workerCfg.DrainTimeout = 5 * time.Second
	workerClient, err := jobs.NewWorkerClient(workerPool, workerReg, workerCfg)
	if err != nil {
		t.Fatalf("NewWorkerClient(workerPool): %v", err)
	}
	if err := workerClient.Start(ctx); err != nil {
		t.Fatalf("workerClient.Start: %v", err)
	}
	defer func() { _ = workerClient.Stop(ctx) }()

	deadline := time.Now().Add(15 * time.Second)
	for {
		var fanoutTotal, deliverDone, deliverPending int
		qErr := workerPool.RawPool().QueryRow(
			ctx,
			`SELECT
			   count(*) FILTER (WHERE kind = 'kernel.domain_event_fanout'),
			   count(*) FILTER (WHERE queue = $1 AND kind = $2 AND state = 'completed'),
			   count(*) FILTER (WHERE kind = $2 AND state NOT IN ('completed', 'discarded', 'cancelled'))
			 FROM river_job`,
			bootstrap.DomainEventsQueue,
			(events.DeliverEventJobArgs{}).Kind(),
		).Scan(&fanoutTotal, &deliverDone, &deliverPending)
		if qErr != nil {
			t.Fatalf("query river_job completion: %v", qErr)
		}
		if fanoutTotal != 0 {
			t.Fatalf("expected 0 obsolete kernel.domain_event_fanout jobs, got %d", fanoutTotal)
		}
		if deliverDone >= 2 && deliverPending == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for direct domain event deliver drain (deliverDone=%d, deliverPending=%d)", deliverDone, deliverPending)
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatalf("context canceled waiting for river_job drain: %v", ctx.Err())
		}
	}
}

func assertEndToEndOTelSpansAndRiverLinks(
	t *testing.T,
	adminROPool *db.Pool,
	memExporter *tracetest.InMemoryExporter,
	traceIDA string,
	traceIDB string,
) {
	t.Helper()
	ctx := t.Context()

	// Verify sys_domain_events persisted non-empty W3C traceparent values matching the HTTP/ConnectRPC traces.
	rows, err := adminROPool.RawPool().Query(ctx, `SELECT traceparent FROM sys_domain_events WHERE traceparent <> ''`)
	if err != nil {
		t.Fatalf("query sys_domain_events traceparent: %v", err)
	}
	defer rows.Close()

	var traceParents []string
	for rows.Next() {
		var tpVal string
		if scanErr := rows.Scan(&tpVal); scanErr != nil {
			t.Fatalf("scan traceparent: %v", scanErr)
		}
		traceParents = append(traceParents, tpVal)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate traceparents: %v", err)
	}
	if len(traceParents) < 3 {
		t.Fatalf("expected >=3 sys_domain_events rows with W3C traceparent populated, got %v", traceParents)
	}

	// Verify exported OTel spans include HTTP edge, ConnectRPC, DB WithinTeamTx, and linked River consumer spans.
	spans := memExporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected non-empty exported OpenTelemetry spans")
	}

	var (
		edgeSpanCnt     int
		dupConnectSpan  bool
		hasTeamTxSpan   bool
		linkedTraceIDs  = make(map[string]bool)
		consumerSpanCnt int
		fanoutSpanCnt   int
	)

	wantCreateTeamSpan := "POST " + iamv1connect.TeamServiceCreateTeamProcedure
	for _, sp := range spans {
		for _, attr := range sp.Attributes {
			if string(attr.Key) == "db.query.text" || string(attr.Key) == "db.statement" {
				t.Fatalf("privacy violation: exported span %q leaked raw SQL attribute %q", sp.Name, attr.Key)
			}
		}

		switch {
		case sp.Name == wantCreateTeamSpan:
			if sp.SpanKind == trace.SpanKindServer {
				edgeSpanCnt++
			}
		case !strings.HasPrefix(sp.Name, "POST ") && strings.Contains(sp.Name, ".TeamService/"):
			if sp.SpanKind == trace.SpanKindServer {
				dupConnectSpan = true
			}
		case sp.Name == "db.WithinTeamTx":
			hasTeamTxSpan = true
		case sp.Name == "river.work/kernel.domain_event_fanout":
			fanoutSpanCnt++
		case sp.Name == "river.work/kernel.domain_event_deliver":
			consumerSpanCnt++
			if sp.SpanKind != trace.SpanKindConsumer {
				t.Errorf("expected SpanKindConsumer on %s, got %v", sp.Name, sp.SpanKind)
			}
			for _, lnk := range sp.Links {
				if lnk.SpanContext.IsValid() {
					linkedTraceIDs[lnk.SpanContext.TraceID().String()] = true
				}
			}
		}
	}

	if edgeSpanCnt < 2 {
		t.Errorf("expected >=2 otelhttp server spans %q, got %d", wantCreateTeamSpan, edgeSpanCnt)
	}
	if dupConnectSpan {
		t.Error("expected 0 duplicate otelconnect SpanKindServer spans on :18080")
	}
	if !hasTeamTxSpan {
		t.Error("expected kernel/db span 'db.WithinTeamTx'")
	}
	if fanoutSpanCnt != 0 {
		t.Errorf("expected 0 obsolete River consumer spans 'river.work/kernel.domain_event_fanout', got %d", fanoutSpanCnt)
	}
	if consumerSpanCnt < 2 {
		t.Errorf("expected >=2 River consumer spans 'river.work/kernel.domain_event_deliver', got %d", consumerSpanCnt)
	}
	if !linkedTraceIDs[traceIDA] || !linkedTraceIDs[traceIDB] {
		t.Errorf("expected River consumer spans to link back to CreateTeamAPIKey traces %q and %q, got linked traces %v", traceIDA, traceIDB, linkedTraceIDs)
	}
}

func assertSysDomainEventsGlobalRLSAndZeroLeakage(
	t *testing.T,
	pool *db.Pool,
	publisher events.Publisher,
	teamA uuid.UUID,
) {
	t.Helper()
	ctx := t.Context()

	globalPub, ok := publisher.(events.GlobalPublisher)
	if !ok {
		t.Fatalf("expected asm.Publisher to implement events.GlobalPublisher, got %T", publisher)
	}

	// 1. Bare role_app_tenant connection outside WithinTeam*/WithinGlobalTx must see 0 rows.
	var bareBefore int
	if err := pool.RawPool().QueryRow(ctx, `SELECT count(*) FROM sys_domain_events`).Scan(&bareBefore); err != nil {
		t.Fatalf("bare sys_domain_events query: %v", err)
	}
	if bareBefore != 0 {
		t.Fatalf("bare role_app_tenant saw %d sys_domain_events rows, want 0", bareBefore)
	}

	// 2. Arbitrary non-IAM domain global event succeeds inside WithinGlobalTx and loads back via LoadStoredEvent.
	globalEventID := uuid.NewV7()
	err := pool.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		return globalPub.PublishGlobalTx(txCtx, tx, events.Envelope{
			ID:      globalEventID,
			Source:  "domains/billing",
			Type:    "billing.global_reconcile.v1",
			Subject: "reconcile-1",
			Data:    map[string]string{"plan": "pro"},
		})
	})
	if err != nil {
		t.Fatalf("WithinGlobalTx non-IAM global event publish failed: %v", err)
	}
	loadedGlobal, err := events.LoadStoredEvent(ctx, pool, uuid.Nil(), globalEventID)
	if err != nil {
		t.Fatalf("LoadStoredEvent(globalEventID) failed: %v", err)
	}
	if loadedGlobal.Type != "billing.global_reconcile.v1" || loadedGlobal.TeamID != uuid.Nil() {
		t.Fatalf("unexpected loaded global event: %+v", loadedGlobal)
	}

	// WithinGlobalTx scope must not see any tenant sys_domain_events rows.
	globalTx, txErr := pool.RawPool().Begin(ctx)
	if txErr != nil {
		t.Fatalf("begin global tx: %v", txErr)
	}
	_, _ = globalTx.Exec(ctx, "SELECT set_config('app.global_tx', 'on', true), set_config('app.team_id', '', true)")
	var visibleTenant int
	if qErr := globalTx.QueryRow(ctx, `SELECT count(*) FROM sys_domain_events WHERE team_id <> '00000000-0000-0000-0000-000000000000'::uuid`).Scan(&visibleTenant); qErr != nil {
		_ = globalTx.Rollback(ctx)
		t.Fatalf("query tenant rows in global scope: %v", qErr)
	}
	_ = globalTx.Rollback(ctx)
	if visibleTenant != 0 {
		t.Fatalf("expected 0 tenant rows visible under app.global_tx='on', got %d", visibleTenant)
	}

	// 3. Bare role_app_tenant connection STILL observes 0 rows even with global + tenant events present.
	var bareAfter int
	if err := pool.RawPool().QueryRow(ctx, `SELECT count(*) FROM sys_domain_events`).Scan(&bareAfter); err != nil {
		t.Fatalf("bare sys_domain_events query after global publish: %v", err)
	}
	if bareAfter != 0 {
		t.Fatalf("bare role_app_tenant leaked %d sys_domain_events rows after global publish, want 0", bareAfter)
	}

	// 4. WithinTeamTx scope cannot forge or insert a global (nil team_id) event under strict mutual exclusion RLS.
	teamPgxTx, txErr := pool.RawPool().Begin(ctx)
	if txErr != nil {
		t.Fatalf("begin team tx: %v", txErr)
	}
	_, _ = teamPgxTx.Exec(ctx, "SELECT set_config('app.team_id', $1, true), set_config('app.global_tx', '', true)", teamA.String())
	_, teamErr := teamPgxTx.Exec(
		ctx,
		`INSERT INTO sys_domain_events (id, source, event_type, team_id, subject, occurred_at, traceparent, payload)
		 VALUES ($1, 'domains/billing', 'billing.forged_global.v1', '00000000-0000-0000-0000-000000000000'::uuid, 'forged', now(), '', '{}'::jsonb)`,
		uuid.NewV7(),
	)
	_ = teamPgxTx.Rollback(ctx)
	if pgErr, ok := errors.AsType[*pgconn.PgError](teamErr); !ok || pgErr.Code != "42501" {
		t.Fatalf("expected team-scoped global sys_domain_events INSERT to fail with RLS SQLSTATE 42501, got %v", teamErr)
	}
}

func assertStaffOpsLifelineAndInternalAccess(
	t *testing.T,
	cfg bootstrap.APIConfig,
	asm *bootstrap.Assembly,
	pool *db.Pool,
	adminRWPool *db.Pool,
	pubSrv *httptest.Server,
	adminSrv *httptest.Server,
	pubIAMClient iamtest.PublicClients,
	adminIAMClient iamtest.StaffClients,
	teamA bootstrappedTeam,
	teamB bootstrappedTeam,
	rawKeyA string,
	rawKeyB string,
) {
	t.Helper()
	ctx := t.Context()

	staffToken := iamtest.IssueStaffSession(t, adminRWPool, "superadmin-pg@memoh.test", "SUPERADMIN")
	adminNotifClient := notifadminv1connect.NewNotificationServiceClient(adminSrv.Client(), adminSrv.URL)

	// --- Track B & C: :19090 AuthzService.ResolveAccess + WideEvent log ---
	var internalLogBuf bytes.Buffer
	internalLogger := slog.New(slog.NewJSONHandler(&internalLogBuf, nil))
	internalSrv := httptest.NewTestServer(t, httpkit.InternalEdgeMiddleware(asm.InternalRouter, internalLogger))
	internalSrv.Start()
	internalClient := iamauthzv1connect.NewAuthzServiceClient(internalSrv.Client(), internalSrv.URL)

	intCtx, cancelInt := context.WithTimeout(ctx, 5*time.Second)
	defer cancelInt()
	resReq := connect.NewRequest(&iamauthzv1.ResolveAccessRequest{
		BearerToken:         rawKeyA,
		TeamId:              teamA.Team.ID.String(),
		RequiredPermissions: []string{string(iampub.PermTeamRead)},
	})
	resReq.Header().Set("X-Memoh-Internal-Token", cfg.InternalRPC.SharedSecret.ExposeSecret())
	resResp, err := internalClient.ResolveAccess(intCtx, resReq)
	if err != nil || !resResp.Msg.GetValid() || !resResp.Msg.GetAllowed() || resResp.Msg.GetTeamId() != teamA.Team.ID.String() {
		t.Fatalf("AuthzService.ResolveAccess(Team A) failed: resp=%+v err=%v", resResp, err)
	}
	if !strings.Contains(internalLogBuf.String(), iamauthzv1connect.AuthzServiceResolveAccessProcedure) {
		t.Fatalf("expected WideEvent log on :19090 InternalEdgeMiddleware, got %q", internalLogBuf.String())
	}

	crossReq := connect.NewRequest(&iamauthzv1.ResolveAccessRequest{
		BearerToken: rawKeyA,
		TeamId:      teamB.Team.ID.String(),
	})
	crossReq.Header().Set("X-Memoh-Internal-Token", cfg.InternalRPC.SharedSecret.ExposeSecret())
	crossResp, err := internalClient.ResolveAccess(intCtx, crossReq)
	if err != nil || crossResp.Msg.GetAllowed() || crossResp.Msg.GetTeamId() != "" {
		t.Fatalf("expected confused-deputy denial for Key A on Team B, got %+v err=%v", crossResp, err)
	}

	// --- Track C: Staff IAM & Notifications Admin + SUSPENDED Team Lifeline ---
	getTeamReq := connect.NewRequest(&iamadminv1.GetTeamRequest{TeamId: teamB.Team.ID.String(), Reason: "inspect bravo team"})
	getTeamReq.Header().Set("Authorization", staffToken)
	getTeamResp, err := adminIAMClient.GetTeam(ctx, getTeamReq)
	if err != nil || getTeamResp.Msg.GetTeam().GetId() != teamB.Team.ID.String() || len(getTeamResp.Msg.GetMembers()) != 1 {
		t.Fatalf("TeamService.GetTeam failed: resp=%+v err=%v", getTeamResp, err)
	}

	suspTeamReq := connect.NewRequest(&iamadminv1.SuspendTeamRequest{TeamId: teamB.Team.ID.String(), Reason: "chargeback hold"})
	suspTeamReq.Header().Set("Authorization", staffToken)
	suspTeamResp, err := adminIAMClient.SuspendTeam(ctx, suspTeamReq)
	if err != nil || suspTeamResp.Msg.GetTeam().GetStatus() != string(iampub.TeamSuspended) {
		t.Fatalf("TeamService.SuspendTeam failed: resp=%+v err=%v", suspTeamResp, err)
	}

	// Suspended Team B retains lifeline read (GetCurrentTeam) while data-plane ResolveAccess fails for key B.
	teamReqB := customerRequest(teamB.SessionCookie, pubSrv.URL, teamB.Team.ID.String(), &iamv1.GetCurrentTeamRequest{})
	if lifelineResp, lifelineErr := pubIAMClient.GetCurrentTeam(ctx, teamReqB); lifelineErr != nil || lifelineResp.Msg.GetTeam().GetStatus() != string(iampub.TeamSuspended) {
		t.Fatalf("expected GetCurrentTeam lifeline on SUSPENDED Team B, got resp=%+v err=%v", lifelineResp, lifelineErr)
	}
	suspKeyReq := connect.NewRequest(&iamauthzv1.ResolveAccessRequest{BearerToken: rawKeyB, TeamId: teamB.Team.ID.String()})
	suspKeyReq.Header().Set("X-Memoh-Internal-Token", cfg.InternalRPC.SharedSecret.ExposeSecret())
	suspKeyResp, err := internalClient.ResolveAccess(intCtx, suspKeyReq)
	if err != nil || suspKeyResp.Msg.GetValid() || suspKeyResp.Msg.GetAllowed() {
		t.Fatalf("expected suspended team API key B to fail ResolveAccess, got %+v err=%v", suspKeyResp, err)
	}

	unsuspTeamReq := connect.NewRequest(&iamadminv1.UnsuspendTeamRequest{TeamId: teamB.Team.ID.String(), Reason: "chargeback cleared"})
	unsuspTeamReq.Header().Set("Authorization", staffToken)
	unsuspTeamResp, err := adminIAMClient.UnsuspendTeam(ctx, unsuspTeamReq)
	if err != nil || unsuspTeamResp.Msg.GetTeam().GetStatus() != string(iampub.TeamActive) {
		t.Fatalf("TeamService.UnsuspendTeam failed: resp=%+v err=%v", unsuspTeamResp, err)
	}

	// Staff AccountService: SuspendUser, UnsuspendUser, RevokeUserSessions, ListAuthSecurityEvents
	suspUserReq := connect.NewRequest(&iamadminv1.SuspendUserRequest{UserId: teamB.User.ID.String(), Reason: "phishing lock"})
	suspUserReq.Header().Set("Authorization", staffToken)
	suspUserResp, err := adminIAMClient.SuspendUser(ctx, suspUserReq)
	if err != nil || suspUserResp.Msg.GetUser().GetStatus() != string(iampub.UserSuspended) {
		t.Fatalf("AccountService.SuspendUser failed: resp=%+v err=%v", suspUserResp, err)
	}
	unsuspUserReq := connect.NewRequest(&iamadminv1.UnsuspendUserRequest{UserId: teamB.User.ID.String(), Reason: "phishing cleared"})
	unsuspUserReq.Header().Set("Authorization", staffToken)
	if _, unsuspErr := adminIAMClient.UnsuspendUser(ctx, unsuspUserReq); unsuspErr != nil {
		t.Fatalf("AccountService.UnsuspendUser failed: %v", unsuspErr)
	}
	revSessReq := connect.NewRequest(&iamadminv1.RevokeUserSessionsRequest{UserId: teamB.User.ID.String(), Reason: "routine session wipe"})
	revSessReq.Header().Set("Authorization", staffToken)
	if _, revErr := adminIAMClient.RevokeUserSessions(ctx, revSessReq); revErr != nil {
		t.Fatalf("AccountService.RevokeUserSessions failed: %v", revErr)
	}
	listSecReq := connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{Limit: 20, Reason: "audit security events"})
	listSecReq.Header().Set("Authorization", staffToken)
	secResp, err := adminIAMClient.ListAuthSecurityEvents(ctx, listSecReq)
	if err != nil || len(secResp.Msg.GetItems()) < 4 {
		t.Fatalf("AuthService.ListAuthSecurityEvents failed: resp=%+v err=%v", secResp, err)
	}

	// Verify iam_auth_security_events immutability trigger!
	secID := secResp.Msg.GetItems()[0].GetId()
	if _, delSecErr := pool.RawPool().Exec(ctx, `UPDATE iam_auth_security_events SET reason = 'tampered' WHERE id = $1`, uuid.MustParse(secID)); delSecErr == nil {
		t.Fatal("expected UPDATE on iam_auth_security_events to be blocked by immutability trigger")
	}

	// Staff NotificationService: CreateAnnouncement, ListAnnouncements, DisableAnnouncement, ListDeliveries
	createAnnReq := connect.NewRequest(&notifadminv1.CreateAnnouncementRequest{
		Severity: "INFO",
		Locales: map[string]*notifv1.LocalizedAnnouncementText{
			"en-US": {Title: "Maintenance", Body: "Scheduled window"},
		},
		StartsAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
		EndsAt:   timestamppb.New(time.Now().UTC().Add(time.Hour)),
		Reason:   "announce maintenance window",
	})
	createAnnReq.Header().Set("Authorization", staffToken)
	annResp, err := adminNotifClient.CreateAnnouncement(ctx, createAnnReq)
	if err != nil {
		t.Fatalf("CreateAnnouncement failed: %v", err)
	}
	disableAnnReq := connect.NewRequest(&notifadminv1.DisableAnnouncementRequest{
		AnnouncementId: annResp.Msg.GetAnnouncement().GetId(),
		Reason:         "maintenance finished early",
	})
	disableAnnReq.Header().Set("Authorization", staffToken)
	disableResp, err := adminNotifClient.DisableAnnouncement(ctx, disableAnnReq)
	if err != nil || disableResp.Msg.GetAnnouncement().GetEnabled() {
		t.Fatalf("DisableAnnouncement failed: resp=%+v err=%v", disableResp, err)
	}
	listAnnReq := connect.NewRequest(&notifadminv1.ListAnnouncementsRequest{Limit: 10, Reason: "audit announcements"})
	listAnnReq.Header().Set("Authorization", staffToken)
	if resp, err := adminNotifClient.ListAnnouncements(ctx, listAnnReq); err != nil || len(resp.Msg.GetItems()) == 0 {
		t.Fatalf("ListAnnouncements failed: resp=%+v err=%v", resp, err)
	}
	listDelivReq := connect.NewRequest(&notifadminv1.ListDeliveriesRequest{Limit: 10, Reason: "audit delivery log"})
	listDelivReq.Header().Set("Authorization", staffToken)
	if _, err := adminNotifClient.ListDeliveries(ctx, listDelivReq); err != nil {
		t.Fatalf("ListDeliveries failed: %v", err)
	}
}
