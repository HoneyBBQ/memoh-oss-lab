package bootstrap_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

	auditpub "github.com/felinics/memoh/v2/domains/audit/public"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	auditv1 "github.com/felinics/memoh/v2/gen/proto/audit/v1"
	"github.com/felinics/memoh/v2/gen/proto/audit/v1/auditv1connect"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/iam/v1"
	"github.com/felinics/memoh/v2/gen/proto/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/internal/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestPostgres18ForceRLSImmutableAuditAndOTelIntegration(t *testing.T) {
	ctx := t.Context()

	// Configure real OpenTelemetry SDK with tracetest.NewInMemoryExporter + telemetry.NewAllowlistExporter
	// prior to opening pools, assembling ConnectRPC registrars, or starting River workers.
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

	cid, hostPort := startPostgres18Container(t)

	initRolesPath := filepath.Join("..", "..", "deploy", "dev", "postgres", "init-roles.sql")
	applyInitRolesSQL(t, cid, initRolesPath)

	mainMig := db.DefaultMigrateConfig()
	mainMig.DSN = config.NewSecret(fmt.Sprintf("postgres://role_migrator:migrator_dev@%s/memoh?sslmode=disable", hostPort))

	tenantDSN := config.NewSecret(fmt.Sprintf("postgres://role_app_tenant:app_tenant_dev@%s/memoh?sslmode=disable", hostPort))
	adminRODSN := config.NewSecret(fmt.Sprintf("postgres://role_admin_ro:admin_ro_dev@%s/memoh?sslmode=disable", hostPort))

	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "test"
	cfg.DB.DSN = tenantDSN
	cfg.DB.MaxConns = 8
	cfg.AdminDB.DSN = adminRODSN
	cfg.AdminDB.MaxConns = 4
	cfg.Redis.Addrs = []string{"127.0.0.1:16379"}
	cfg.Redis.KeyPrefix = "ragdoll:test:"

	if err := cfg.Validate(); err != nil {
		t.Fatalf("APIConfig.Validate failed: %v", err)
	}

	if err := bootstrap.RunMigrations(ctx, mainMig); err != nil {
		t.Fatalf("RunMigrations (primary OLTP + river) failed: %v", err)
	}

	pool, err := db.Open(ctx, cfg.DB)
	if err != nil {
		t.Fatalf("open Pool (role_app_tenant): %v", err)
	}
	t.Cleanup(pool.Close)

	adminROPool, err := db.Open(ctx, cfg.AdminDB)
	if err != nil {
		t.Fatalf("open AdminROPool (role_admin_ro): %v", err)
	}
	t.Cleanup(adminROPool.Close)

	// 1. Assert ZERO SUPERUSER and ZERO BYPASSRLS across all runtime roles in pg_roles.
	assertZeroSuperuserAndBypassRLS(t, adminROPool)

	// 2. Wire real iam.Module + audit.Module + events.TxPublisher + River InsertTx over role_app_tenant.
	enqueuer, err := jobs.NewEnqueuer(pool)
	if err != nil {
		t.Fatalf("NewEnqueuer(pool): %v", err)
	}

	asm := bootstrap.Assemble(cfg, bootstrap.InfraDeps{
		Pool:        pool,
		AdminROPool: adminROPool,
		Enqueuer:    enqueuer,
	})

	pubSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		asm.PublicRouter,
		cfg.Edge,
		bootstrap.NewPublicAuthenticator(cfg, nil),
		nil,
	))
	t.Cleanup(pubSrv.Close)

	adminSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		asm.AdminRouter,
		httpkit.DefaultEdgeConfig(),
		bootstrap.NewAdminAuthenticator(cfg, nil),
		nil,
	))
	t.Cleanup(adminSrv.Close)

	pubIAMClient := iamv1connect.NewIAMServiceClient(pubSrv.Client(), pubSrv.URL)
	pubAuditClient := auditv1connect.NewAuditServiceClient(pubSrv.Client(), pubSrv.URL)
	adminIAMClient := iamv1connect.NewAdminIAMServiceClient(adminSrv.Client(), adminSrv.URL)
	adminAuditClient := auditv1connect.NewAdminAuditServiceClient(adminSrv.Client(), adminSrv.URL)

	// Provision Team A & Team B end-to-end over real HTTP + EdgeMiddleware + ConnectRPC BootstrapTeam!
	teamARes, traceIDA := bootstrapTeamViaConnectRPC(t, pubIAMClient, &iamv1.BootstrapTeamRequest{
		Email:           "alice@alpha.example.com",
		UserDisplayName: "Alice Alpha",
		TeamSlug:        "team-alpha",
		TeamDisplayName: "Alpha Team",
	})

	// Duplicate slug must return Connect CodeAlreadyExists + structured ErrorDetail iam.team_slug_taken!
	_, dupErr := pubIAMClient.BootstrapTeam(ctx, connect.NewRequest(&iamv1.BootstrapTeamRequest{
		Email:           "other@alpha.example.com",
		UserDisplayName: "Other User",
		TeamSlug:        "team-alpha",
		TeamDisplayName: "Duplicate Team",
	}))
	if connect.CodeOf(dupErr) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate slug code = %v, want %v (err=%v)", connect.CodeOf(dupErr), connect.CodeAlreadyExists, dupErr)
	}
	if ed, ok := rpckit.ExtractErrorDetail(dupErr); !ok || ed.GetCode() != iampub.CodeTeamSlugTaken {
		t.Fatalf("expected ErrorDetail %q on duplicate slug, got %+v (ok=%v)", iampub.CodeTeamSlugTaken, ed, ok)
	}

	evtA, err := asm.Audit.Recorder().RecordTeamEvent(ctx, auditpub.TeamEventInput{
		TeamID:     teamARes.Team.ID.UUID(),
		ActorType:  auditpub.ActorCustomer,
		ActorID:    teamARes.User.ID.UUID(),
		Action:     "iam.team.bootstrapped",
		TargetType: "team",
		TargetID:   teamARes.Team.ID.String(),
		Metadata:   map[string]any{"slug": "team-alpha"},
	})
	if err != nil {
		t.Fatalf("RecordTeamEvent(Team A) failed: %v", err)
	}

	teamBRes, traceIDB := bootstrapTeamViaConnectRPC(t, pubIAMClient, &iamv1.BootstrapTeamRequest{
		Email:           "bob@bravo.example.com",
		UserDisplayName: "Bob Bravo",
		TeamSlug:        "team-bravo",
		TeamDisplayName: "Bravo Team",
	})

	evtB, err := asm.Audit.Recorder().RecordTeamEvent(ctx, auditpub.TeamEventInput{
		TeamID:     teamBRes.Team.ID.UUID(),
		ActorType:  auditpub.ActorCustomer,
		ActorID:    teamBRes.User.ID.UUID(),
		Action:     "iam.team.bootstrapped",
		TargetType: "team",
		TargetID:   teamBRes.Team.ID.String(),
		Metadata:   map[string]any{"slug": "team-bravo"},
	})
	if err != nil {
		t.Fatalf("RecordTeamEvent(Team B) failed: %v", err)
	}

	// 3. Audit WORM / Append-Only Enforcement:
	//    Verify 0 UPDATE/DELETE/TRUNCATE grants in information_schema.role_table_grants,
	//    and verify DELETE/UPDATE fail as role_app_tenant AND even as table owner role_migrator!
	assertAuditWormImmutability(t, pool, adminROPool, mainMig.DSN, teamARes.Team.ID.UUID(), evtA.ID.UUID())

	// 4. Kernel-Level FORCE RLS Cross-Team Isolation (ConnectRPC HTTP layer + SQL table layer):
	assertForceRLSCrossTeamIsolation(t, pubIAMClient, pubAuditClient, pool, teamARes, teamBRes, evtA, evtB)

	// 5. AdminROPool cross-team read visibility & strict read-only write rejection over ConnectRPC:
	assertAdminROCrossTeamReadAndWriteDenial(t, adminIAMClient, adminAuditClient, adminROPool, teamARes, teamBRes)

	// 6. Verify transactional outbox River jobs were enqueued and drain cleanly via WorkerClient.
	assertRiverDomainEventsDrainCleanly(t, pool, asm.Workers)

	// 7. Verify end-to-end OpenTelemetry spans, allowlist filtering, sys_domain_events.traceparent,
	//    and River consumer Span Links back to producer BootstrapTeam traces!
	assertEndToEndOTelSpansAndRiverLinks(t, adminROPool, memExporter, traceIDA, traceIDB)

	// 8. Re-run migrations and devseed twice to prove 100% idempotency!
	if err := bootstrap.RunMigrations(ctx, mainMig); err != nil {
		t.Fatalf("second RunMigrations failed (not idempotent): %v", err)
	}
	verifyDevSeedIdempotency(t, asm)
}

func bootstrapTeamViaConnectRPC(
	t *testing.T,
	client iamv1connect.IAMServiceClient,
	msg *iamv1.BootstrapTeamRequest,
) (res iampub.CreateUserAndTeamResult, traceID string) {
	t.Helper()

	resp, err := client.BootstrapTeam(t.Context(), connect.NewRequest(msg))
	if err != nil {
		t.Fatalf("ConnectRPC BootstrapTeam(%s) failed: %v", msg.GetTeamSlug(), err)
	}
	traceID = strings.TrimSpace(resp.Header().Get("X-Trace-Id"))
	if traceID == "" {
		t.Fatalf("expected non-empty X-Trace-Id response header from EdgeMiddleware on BootstrapTeam(%s)", msg.GetTeamSlug())
	}

	userID, err := iampub.ParseUserID(resp.Msg.GetUser().GetId())
	if err != nil {
		t.Fatalf("ParseUserID(%q): %v", resp.Msg.GetUser().GetId(), err)
	}
	teamID, err := iampub.ParseTeamID(resp.Msg.GetTeam().GetId())
	if err != nil {
		t.Fatalf("ParseTeamID(%q): %v", resp.Msg.GetTeam().GetId(), err)
	}

	return iampub.CreateUserAndTeamResult{
		User: iampub.User{
			ID:          userID,
			Email:       resp.Msg.GetUser().GetEmail(),
			DisplayName: resp.Msg.GetUser().GetDisplayName(),
			CreatedAt:   resp.Msg.GetUser().GetCreatedAt().AsTime(),
		},
		Team: iampub.Team{
			ID:          teamID,
			Slug:        resp.Msg.GetTeam().GetSlug(),
			DisplayName: resp.Msg.GetTeam().GetDisplayName(),
			CreatedBy:   userID,
			CreatedAt:   resp.Msg.GetTeam().GetCreatedAt().AsTime(),
		},
		Membership: iampub.TeamMember{
			TeamID: teamID,
			UserID: userID,
			Role:   iampub.Role(resp.Msg.GetRole()),
		},
	}, traceID
}

func startPostgres18Container(t *testing.T) (cid, hostPort string) {
	t.Helper()
	ctx := t.Context()

	var stderr bytes.Buffer
	runCmd := exec.CommandContext(
		ctx,
		"docker", "run", "-d", "--rm",
		"-e", "POSTGRES_PASSWORD=testpw",
		"-p", "127.0.0.1::5432",
		"postgres:18-alpine",
	)
	runCmd.Stderr = &stderr
	out, err := runCmd.Output()
	if err != nil {
		t.Fatalf("docker run postgres:18-alpine failed: %v\n%s", err, stderr.String())
	}
	cid = strings.TrimSpace(string(out))

	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanCtx, "docker", "rm", "-f", cid).Run()
	})

	portCmd := exec.CommandContext(ctx, "docker", "port", cid, "5432/tcp")
	portOut, err := portCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker port %s failed: %v\n%s", cid, err, string(portOut))
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(portOut)), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "127.0.0.1:") {
			hostPort = trimmed
			break
		}
	}
	if hostPort == "" {
		t.Fatalf("could not parse 127.0.0.1 host:port from docker port output: %q", string(portOut))
	}

	superDSN := fmt.Sprintf("postgres://postgres:testpw@%s/postgres?sslmode=disable", hostPort)
	deadline := time.Now().Add(30 * time.Second)
	for {
		pingCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		conn, connErr := pgx.Connect(pingCtx, superDSN)
		if connErr == nil {
			_ = conn.Close(pingCtx)
			cancel()
			return cid, hostPort
		}
		cancel()
		if time.Now().After(deadline) {
			t.Fatalf("postgres container %s (%s) did not become ready within 30s: %v", cid, hostPort, connErr)
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatalf("context canceled waiting for postgres container: %v", ctx.Err())
		}
	}
}

func applyInitRolesSQL(t *testing.T, cid, sqlPath string) {
	t.Helper()
	ctx := t.Context()

	sqlBytes, err := os.ReadFile(sqlPath)
	if err != nil {
		t.Fatalf("read %s: %v", sqlPath, err)
	}

	cmd := exec.CommandContext(
		ctx,
		"docker", "exec", "-i", cid,
		"psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
	)
	cmd.Stdin = bytes.NewReader(sqlBytes)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("apply init-roles.sql failed: %v\n%s", err, string(out))
	}
}

func assertZeroSuperuserAndBypassRLS(t *testing.T, pool *db.Pool) {
	t.Helper()
	ctx := t.Context()

	requiredRoles := []string{
		"role_app_tenant",
		"role_admin_ro",
		"role_system_ro",
		"role_worker",
		"role_analytics_worker",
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

func assertAuditWormImmutability(
	t *testing.T,
	tenantPool *db.Pool,
	adminROPool *db.Pool,
	migratorDSN config.Secret,
	teamA uuid.UUID,
	eventA uuid.UUID,
) {
	t.Helper()
	ctx := t.Context()

	var forbiddenGrantCount int
	err := adminROPool.RawPool().QueryRow(
		ctx,
		`SELECT count(*)
		   FROM information_schema.role_table_grants
		  WHERE table_schema = 'public'
		    AND table_name = 'audit_team_events'
		    AND grantee NOT IN ('postgres', 'role_migrator')
		    AND privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE')`,
	).Scan(&forbiddenGrantCount)
	if err != nil {
		t.Fatalf("query role_table_grants on audit_team_events: %v", err)
	}
	if forbiddenGrantCount != 0 {
		t.Fatalf("expected 0 UPDATE/DELETE/TRUNCATE grants on audit_team_events for runtime roles, got %d", forbiddenGrantCount)
	}

	// Attempting DELETE or UPDATE as role_app_tenant must fail with PostgreSQL permission denied (42501).
	for _, stmt := range []string{
		"DELETE FROM audit_team_events WHERE id = $1",
		"UPDATE audit_team_events SET action = 'tampered' WHERE id = $1",
	} {
		pgxTx, txErr := tenantPool.RawPool().Begin(ctx)
		if txErr != nil {
			t.Fatalf("begin tenant tx: %v", txErr)
		}
		_, _ = pgxTx.Exec(ctx, "SELECT set_config('app.team_id', $1, true)", teamA.String())
		_, execErr := pgxTx.Exec(ctx, stmt, eventA)
		_ = pgxTx.Rollback(ctx)
		if execErr == nil {
			t.Fatalf("expected %q as role_app_tenant to fail on immutable audit_team_events", stmt)
		}
		pgErr, ok := errors.AsType[*pgconn.PgError](execErr)
		if !ok || (pgErr.Code != "42501" && pgErr.Code != "55000") {
			t.Fatalf("expected SQLSTATE 42501 or 55000 on %q, got %v", stmt, execErr)
		}
	}

	// Defense-in-depth:
	// (a) Without app.team_id set, FORCE ROW LEVEL SECURITY hides rows even from table owner role_migrator!
	migConn, err := pgx.Connect(ctx, migratorDSN.ExposeSecret())
	if err != nil {
		t.Fatalf("connect as role_migrator: %v", err)
	}
	defer func() { _ = migConn.Close(ctx) }()

	var ownerUnscopedCount int
	if err := migConn.QueryRow(ctx, "SELECT count(*) FROM audit_team_events").Scan(&ownerUnscopedCount); err != nil {
		t.Fatalf("owner unscoped count: %v", err)
	}
	if ownerUnscopedCount != 0 {
		t.Fatalf("FORCE RLS must hide audit_team_events even from table owner without app.team_id, got %d", ownerUnscopedCount)
	}

	// (b) Even with app.team_id set as table owner, BEFORE UPDATE OR DELETE trigger blocks mutation with SQLSTATE 55000!
	migTx, err := migConn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin owner tx: %v", err)
	}
	_, _ = migTx.Exec(ctx, "SELECT set_config('app.team_id', $1, true)", teamA.String())
	_, trigErr := migTx.Exec(ctx, "DELETE FROM audit_team_events WHERE id = $1", eventA)
	_ = migTx.Rollback(ctx)
	if trigErr == nil {
		t.Fatal("expected BEFORE DELETE trigger on audit_team_events to block even table owner")
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](trigErr); !ok || pgErr.Code != "55000" {
		t.Fatalf("expected trigger SQLSTATE 55000, got %v", trigErr)
	}
}

func assertForceRLSCrossTeamIsolation(
	t *testing.T,
	pubIAMClient iamv1connect.IAMServiceClient,
	pubAuditClient auditv1connect.AuditServiceClient,
	tenantPool *db.Pool,
	teamA iampub.CreateUserAndTeamResult,
	teamB iampub.CreateUserAndTeamResult,
	evtA auditpub.TeamEvent,
	evtB auditpub.TeamEvent,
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
	for _, tbl := range []string{"iam_teams", "iam_team_members", "audit_team_events", "sys_domain_events", "bill_subscriptions"} {
		var count int
		if qErr := tenantPool.RawPool().QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&count); qErr != nil {
			t.Fatalf("unscoped count on %s failed: %v", tbl, qErr)
		}
		if count != 0 {
			t.Fatalf("expected 0 visible rows on %s without app.team_id set, got %d", tbl, count)
		}
	}

	// Verify Team A RLS scope sees ONLY Team A rows across iam_teams, iam_team_members, audit_team_events, sys_domain_events.
	assertSingleTeamVisibleInRLSScope(t, tenantPool, teamAUUID, teamBUUID)
	assertSingleTeamVisibleInRLSScope(t, tenantPool, teamBUUID, teamAUUID)

	// Verify full HTTP + EdgeMiddleware + ConnectRPC + WithinTeamRead isolation for Customer A vs Customer B!
	tokA := fmt.Sprintf("Bearer dev:%s:%s:OWNER", teamA.User.ID.UUID(), teamAUUID)
	tokB := fmt.Sprintf("Bearer dev:%s:%s:OWNER", teamB.User.ID.UUID(), teamBUUID)

	auditReqA := connect.NewRequest(&auditv1.ListTeamEventsRequest{Limit: 20})
	auditReqA.Header().Set("Authorization", tokA)
	auditRespA, err := pubAuditClient.ListTeamEvents(ctx, auditReqA)
	if err != nil {
		t.Fatalf("ConnectRPC ListTeamEvents(Team A) failed: %v", err)
	}
	if items := auditRespA.Msg.GetItems(); len(items) != 1 ||
		items[0].GetId() != evtA.ID.String() ||
		items[0].GetTeamId() != teamAUUID.String() ||
		!strings.Contains(string(items[0].GetMetadataJson()), `"team-alpha"`) {
		t.Fatalf("Team A audit RPC leaked or missed events: got %+v", items)
	}

	auditReqB := connect.NewRequest(&auditv1.ListTeamEventsRequest{Limit: 20})
	auditReqB.Header().Set("Authorization", tokB)
	auditRespB, err := pubAuditClient.ListTeamEvents(ctx, auditReqB)
	if err != nil {
		t.Fatalf("ConnectRPC ListTeamEvents(Team B) failed: %v", err)
	}
	if items := auditRespB.Msg.GetItems(); len(items) != 1 ||
		items[0].GetId() != evtB.ID.String() ||
		items[0].GetTeamId() != teamBUUID.String() ||
		!strings.Contains(string(items[0].GetMetadataJson()), `"team-bravo"`) {
		t.Fatalf("Team B audit RPC leaked or missed events: got %+v", items)
	}

	teamReqA := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	teamReqA.Header().Set("Authorization", tokA)
	teamRespA, err := pubIAMClient.GetCurrentTeam(ctx, teamReqA)
	if err != nil || teamRespA.Msg.GetTeam().GetId() != teamA.Team.ID.String() || teamRespA.Msg.GetTeam().GetSlug() != "team-alpha" {
		t.Fatalf("GetCurrentTeam(Team A) unexpected result: %+v, err=%v", teamRespA, err)
	}

	teamReqB := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	teamReqB.Header().Set("Authorization", tokB)
	teamRespB, err := pubIAMClient.GetCurrentTeam(ctx, teamReqB)
	if err != nil || teamRespB.Msg.GetTeam().GetId() != teamB.Team.ID.String() || teamRespB.Msg.GetTeam().GetSlug() != "team-bravo" {
		t.Fatalf("GetCurrentTeam(Team B) unexpected result: %+v, err=%v", teamRespB, err)
	}

	// Verify AddTeamMember over ConnectRPC grants User B membership in Team A inside Team A's RLS scope!
	addReq := connect.NewRequest(&iamv1.AddTeamMemberRequest{
		UserId: teamB.User.ID.String(),
		Role:   string(iampub.RoleMember),
	})
	addReq.Header().Set("Authorization", tokA)
	addResp, err := pubIAMClient.AddTeamMember(ctx, addReq)
	if err != nil {
		t.Fatalf("ConnectRPC AddTeamMember failed: %v", err)
	}
	if addResp.Msg.GetMember().GetTeamId() != teamA.Team.ID.String() || addResp.Msg.GetMember().GetUserId() != teamB.User.ID.String() {
		t.Fatalf("unexpected AddTeamMember response: %+v", addResp.Msg.GetMember())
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
		{name: "audit_team_events", sql: "SELECT team_id FROM audit_team_events"},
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
	adminIAMClient iamv1connect.AdminIAMServiceClient,
	adminAuditClient auditv1connect.AdminAuditServiceClient,
	adminROPool *db.Pool,
	teamA iampub.CreateUserAndTeamResult,
	teamB iampub.CreateUserAndTeamResult,
) {
	t.Helper()
	ctx := t.Context()

	staffToken := "Bearer dev-staff:" + uuid.NewV7().String() + ":SUPPORT"

	// 1. AdminIAMService.ListUsers sees both User A and User B via role_admin_ro.
	usersReq := connect.NewRequest(&iamv1.ListUsersRequest{Limit: 20})
	usersReq.Header().Set("Authorization", staffToken)
	usersResp, err := adminIAMClient.ListUsers(ctx, usersReq)
	if err != nil {
		t.Fatalf("AdminIAMService.ListUsers failed: %v", err)
	}
	if len(usersResp.Msg.GetItems()) < 2 {
		t.Fatalf("expected at least 2 users on admin plane, got %+v", usersResp.Msg.GetItems())
	}

	// 2. AdminAuditService.ListAllTeamEvents sees audit events across BOTH Team A and Team B via role_admin_ro.
	auditReq := connect.NewRequest(&auditv1.ListAllTeamEventsRequest{Limit: 20})
	auditReq.Header().Set("Authorization", staffToken)
	auditResp, err := adminAuditClient.ListAllTeamEvents(ctx, auditReq)
	if err != nil {
		t.Fatalf("AdminAuditService.ListAllTeamEvents failed: %v", err)
	}
	seenTeams := make(map[string]bool)
	for _, it := range auditResp.Msg.GetItems() {
		seenTeams[it.GetTeamId()] = true
	}
	if !seenTeams[teamA.Team.ID.UUID().String()] || !seenTeams[teamB.Team.ID.UUID().String()] {
		t.Fatalf("expected admin audit plane to read both Team A and Team B events, got %+v", auditResp.Msg.GetItems())
	}

	// 3. Attempting INSERT as role_admin_ro MUST fail with SQLSTATE 42501!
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
	pool *db.Pool,
	workerReg *jobs.Registry,
) {
	t.Helper()
	ctx := t.Context()

	workerCfg := jobs.DefaultWorkerConfig()
	workerCfg.DrainTimeout = 5 * time.Second
	workerClient, err := jobs.NewWorkerClient(pool, workerReg, workerCfg)
	if err != nil {
		t.Fatalf("NewWorkerClient(pool): %v", err)
	}
	if err := workerClient.Start(ctx); err != nil {
		t.Fatalf("workerClient.Start: %v", err)
	}
	defer func() { _ = workerClient.Stop(ctx) }()

	deadline := time.Now().Add(10 * time.Second)
	for {
		var completed int
		qErr := pool.RawPool().QueryRow(
			ctx,
			`SELECT count(*) FROM river_job WHERE queue = $1 AND kind = $2 AND state = 'completed'`,
			bootstrap.DomainEventsQueue,
			"kernel.domain_event_fanout",
		).Scan(&completed)
		if qErr != nil {
			t.Fatalf("query river_job completion: %v", qErr)
		}
		if completed >= 3 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for >=3 completed domain_events River jobs (got %d)", completed)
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

	// 1. Verify sys_domain_events persisted non-empty W3C traceparent values matching the HTTP/ConnectRPC traces.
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

	// 2. Verify exported OTel spans include HTTP edge, ConnectRPC, DB WithinTeamTx, and linked River consumer spans!
	spans := memExporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected non-empty exported OpenTelemetry spans")
	}

	var (
		hasEdgeSpan     bool
		hasConnectSpan  bool
		hasTeamTxSpan   bool
		linkedTraceIDs  = make(map[string]bool)
		consumerSpanCnt int
	)

	for _, sp := range spans {
		for _, attr := range sp.Attributes {
			if string(attr.Key) == "db.query.text" || string(attr.Key) == "db.statement" {
				t.Fatalf("privacy violation: exported span %q leaked raw SQL attribute %q", sp.Name, attr.Key)
			}
		}

		switch {
		case sp.Name == "POST /iam.v1.IAMService/BootstrapTeam":
			hasEdgeSpan = true
		case strings.Contains(sp.Name, "IAMService/BootstrapTeam"):
			hasConnectSpan = true
		case sp.Name == "db.WithinTeamTx":
			hasTeamTxSpan = true
		case sp.Name == "river.work/kernel.domain_event_fanout":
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

	if !hasEdgeSpan {
		t.Error("expected otelhttp edge span 'POST /iam.v1.IAMService/BootstrapTeam'")
	}
	if !hasConnectSpan {
		t.Error("expected otelconnect RPC span for IAMService/BootstrapTeam")
	}
	if !hasTeamTxSpan {
		t.Error("expected kernel/db span 'db.WithinTeamTx'")
	}
	if consumerSpanCnt < 3 {
		t.Errorf("expected >=3 River consumer spans 'river.work/kernel.domain_event_fanout', got %d", consumerSpanCnt)
	}
	if !linkedTraceIDs[traceIDA] || !linkedTraceIDs[traceIDB] {
		t.Errorf("expected River consumer spans to link back to BootstrapTeam traces %q and %q, got linked traces %v", traceIDA, traceIDB, linkedTraceIDs)
	}
}
