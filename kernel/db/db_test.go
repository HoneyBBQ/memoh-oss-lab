package db

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
	"uuid"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/config"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

type fakeScopedRow struct {
	vals []*string
}

type fakeScopeTx struct {
	pgx.Tx
	readSQLs    []string
	execSQLs    []string
	execArgs    [][]any
	initialVals []*string
}

func TestPoolConfigValidateAndPgxWiring(t *testing.T) {
	t.Parallel()

	cfg := DefaultPoolConfig()
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Validate to fail when DSN is empty")
	}

	cfg.DSN = config.NewSecret("postgres://app_user:secret@127.0.0.1:5432/app_db?sslmode=disable")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultPoolConfig with DSN failed Validate: %v", err)
	}

	pCfg, err := buildPgxPoolConfig(cfg)
	if err != nil {
		t.Fatalf("buildPgxPoolConfig failed: %v", err)
	}
	if pCfg.MaxConns != cfg.MaxConns ||
		pCfg.MinConns != cfg.MinConns ||
		pCfg.MaxConnLifetime != cfg.MaxConnLifetime ||
		pCfg.MaxConnLifetimeJitter != cfg.MaxConnLifetimeJitter ||
		pCfg.MaxConnIdleTime != cfg.MaxConnIdleTime ||
		pCfg.HealthCheckPeriod != cfg.HealthCheckPeriod ||
		pCfg.ConnConfig.ConnectTimeout != cfg.ConnectTimeout {
		t.Fatalf("pgxpool.Config fields did not match PoolConfig: %+v", pCfg)
	}
	if pCfg.ConnConfig.Tracer == nil {
		t.Fatal("expected otelpgx Tracer to be wired onto pCfg.ConnConfig.Tracer")
	}
	if got := pCfg.ConnConfig.RuntimeParams["statement_timeout"]; got != "15000" {
		t.Fatalf("statement_timeout = %q, want 15000", got)
	}
	if got := pCfg.ConnConfig.RuntimeParams["lock_timeout"]; got != "3000" {
		t.Fatalf("lock_timeout = %q, want 3000", got)
	}
	if got := pCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"]; got != "30000" {
		t.Fatalf("idle_in_transaction_session_timeout = %q, want 30000", got)
	}

	badMin := cfg
	badMin.MinConns = badMin.MaxConns + 1
	if err := badMin.Validate(); err == nil {
		t.Fatal("expected Validate failure when min_conns > max_conns")
	}

	badJitter := cfg
	badJitter.MaxConnLifetimeJitter = badJitter.MaxConnLifetime
	if err := badJitter.Validate(); err == nil {
		t.Fatal("expected Validate failure when max_conn_lifetime_jitter >= max_conn_lifetime")
	}

	badGUC := cfg
	badGUC.ExtraResetGUCs = []string{"not_app_prefix"}
	if err := badGUC.Validate(); !errors.Is(err, ErrInvalidScopedGUC) {
		t.Fatalf("expected ErrInvalidScopedGUC for invalid ExtraResetGUCs, got %v", err)
	}
	goodGUC := cfg
	goodGUC.ExtraResetGUCs = []string{"app.custom_scope_key"}
	if err := goodGUC.Validate(); err != nil {
		t.Fatalf("expected valid ExtraResetGUCs to pass Validate, got %v", err)
	}
}

func TestOtelPgxTracerTrimsSpanNameAndOmitsRawSQL(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
	})

	cfg := DefaultPoolConfig()
	cfg.DSN = config.NewSecret("postgres://app_user:secret@127.0.0.1:5432/app_db?sslmode=disable")
	pCfg, err := buildPgxPoolConfig(cfg)
	if err != nil {
		t.Fatalf("buildPgxPoolConfig failed: %v", err)
	}

	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "request")
	qCtx := pCfg.ConnConfig.Tracer.TraceQueryStart(parentCtx, nil, pgx.TraceQueryStartData{
		SQL:  "SELECT id FROM iam_users WHERE email = 'alice@example.com'",
		Args: []any{"super-secret-param"},
	})
	pCfg.ConnConfig.Tracer.TraceQueryEnd(qCtx, nil, pgx.TraceQueryEndData{})
	parentSpan.End()

	spans := memExp.GetSpans()
	var querySpan *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "SELECT" {
			querySpan = &spans[i]
			break
		}
	}
	if querySpan == nil {
		t.Fatalf("expected trimmed span name \"SELECT\", got spans: %+v", spans)
	}
	for _, kv := range querySpan.Attributes {
		val := kv.Value.String()
		if kv.Key == "db.query.text" || kv.Key == "db.statement" || kv.Key == "pgx.query.parameters" {
			t.Fatalf("expected SQL statement/params attribute %q to be disabled, got %q", kv.Key, val)
		}
		if strings.Contains(val, "alice@example.com") || strings.Contains(val, "super-secret-param") {
			t.Fatalf("PII leaked in span attribute %s=%q", kv.Key, val)
		}
	}
}

func TestWithinTeamSpansRecordTenantIDAndErrors(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
	})

	var p Pool
	teamID := uuid.NewV7()
	nestedCtx := markInTx(t.Context())

	if err := p.WithinTeamTx(nestedCtx, teamID, nil, func(context.Context, Tx) error { return nil }); !errors.Is(err, ErrNestedTx) {
		t.Fatalf("WithinTeamTx err = %v, want ErrNestedTx", err)
	}
	if err := p.WithinTeamRead(nestedCtx, teamID, func(context.Context, ReadTx) error { return nil }); !errors.Is(err, ErrNestedTx) {
		t.Fatalf("WithinTeamRead err = %v, want ErrNestedTx", err)
	}

	spans := memExp.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("recorded spans = %d, want 2", len(spans))
	}

	wantNames := []string{"db.WithinTeamTx", "db.WithinTeamRead"}
	for i, wantName := range wantNames {
		sp := spans[i]
		if sp.Name != wantName {
			t.Fatalf("span[%d].Name = %q, want %q", i, sp.Name, wantName)
		}
		if sp.Status.Code != codes.Error {
			t.Fatalf("span[%d].Status.Code = %v, want codes.Error", i, sp.Status.Code)
		}
		attrs := make(map[attribute.Key]string, len(sp.Attributes))
		for _, kv := range sp.Attributes {
			attrs[kv.Key] = kv.Value.AsString()
		}
		if attrs["tenant.id"] != teamID.String() {
			t.Fatalf("span[%d] tenant.id = %q, want %s", i, attrs["tenant.id"], teamID)
		}
	}
}

func TestMigrateConfigValidateAndConnWiring(t *testing.T) {
	t.Parallel()

	cfg := DefaultMigrateConfig()
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected MigrateConfig.Validate to fail when DSN is empty")
	}

	cfg.DSN = config.NewSecret("postgres://migrator:secret@127.0.0.1:5432/app_db?sslmode=disable")
	cfg.ConnectTimeout = 7 * time.Second
	cfg.LockTimeout = 12 * time.Second
	cfg.StatementTimeout = 2 * time.Minute

	connCfg, err := buildMigrateConnConfig(cfg)
	if err != nil {
		t.Fatalf("buildMigrateConnConfig failed: %v", err)
	}
	if connCfg.ConnectTimeout != 7*time.Second {
		t.Fatalf("ConnectTimeout = %v, want 7s", connCfg.ConnectTimeout)
	}
	if got := connCfg.RuntimeParams["lock_timeout"]; got != "12000" {
		t.Fatalf("lock_timeout = %q, want 12000", got)
	}
	if got := connCfg.RuntimeParams["statement_timeout"]; got != "120000" {
		t.Fatalf("statement_timeout = %q, want 120000", got)
	}
}

func TestParseQualifiedSchemaName(t *testing.T) {
	t.Parallel()

	schema, qualified, err := parseQualifiedSchemaName("app.goose_db_version")
	if err != nil || !qualified || schema != "app" {
		t.Fatalf("parseQualifiedSchemaName(app.goose_db_version) = (%q, %t, %v)", schema, qualified, err)
	}
	schema, qualified, err = parseQualifiedSchemaName("goose_db_version")
	if err != nil || qualified || schema != "" {
		t.Fatalf("parseQualifiedSchemaName(goose_db_version) = (%q, %t, %v)", schema, qualified, err)
	}

	for _, name := range []string{`app".goose_db_version`, `app.goose_db_version;`, "app..version"} {
		if _, _, err := parseQualifiedSchemaName(name); err == nil {
			t.Errorf("parseQualifiedSchemaName(%q) accepted invalid identifier", name)
		}
	}
}

func TestResolveMigrationsFSRootAndSubdir(t *testing.T) {
	t.Parallel()

	memFS := fstest.MapFS{
		"20261201000001_init.sql":           &fstest.MapFile{Data: []byte("-- +goose Up\nSELECT 1;\n")},
		"analytics/20261201000001_core.sql": &fstest.MapFile{Data: []byte("-- +goose Up\nSELECT 1;\n")},
	}

	for _, rootDir := range []string{"", "."} {
		gotFS, err := resolveMigrationsFS(memFS, rootDir)
		if err != nil {
			t.Fatalf("resolveMigrationsFS(%q) failed: %v", rootDir, err)
		}
		if _, err := fs.Stat(gotFS, "20261201000001_init.sql"); err != nil {
			t.Fatalf("expected root migration visible for dir=%q: %v", rootDir, err)
		}
	}

	analyticsFS, err := resolveMigrationsFS(memFS, "analytics")
	if err != nil {
		t.Fatalf("resolveMigrationsFS(analytics) failed: %v", err)
	}
	if _, err := fs.Stat(analyticsFS, "20261201000001_core.sql"); err != nil {
		t.Fatalf("expected analytics migration visible: %v", err)
	}
}

func resetScopedGUCsForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		scopedGUCMu.Lock()
		clear(registeredScopedGUCSet)
		scopedGUCSnap.Store(defaultScopedGUCSnapshot)
		scopedGUCMu.Unlock()
	})
}

func (r fakeScopedRow) Scan(dest ...any) error {
	if len(dest) != len(r.vals) {
		return errors.New("column count mismatch")
	}
	for i, d := range dest {
		ptr, ok := d.(**string)
		if !ok {
			return errors.New("unexpected scan target")
		}
		*ptr = r.vals[i]
	}
	return nil
}

func (f *fakeScopeTx) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	f.readSQLs = append(f.readSQLs, sql)
	return fakeScopedRow{vals: f.initialVals}
}

func (f *fakeScopeTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.execSQLs = append(f.execSQLs, sql)
	f.execArgs = append(f.execArgs, slices.Clone(args))
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func TestScopedGUCRegistryAndWithTeamScopeSaveRestore(t *testing.T) {
	resetScopedGUCsForTest(t)

	// Default scopeResetSQL only resets built-in kernel GUCs (zero domain-specific GUCs).
	defaultSnap := loadScopedGUCSnapshot()
	for _, guc := range []string{"app.team_id", "app.global_tx", "app.actor_id"} {
		if !strings.Contains(defaultSnap.scopeResetSQL, "'"+guc+"'") {
			t.Fatalf("default scopeResetSQL missing %s: %s", guc, defaultSnap.scopeResetSQL)
		}
	}
	if len(defaultSnap.customNames) != 0 {
		t.Fatalf("expected 0 default custom GUCs, got %v", defaultSnap.customNames)
	}

	// Invalid GUC names are rejected.
	for _, bad := range []string{"", "team_id", "app.", "app.1bad", "app.Upper", "app.foo-bar", "app.foo'; DROP TABLE x;--"} {
		if err := RegisterScopedGUC(bad); !errors.Is(err, ErrInvalidScopedGUC) {
			t.Fatalf("RegisterScopedGUC(%q) = %v, want ErrInvalidScopedGUC", bad, err)
		}
	}

	// Built-in GUCs are accepted as idempotent no-ops.
	for _, builtin := range []string{"app.team_id", "app.global_tx", "app.actor_id"} {
		if err := RegisterScopedGUC(builtin); err != nil {
			t.Fatalf("RegisterScopedGUC(%q) unexpected error: %v", builtin, err)
		}
	}

	// Concurrent registration deduplicates cleanly.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			MustRegisterScopedGUC("app.custom_token_hash")
			MustRegisterScopedGUC("app.custom_lookup_key")
			_ = RegisteredScopedGUCs()
		})
	}
	wg.Wait()

	wantCustom := []string{"app.custom_lookup_key", "app.custom_token_hash"}
	if got := RegisteredScopedGUCs(); !slices.Equal(got, wantCustom) {
		t.Fatalf("RegisteredScopedGUCs() = %v, want %v", got, wantCustom)
	}

	snap := loadScopedGUCSnapshot()
	for _, guc := range []string{"app.team_id", "app.global_tx", "app.actor_id", "app.custom_lookup_key", "app.custom_token_hash"} {
		if !strings.Contains(snap.scopeResetSQL, "'"+guc+"'") {
			t.Fatalf("scopeResetSQL missing %s: %s", guc, snap.scopeResetSQL)
		}
		if !strings.Contains(snap.teamScopeReadSQL, "'"+guc+"'") {
			t.Fatalf("teamScopeReadSQL missing %s: %s", guc, snap.teamScopeReadSQL)
		}
		if !strings.Contains(snap.teamScopeRestoreSQL, "'"+guc+"'") {
			t.Fatalf("teamScopeRestoreSQL missing %s: %s", guc, snap.teamScopeRestoreSQL)
		}
	}

	// WithTeamScope saves app.actor_id and custom GUCs, clears them on entry, and restores them on exit.
	outerActor := "actor-123"
	outerGlobal := "on"
	outerCustomLookup := "lookup-abc"
	fakeTx := &fakeScopeTx{
		initialVals: []*string{nil, &outerGlobal, &outerActor, &outerCustomLookup, nil},
	}
	teamID := uuid.NewV7()
	if err := WithTeamScope(t.Context(), raw.NewGlobalTx(fakeTx), teamID, func(context.Context, Tx) error {
		return nil
	}); err != nil {
		t.Fatalf("WithTeamScope failed: %v", err)
	}
	if len(fakeTx.readSQLs) != 1 || len(fakeTx.execSQLs) != 2 {
		t.Fatalf("expected 1 read + 2 exec calls, got reads=%d execs=%d", len(fakeTx.readSQLs), len(fakeTx.execSQLs))
	}
	if !slices.Equal(fakeTx.execArgs[0], []any{teamID.String(), ""}) {
		t.Fatalf("entry scope args = %v, want [%s, \"\"]", fakeTx.execArgs[0], teamID)
	}
	wantRestore := []any{"", "on", "actor-123", "lookup-abc", ""}
	if !slices.Equal(fakeTx.execArgs[1], wantRestore) {
		t.Fatalf("restore scope args = %v, want %v", fakeTx.execArgs[1], wantRestore)
	}

	// Guard checks remain intact.
	if err := WithTeamScope(t.Context(), GlobalTx{}, uuid.Nil(), func(context.Context, Tx) error { return nil }); !errors.Is(err, ErrInvalidTeamID) {
		t.Fatalf("WithTeamScope(uuid.Nil()) err = %v, want ErrInvalidTeamID", err)
	}
	if !isTxAbortedError(&pgconn.PgError{Code: "25P02"}) {
		t.Fatal("expected SQLSTATE 25P02 to be classified as aborted transaction")
	}
	if isTxAbortedError(&pgconn.PgError{Code: "23505"}) {
		t.Fatal("unique violation 23505 misclassified as aborted transaction")
	}
}

func TestWithTeamReadScopeSaveRestoreForTxAndGlobalTxAndFake(t *testing.T) {
	resetScopedGUCsForTest(t)
	MustRegisterScopedGUC("app.custom_read_scope")

	outerTeam := uuid.NewV7().String()
	outerActor := "actor-read-1"
	outerCustom := "custom-val"
	innerTeam := uuid.NewV7()

	// 1. From team-scoped Tx (switches app.team_id to innerTeam, clears app.actor_id & custom GUCs, restores outerTeam).
	teamFakeTx := &fakeScopeTx{
		initialVals: []*string{&outerTeam, nil, &outerActor, &outerCustom},
	}
	var calledTeam bool
	if err := WithTeamReadScope(t.Context(), raw.NewTx(teamFakeTx), innerTeam, func(_ context.Context, r ReadTx) error {
		calledTeam = true
		var token any = r
		if _, ok := token.(Reader); !ok {
			t.Fatal("expected ReadTx inside WithTeamReadScope to satisfy Reader")
		}
		if _, ok := token.(GlobalReader); !ok {
			t.Fatal("expected ReadTx inside WithTeamReadScope to satisfy GlobalReader")
		}
		if _, ok := token.(GlobalExec); ok {
			t.Fatal("ReadTx inside WithTeamReadScope must not satisfy GlobalExec")
		}
		if _, ok := token.(ScopedReader); ok {
			t.Fatal("ReadTx inside WithTeamReadScope must not satisfy ScopedReader")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithTeamReadScope(Tx) failed: %v", err)
	}
	if !calledTeam || len(teamFakeTx.readSQLs) != 1 || len(teamFakeTx.execSQLs) != 2 {
		t.Fatalf("unexpected Tx read scope calls: called=%v reads=%d execs=%d", calledTeam, len(teamFakeTx.readSQLs), len(teamFakeTx.execSQLs))
	}
	if !slices.Equal(teamFakeTx.execArgs[0], []any{innerTeam.String(), ""}) {
		t.Fatalf("entry args = %v, want [%s, \"\"]", teamFakeTx.execArgs[0], innerTeam)
	}
	if wantRestore := []any{outerTeam, "", outerActor, outerCustom}; !slices.Equal(teamFakeTx.execArgs[1], wantRestore) {
		t.Fatalf("restore args = %v, want %v", teamFakeTx.execArgs[1], wantRestore)
	}

	// 2. From GlobalTx (saves app.global_tx=on, clears it during inner scope, restores it on exit).
	outerGlobal := "on"
	globalFakeTx := &fakeScopeTx{
		initialVals: []*string{nil, &outerGlobal, &outerActor, nil},
	}
	if err := WithTeamReadScope(t.Context(), raw.NewGlobalTx(globalFakeTx), innerTeam, func(context.Context, ReadTx) error {
		return nil
	}); err != nil {
		t.Fatalf("WithTeamReadScope(GlobalTx) failed: %v", err)
	}
	if wantRestore := []any{"", "on", outerActor, ""}; !slices.Equal(globalFakeTx.execArgs[1], wantRestore) {
		t.Fatalf("GlobalTx restore args = %v, want %v", globalFakeTx.execArgs[1], wantRestore)
	}

	// 3. Invalid team ID fails before unwrapping; fake tokens run offline and pass a fake ReadTx.
	if err := WithTeamReadScope(t.Context(), raw.NewFakeTx(), uuid.Nil(), func(context.Context, ReadTx) error {
		t.Fatal("callback must not run for nil team ID")
		return nil
	}); !errors.Is(err, ErrInvalidTeamID) {
		t.Fatalf("WithTeamReadScope(uuid.Nil()) err = %v, want ErrInvalidTeamID", err)
	}
	for _, fakeScope := range []ScopedReader{raw.NewFakeTx(), raw.NewFakeGlobalTx()} {
		var ranFake bool
		if err := WithTeamReadScope(t.Context(), fakeScope, innerTeam, func(_ context.Context, r ReadTx) error {
			ranFake = true
			var panicked bool
			func() {
				defer func() {
					if recover() != nil {
						panicked = true
					}
				}()
				_ = raw.UnwrapReadTx(r)
			}()
			if !panicked {
				t.Fatal("expected UnwrapReadTx on fake ReadTx to panic")
			}
			return nil
		}); err != nil || !ranFake {
			t.Fatalf("WithTeamReadScope(%T) failed: ran=%v err=%v", fakeScope, ranFake, err)
		}
	}
}

func TestPoolNameProvidersGlobalTxSpanAndRetryRLSMetrics(t *testing.T) {
	t.Parallel()

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	cfg := DefaultPoolConfig()
	cfg.DSN = config.NewSecret("postgres://app_user:secret@127.0.0.1:5432/app_db?sslmode=disable")
	cfg.PoolName = "worker"
	cfg.DisablePoolStats = true
	cfg.TracerProvider = tp
	cfg.MeterProvider = mp

	pCfg, err := buildPgxPoolConfig(cfg)
	if err != nil {
		t.Fatalf("buildPgxPoolConfig failed: %v", err)
	}

	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "job")
	qCtx := pCfg.ConnConfig.Tracer.TraceQueryStart(parentCtx, nil, pgx.TraceQueryStartData{
		SQL: "SELECT 1",
	})
	pCfg.ConnConfig.Tracer.TraceQueryEnd(qCtx, nil, pgx.TraceQueryEndData{})
	parentSpan.End()

	spans := memExp.GetSpans()
	var sawPoolAttrOnQuery bool
	for _, sp := range spans {
		if sp.Name == "SELECT" {
			for _, kv := range sp.Attributes {
				if kv.Key == "db.client.connection.pool.name" && kv.Value.AsString() == "worker" {
					sawPoolAttrOnQuery = true
				}
			}
		}
	}
	if !sawPoolAttrOnQuery {
		t.Fatalf("expected otelpgx SELECT span to carry db.client.connection.pool.name=worker, got spans: %+v", spans)
	}

	txRetries, rlsViolations, err := newDBMetrics(mp)
	if err != nil {
		t.Fatalf("newDBMetrics failed: %v", err)
	}
	p := &Pool{
		poolName:      "worker",
		tracer:        tp.Tracer(dbScopeName),
		txRetries:     txRetries,
		rlsViolations: rlsViolations,
	}

	// WithinGlobalTx nested error emits db.global_tx span with codes.Error.
	memExp.Reset()
	if err := p.WithinGlobalTx(markInTx(t.Context()), nil, func(context.Context, GlobalTx) error { return nil }); !errors.Is(err, ErrNestedTx) {
		t.Fatalf("WithinGlobalTx nested err = %v, want ErrNestedTx", err)
	}
	globalSpans := memExp.GetSpans()
	if len(globalSpans) != 1 || globalSpans[0].Name != "db.global_tx" || globalSpans[0].Status.Code != codes.Error {
		t.Fatalf("expected db.global_tx error span, got %+v", globalSpans)
	}

	// Retry 40001 -> retried once then succeeds.
	attempts := 0
	if err := p.withRetry(t.Context(), 2, func() error {
		attempts++
		if attempts == 1 {
			return &pgconn.PgError{Code: "40001"}
		}
		return nil
	}); err != nil {
		t.Fatalf("withRetry(40001) unexpected error: %v", err)
	}

	// Exhausted 40P01.
	if err := p.withRetry(t.Context(), 1, func() error {
		return &pgconn.PgError{Code: "40P01"}
	}); err == nil {
		t.Fatal("expected withRetry(40P01) to exhaust and return error")
	}

	// RLS violation 42501.
	if err := p.withRetry(t.Context(), 2, func() error {
		return &pgconn.PgError{Code: "42501"}
	}); err == nil {
		t.Fatal("expected withRetry(42501) to return error without retrying")
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var sawRetried, sawExhausted, sawRLS, sawOpDurationPool bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "db.client.operation.duration":
				h, ok := m.Data.(metricdata.Histogram[float64])
				if ok {
					for _, dp := range h.DataPoints {
						if v, exists := dp.Attributes.Value("db.client.connection.pool.name"); exists && v.AsString() == "worker" {
							sawOpDurationPool = true
						}
					}
				}
			case "db.tx.retries":
				sum, ok := m.Data.(metricdata.Sum[int64])
				if ok {
					for _, dp := range sum.DataPoints {
						st, _ := dp.Attributes.Value("sql_state")
						out, _ := dp.Attributes.Value("outcome")
						poolAttr, _ := dp.Attributes.Value("db.client.connection.pool.name")
						if poolAttr.AsString() == "worker" && st.AsString() == "40001" && out.AsString() == "retried" && dp.Value == 1 {
							sawRetried = true
						}
						if poolAttr.AsString() == "worker" && st.AsString() == "40P01" && out.AsString() == "retried" {
							// attempt 0 retried, attempt 1 exhausted
							_ = dp
						}
						if poolAttr.AsString() == "worker" && st.AsString() == "40P01" && out.AsString() == "exhausted" && dp.Value == 1 {
							sawExhausted = true
						}
					}
				}
			case "db.rls.violations":
				sum, ok := m.Data.(metricdata.Sum[int64])
				if ok {
					for _, dp := range sum.DataPoints {
						poolAttr, _ := dp.Attributes.Value("db.client.connection.pool.name")
						if poolAttr.AsString() == "worker" && dp.Value == 1 {
							sawRLS = true
						}
					}
				}
			}
		}
	}
	if !sawOpDurationPool || !sawRetried || !sawExhausted || !sawRLS {
		t.Fatalf("missing expected db metrics: opDurationPool=%v retried=%v exhausted=%v rls=%v", sawOpDurationPool, sawRetried, sawExhausted, sawRLS)
	}
}

func TestWithinSystemReadContractAndNestedTxGuard(t *testing.T) {
	t.Parallel()

	var _ Transactor = (*Pool)(nil)
	var _ SystemReadRunner = (*Pool)(nil)
	var _ GlobalReader = raw.SystemReadTx{}
	var _ GlobalReader = Reader(nil)
	var _ GlobalReader = GlobalExec(nil)
	var _ GlobalReader = ScopedReader(nil)
	var _ ScopedReader = Tx{}
	var _ ScopedReader = GlobalTx{}

	var token any = raw.SystemReadTx{}
	if _, ok := token.(GlobalReader); !ok {
		t.Fatal("expected raw.SystemReadTx to satisfy GlobalReader")
	}
	if _, ok := token.(GlobalExec); ok {
		t.Fatal("raw.SystemReadTx must not satisfy GlobalExec")
	}
	if _, ok := token.(Reader); ok {
		t.Fatal("raw.SystemReadTx must not satisfy team-scoped Reader")
	}
	if _, ok := token.(ScopedReader); ok {
		t.Fatal("raw.SystemReadTx must not satisfy ScopedReader")
	}
	if setLocalRoleSystemROSQL != "SET LOCAL ROLE role_system_ro" {
		t.Fatalf("setLocalRoleSystemROSQL = %q", setLocalRoleSystemROSQL)
	}

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	t.Cleanup(func() { _ = tp.Shutdown(context.WithoutCancel(t.Context())) })

	p := &Pool{
		poolName: "worker",
		tracer:   tp.Tracer(dbScopeName),
	}

	if err := p.WithinSystemRead(markInTx(t.Context()), func(context.Context, GlobalReader) error {
		t.Fatal("callback must not execute on nested transaction")
		return nil
	}); !errors.Is(err, ErrNestedTx) {
		t.Fatalf("WithinSystemRead nested err = %v, want ErrNestedTx", err)
	}

	spans := memExp.GetSpans()
	if len(spans) != 1 || spans[0].Name != "db.WithinSystemRead" || spans[0].Status.Code != codes.Error {
		t.Fatalf("expected db.WithinSystemRead error span, got %+v", spans)
	}
}

func TestPgxPoolAndMigrateApplyInternalPQCTLSIncludingFallbacks(t *testing.T) {
	t.Parallel()

	wantCurves := kcrypto.InternalTLSConfig(kcrypto.TLSOptions{}).CurvePreferences

	// 1. sslmode=disable keeps TLSConfig nil.
	disableCfg := DefaultPoolConfig()
	disableCfg.DSN = config.NewSecret("postgres://app_user:secret@127.0.0.1:5432/app_db?sslmode=disable")
	disablePgx, err := buildPgxPoolConfig(disableCfg)
	if err != nil {
		t.Fatalf("buildPgxPoolConfig(disable): %v", err)
	}
	if disablePgx.ConnConfig.TLSConfig != nil {
		t.Fatalf("expected nil TLSConfig for sslmode=disable, got %+v", disablePgx.ConnConfig.TLSConfig)
	}

	// 2. sslmode=verify-full configures TLS 1.3 + PQC curves while preserving ServerName.
	poolCfg := DefaultPoolConfig()
	poolCfg.DSN = config.NewSecret("postgres://app_user:secret@db.internal:5432/app_db?sslmode=verify-full")
	pgxCfg, err := buildPgxPoolConfig(poolCfg)
	if err != nil {
		t.Fatalf("buildPgxPoolConfig(verify-full): %v", err)
	}
	if pgxCfg.ConnConfig.TLSConfig == nil {
		t.Fatal("expected non-nil TLSConfig for sslmode=verify-full")
	}
	if pgxCfg.ConnConfig.TLSConfig.MinVersion != tls.VersionTLS13 ||
		pgxCfg.ConnConfig.TLSConfig.ServerName != "db.internal" ||
		!slices.Equal(pgxCfg.ConnConfig.TLSConfig.CurvePreferences, wantCurves) {
		t.Fatalf("unexpected pool TLSConfig: %+v", pgxCfg.ConnConfig.TLSConfig)
	}

	// 3. sslmode=prefer populates both TLSConfig and fallback configs; migrator applies PQC policy to every non-nil TLSConfig.
	migCfg := DefaultMigrateConfig()
	migCfg.DSN = config.NewSecret("postgres://migrator:secret@db1.internal:5432,db2.internal:5432/app_db?sslmode=require")
	migConn, err := buildMigrateConnConfig(migCfg)
	if err != nil {
		t.Fatalf("buildMigrateConnConfig(multi-host require): %v", err)
	}
	if migConn.TLSConfig == nil || migConn.TLSConfig.MinVersion != tls.VersionTLS13 || !slices.Equal(migConn.TLSConfig.CurvePreferences, wantCurves) {
		t.Fatalf("unexpected migrator primary TLSConfig: %+v", migConn.TLSConfig)
	}
	if len(migConn.Fallbacks) == 0 {
		t.Fatal("expected multi-host DSN to produce pgx Fallbacks")
	}
	var checkedFallbackTLS int
	for _, fb := range migConn.Fallbacks {
		if fb.TLSConfig != nil {
			checkedFallbackTLS++
			if fb.TLSConfig.MinVersion != tls.VersionTLS13 || !slices.Equal(fb.TLSConfig.CurvePreferences, wantCurves) {
				t.Fatalf("fallback TLSConfig missing PQC policy: %+v", fb.TLSConfig)
			}
		}
	}
	if checkedFallbackTLS == 0 {
		t.Fatal("expected at least one fallback with non-nil TLSConfig")
	}

	// 4. Preserve RootCAs, ServerName, InsecureSkipVerify, Certificates, and respect AllowTLS12.
	roots := x509.NewCertPool()
	cert := tls.Certificate{Certificate: [][]byte{{1, 2, 3}}}
	synthetic := &pgx.ConnConfig{}
	synthetic.TLSConfig = &tls.Config{
		RootCAs:            roots,
		ServerName:         "primary.internal",
		InsecureSkipVerify: true, //nolint:gosec // Synthetic unit test fixture verifying field preservation.
		Certificates:       []tls.Certificate{cert},
	}
	synthetic.Fallbacks = []*pgconn.FallbackConfig{
		{
			TLSConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "standby.internal",
			},
		},
		{TLSConfig: nil},
	}
	applyInternalTLSToConnConfig(synthetic, true)
	if synthetic.TLSConfig.MinVersion != tls.VersionTLS12 ||
		synthetic.TLSConfig.RootCAs != roots ||
		synthetic.TLSConfig.ServerName != "primary.internal" ||
		!synthetic.TLSConfig.InsecureSkipVerify ||
		len(synthetic.TLSConfig.Certificates) != 1 ||
		!slices.Equal(synthetic.TLSConfig.CurvePreferences, wantCurves) {
		t.Fatalf("applyInternalTLSToConnConfig did not preserve primary TLS fields: %+v", synthetic.TLSConfig)
	}
	fb0 := synthetic.Fallbacks[0].TLSConfig
	if fb0.MinVersion != tls.VersionTLS12 || fb0.RootCAs != roots || fb0.ServerName != "standby.internal" || !slices.Equal(fb0.CurvePreferences, wantCurves) {
		t.Fatalf("applyInternalTLSToConnConfig did not harden fallback TLSConfig: %+v", fb0)
	}
	if synthetic.Fallbacks[1].TLSConfig != nil {
		t.Fatal("expected nil fallback TLSConfig to remain nil")
	}
}

func TestPoolLogsWarnOnRLSViolationAndRetryExhaustion(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p := &Pool{
		poolName: "tenant_pool",
		logger:   logger,
	}

	rlsErr := &pgconn.PgError{
		Code:      pgerrcode.InsufficientPrivilege,
		TableName: "sample_items",
		Message:   "new row violates row-level security policy",
	}
	if err := p.withRetry(t.Context(), 1, func() error { return rlsErr }); !errors.Is(err, rlsErr) {
		t.Fatalf("withRetry(RLS) err = %v, want %v", err, rlsErr)
	}
	if !strings.Contains(logBuf.String(), "db_rls_violation") || !strings.Contains(logBuf.String(), pgerrcode.InsufficientPrivilege) {
		t.Fatalf("expected WARN log for db_rls_violation, got: %s", logBuf.String())
	}

	logBuf.Reset()
	serErr := &pgconn.PgError{
		Code:    pgerrcode.SerializationFailure,
		Message: "could not serialize access",
	}
	if err := p.withRetry(t.Context(), 1, func() error { return serErr }); !errors.Is(err, serErr) {
		t.Fatalf("withRetry(40001) err = %v, want %v", err, serErr)
	}
	if !strings.Contains(logBuf.String(), "db_tx_retry_exhausted") || !strings.Contains(logBuf.String(), pgerrcode.SerializationFailure) {
		t.Fatalf("expected WARN log for db_tx_retry_exhausted, got: %s", logBuf.String())
	}
}
