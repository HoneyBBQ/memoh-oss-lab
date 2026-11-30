package db

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/config"
)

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
}

func TestOtelPgxTracerTrimsSpanNameAndOmitsRawSQL(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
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
		_ = tp.Shutdown(context.Background())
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
