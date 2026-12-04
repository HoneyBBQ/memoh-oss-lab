package telemetry_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestPolledSnapshotSampleOnceSuppressesTracingAndEnforcesTimeout(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	cfg := telemetry.DefaultConfig("poller-test")
	cfg.TraceSampleRatio = 1.0

	rt, err := telemetry.Setup(t.Context(), cfg, telemetry.WithSpanExporter(memExp))
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.WithoutCancel(t.Context())) })

	type snap struct {
		Count int
	}

	var sawSuppressed bool
	var sawDeadline bool
	p := telemetry.NewPolledSnapshot(time.Second, 250*time.Millisecond, nil, func(ctx context.Context) (snap, error) {
		sawSuppressed = telemetry.IsTracingSuppressed(ctx)
		_, sawDeadline = ctx.Deadline()
		_, sp := otel.Tracer("otelpgx").Start(ctx, "SELECT")
		sp.End()
		return snap{Count: 42}, nil
	})

	if _, ok := p.Load(); ok {
		t.Fatal("expected Load() ok=false before first SampleOnce")
	}

	// Start an active parent span to verify PolledSnapshot suppresses child DB/Redis spans.
	parentCtx, parentSpan := otel.Tracer("test").Start(t.Context(), "parent")
	if err := p.SampleOnce(parentCtx); err != nil {
		t.Fatalf("SampleOnce failed: %v", err)
	}
	parentSpan.End()

	if !sawSuppressed || !sawDeadline {
		t.Fatalf("expected SuppressTracing (%v) and deadline (%v) inside sample fn", sawSuppressed, sawDeadline)
	}
	got, ok := p.Load()
	if !ok || got.Count != 42 {
		t.Fatalf("Load() = (%+v, %v), want ({Count:42}, true)", got, ok)
	}

	// Only parent span should be exported; the inner SELECT span must be dropped.
	spans := memExp.GetSpans()
	if len(spans) != 1 || spans[0].Name != "parent" {
		t.Fatalf("expected only parent span to export, got: %+v", spans)
	}
}

func TestPolledSnapshotRunLogsTransientErrorsAndRetainsLastGoodSnapshot(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := telemetry.NewLogger(&logBuf, slog.LevelWarn)

		var calls atomic.Int32
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		p := telemetry.NewPolledSnapshot(time.Second, 100*time.Millisecond, logger, func(context.Context) (int, error) {
			n := calls.Add(1)
			switch n {
			case 1:
				return 7, nil
			case 2:
				return 0, errors.New("db timeout")
			default:
				cancel()
				return 9, nil
			}
		})

		if err := p.Run(ctx, "test_collector"); err != nil {
			t.Fatalf("Run returned unexpected error: %v", err)
		}

		val, ok := p.Load()
		if !ok || val != 9 {
			t.Fatalf("Load() after Run = (%d, %v), want (9, true)", val, ok)
		}
		logged := logBuf.String()
		if !strings.Contains(logged, "polled_snapshot_sample_failed") || !strings.Contains(logged, "test_collector") || !strings.Contains(logged, "db timeout") {
			t.Fatalf("expected warning log for transient failure, got: %s", logged)
		}
	})
}

func TestPolledSnapshotSampleOnceErrorDoesNotOverwritePreviousSnapshot(t *testing.T) {
	t.Parallel()

	shouldFail := false
	p := telemetry.NewPolledSnapshot(time.Second, time.Second, nil, func(context.Context) (string, error) {
		if shouldFail {
			return "", errors.New("boom")
		}
		return "healthy", nil
	})

	if err := p.SampleOnce(t.Context()); err != nil {
		t.Fatalf("initial SampleOnce failed: %v", err)
	}
	shouldFail = true
	if err := p.SampleOnce(t.Context()); err == nil {
		t.Fatal("expected second SampleOnce to return error")
	}
	got, ok := p.Load()
	if !ok || got != "healthy" {
		t.Fatalf("Load() after failed sample = (%q, %v), want (\"healthy\", true)", got, ok)
	}

	// Verify nil-receiver safety.
	var nilPoller *telemetry.PolledSnapshot[int]
	if _, ok := nilPoller.Load(); ok {
		t.Fatal("expected nil poller Load() ok=false")
	}
	if err := nilPoller.SampleOnce(t.Context()); err != nil {
		t.Fatalf("expected nil poller SampleOnce nil error, got %v", err)
	}
	if err := nilPoller.Run(t.Context(), "nil"); err != nil {
		t.Fatalf("expected nil poller Run nil error, got %v", err)
	}

	// Silence unused import if sdktrace isn't directly referenced otherwise.
	_ = sdktrace.AlwaysSample()
}
