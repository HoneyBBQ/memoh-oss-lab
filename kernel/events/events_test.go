package events_test

import (
	"context"
	"strings"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
)

type recordingPgxTx struct {
	pgx.Tx
	lastSQL  string
	lastArgs []any
}

func (r *recordingPgxTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.lastSQL = sql
	r.lastArgs = args
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func TestTxPublisherCapturesTraceparentIntoArchiveAndFanoutJobArgs(t *testing.T) {
	t.Parallel()

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	spanCtx, span := tp.Tracer("iam").Start(t.Context(), "create_team")
	defer span.End()

	recTx := &recordingPgxTx{}
	tx := raw.NewTx(recTx)
	enq := &jobstest.FakeEnqueuer{}
	pub := events.NewTxPublisher(enq)

	teamID := uuid.NewV7()
	err := pub.PublishTx(spanCtx, tx, events.Envelope{
		Source:  "domains/iam",
		Type:    "iam.team.created.v1",
		TeamID:  teamID,
		Subject: teamID.String(),
		Data:    map[string]string{"slug": "acme"},
	})
	if err != nil {
		t.Fatalf("PublishTx failed: %v", err)
	}

	if !strings.Contains(recTx.lastSQL, "traceparent") {
		t.Fatalf("expected INSERT SQL to persist traceparent column, got: %s", recTx.lastSQL)
	}
	if len(recTx.lastArgs) != 8 {
		t.Fatalf("expected 8 SQL parameters, got %d", len(recTx.lastArgs))
	}
	persistedTP, _ := recTx.lastArgs[6].(string)
	if !strings.Contains(persistedTP, span.SpanContext().TraceID().String()) {
		t.Fatalf("persisted traceparent %q missing active TraceID %s", persistedTP, span.SpanContext().TraceID())
	}

	if len(enq.Items) != 1 {
		t.Fatalf("enqueued items = %d, want 1", len(enq.Items))
	}
	fanout, ok := enq.Items[0].Args.(events.FanoutJobArgs)
	if !ok {
		t.Fatalf("expected events.FanoutJobArgs, got %T", enq.Items[0].Args)
	}
	var carrier jobs.TraceCarrier = fanout
	if carrier.TraceParent() != persistedTP {
		t.Fatalf("FanoutJobArgs.TraceParent() = %q, want %q", carrier.TraceParent(), persistedTP)
	}
}
