package events_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type recordingPgxTx struct {
	pgx.Tx
	execCount int
	lastSQL   string
	lastArgs  []any
}

func (r *recordingPgxTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.execCount++
	r.lastSQL = sql
	r.lastArgs = args
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func TestTxPublisherZeroSubscribersSkipsRiverEnqueue(t *testing.T) {
	t.Parallel()

	recTx := &recordingPgxTx{}
	tx := raw.NewTx(recTx)
	enq := &jobstest.FakeEnqueuer{}
	reg := events.NewSubscriberRegistry()
	reg.Register(events.Subscriber{
		Name:         "unrelated.sub",
		EventTypes:   []string{"billing.invoice.paid.v1"},
		HandleEffect: func(context.Context, events.StoredEvent) error { return nil },
	})

	pub := events.NewTxPublisher(enq, reg)
	teamID := uuid.NewV7()
	if err := pub.PublishTx(t.Context(), tx, events.Envelope{
		Source:  "domains/iam",
		Type:    "iam.team.created.v1",
		TeamID:  teamID,
		Subject: teamID.String(),
		Data:    map[string]string{"slug": "acme"},
	}); err != nil {
		t.Fatalf("PublishTx failed: %v", err)
	}

	if recTx.execCount != 1 {
		t.Fatalf("sys_domain_events insert count = %d, want 1", recTx.execCount)
	}
	if len(enq.Items) != 0 {
		t.Fatalf("expected 0 enqueued River jobs when 0 subscribers match, got %d", len(enq.Items))
	}
}

func TestTxPublisherCapturesTraceparentAndInlinePayload(t *testing.T) {
	t.Parallel()

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	wantReqID := telemetry.NewRequestID().String()
	spanCtx, span := tp.Tracer("iam").Start(telemetry.WithRequestID(t.Context(), wantReqID), "create_team")
	defer span.End()

	recTx := &recordingPgxTx{}
	tx := raw.NewTx(recTx)
	enq := &jobstest.FakeEnqueuer{}
	reg := events.NewSubscriberRegistry()
	reg.Register(events.Subscriber{
		Name:       "audit.recorder",
		EventTypes: []string{"iam.team.created.v1"},
		HandleTx:   func(context.Context, db.Tx, events.StoredEvent) error { return nil },
	})
	reg.Register(events.Subscriber{
		Name:         "billing.sync",
		EventTypes:   []string{"iam.team.created.v1"},
		Queue:        "billing_events",
		HandleEffect: func(context.Context, events.StoredEvent) error { return nil },
	})

	pub := events.NewTxPublisher(enq, reg)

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

	if !strings.Contains(recTx.lastSQL, "traceparent") || !strings.Contains(recTx.lastSQL, "request_id") {
		t.Fatalf("expected INSERT SQL to persist traceparent and request_id columns, got: %s", recTx.lastSQL)
	}
	if len(recTx.lastArgs) != 9 {
		t.Fatalf("expected 9 SQL parameters, got %d", len(recTx.lastArgs))
	}
	persistedTP, _ := recTx.lastArgs[6].(string)
	if !strings.Contains(persistedTP, span.SpanContext().TraceID().String()) {
		t.Fatalf("persisted traceparent %q missing active TraceID %s", persistedTP, span.SpanContext().TraceID())
	}
	persistedReqID, _ := recTx.lastArgs[7].(string)
	if persistedReqID != wantReqID {
		t.Fatalf("persisted request_id = %q, want %q", persistedReqID, wantReqID)
	}

	if len(enq.Items) != 2 {
		t.Fatalf("enqueued items = %d, want 2", len(enq.Items))
	}
	deliver0, ok0 := enq.Items[0].Args.(events.DeliverEventJobArgs)
	deliver1, ok1 := enq.Items[1].Args.(events.DeliverEventJobArgs)
	if !ok0 || !ok1 {
		t.Fatalf("expected events.DeliverEventJobArgs, got %T and %T", enq.Items[0].Args, enq.Items[1].Args)
	}
	if enq.Items[0].Opts.Queue != events.DefaultQueue || enq.Items[1].Opts.Queue != "billing_events" {
		t.Fatalf("unexpected queues: %q, %q", enq.Items[0].Opts.Queue, enq.Items[1].Opts.Queue)
	}
	if deliver1.ConsumerName != "billing.sync" || string(deliver1.Payload) != `{"slug":"acme"}` {
		t.Fatalf("unexpected deliver1 job args: %+v", deliver1)
	}
	if deliver0.Source != "domains/iam" || deliver0.Subject != teamID.String() || deliver0.OccurredAt.IsZero() || deliver0.TraceParent != persistedTP || deliver0.RequestID != wantReqID {
		t.Fatalf("unexpected event metadata in DeliverEventJobArgs: %+v", deliver0)
	}
	if string(deliver0.Payload) != `{"slug":"acme"}` {
		t.Fatalf("inline payload = %q, want %q", deliver0.Payload, `{"slug":"acme"}`)
	}
	if _, err := json.Marshal(deliver0); err != nil {
		t.Fatalf("encoding/json Marshal(DeliverEventJobArgs) failed: %v", err)
	}
}

func TestTxPublisherLargePayloadOmitsInlinePayload(t *testing.T) {
	t.Parallel()

	recTx := &recordingPgxTx{}
	tx := raw.NewTx(recTx)
	enq := &jobstest.FakeEnqueuer{}
	reg := events.NewSubscriberRegistry()
	reg.Register(events.Subscriber{
		Name:       "audit.recorder",
		EventTypes: []string{"iam.team.created.v1"},
		HandleTx:   func(context.Context, db.Tx, events.StoredEvent) error { return nil },
	})

	pub := events.NewTxPublisher(enq, reg)
	teamID := uuid.NewV7()
	largeText := strings.Repeat("x", events.MaxInlinePayloadBytes+1000)
	if err := pub.PublishTx(t.Context(), tx, events.Envelope{
		Source:  "domains/iam",
		Type:    "iam.team.created.v1",
		TeamID:  teamID,
		Subject: teamID.String(),
		Data:    map[string]string{"blob": largeText},
	}); err != nil {
		t.Fatalf("PublishTx failed: %v", err)
	}

	if len(enq.Items) != 1 {
		t.Fatalf("enqueued items = %d, want 1", len(enq.Items))
	}
	deliver, ok := enq.Items[0].Args.(events.DeliverEventJobArgs)
	if !ok {
		t.Fatalf("expected events.DeliverEventJobArgs, got %T", enq.Items[0].Args)
	}
	if len(deliver.Payload) != 0 {
		t.Fatalf("expected large payload (> %d bytes) to omit inline Payload, got %d bytes", events.MaxInlinePayloadBytes, len(deliver.Payload))
	}
	persistedPayload, _ := recTx.lastArgs[8].([]byte)
	if len(persistedPayload) <= events.MaxInlinePayloadBytes {
		t.Fatalf("expected full payload in sys_domain_events, got %d bytes", len(persistedPayload))
	}
}

func TestTxPublisherWithClockAndDeliverWorker(t *testing.T) {
	t.Parallel()

	fixedTime := time.Date(2026, 12, 3, 15, 30, 0, 0, time.UTC)
	recTx := &recordingPgxTx{}
	tx := raw.NewTx(recTx)
	enq := &jobstest.FakeEnqueuer{}
	reg := events.NewSubscriberRegistry()
	reg.Register(events.Subscriber{
		Name:         "demo.consumer",
		EventTypes:   []string{"demo.created.v1"},
		HandleEffect: func(context.Context, events.StoredEvent) error { return nil },
	})

	pub := events.NewTxPublisher(enq, reg, events.WithPublisherClock(func() time.Time { return fixedTime }))
	teamID := uuid.NewV7()
	if err := pub.PublishTx(t.Context(), tx, events.Envelope{
		Source:  "domains/demo",
		Type:    "demo.created.v1",
		TeamID:  teamID,
		Subject: teamID.String(),
		Data:    map[string]string{"ok": "yes"},
	}); err != nil {
		t.Fatalf("PublishTx failed: %v", err)
	}

	persistedTime, ok := recTx.lastArgs[5].(time.Time)
	if !ok || !persistedTime.Equal(fixedTime) {
		t.Fatalf("persisted occurred_at = %v, want %v", recTx.lastArgs[5], fixedTime)
	}
	deliver, ok := enq.Items[0].Args.(events.DeliverEventJobArgs)
	if !ok || !deliver.OccurredAt.Equal(fixedTime) {
		t.Fatalf("DeliverEventJobArgs.OccurredAt = %v, want %v", deliver.OccurredAt, fixedTime)
	}

	// Verify DeliverEventJobArgs declares Policy-on-Type defaults.
	policy := deliver.InsertPolicy()
	if policy.Queue != events.DefaultQueue || policy.MaxAttempts != events.DefaultDeliverMaxAttempts {
		t.Fatalf("DeliverEventJobArgs.InsertPolicy() = %+v, want queue=%q maxAttempts=%d", policy, events.DefaultQueue, events.DefaultDeliverMaxAttempts)
	}

	// DeliverWorker must fail closed when constructed with nil transactor.
	nilWorker := events.NewDeliverWorker(nil, reg)
	if got := nilWorker.Timeout(); got != events.DefaultDeliverTimeout {
		t.Fatalf("default Timeout() = %v, want %v", got, events.DefaultDeliverTimeout)
	}
	if got := nilWorker.MaxAttempts(); got != events.DefaultDeliverMaxAttempts {
		t.Fatalf("default MaxAttempts() = %d, want %d", got, events.DefaultDeliverMaxAttempts)
	}
	if err := nilWorker.Handle(t.Context(), jobs.Job[events.DeliverEventJobArgs]{Args: deliver}); !errors.Is(err, events.ErrDeliverWorkerNotConfigured) {
		t.Fatalf("DeliverWorker.Handle(nil transactor) err = %v, want ErrDeliverWorkerNotConfigured", err)
	}

	stub := newInboxPgxStub(events.StoredEvent{ID: deliver.EventID, TeamID: teamID})
	runner := &stubTransactor{pgxStub: stub}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	customW := events.NewDeliverWorker(
		runner,
		reg,
		events.WithDeliverTimeout(12*time.Second),
		events.WithDeliverMaxAttempts(7),
		events.WithDeliverLogger(logger),
	)
	if got := customW.Timeout(); got != 12*time.Second || customW.MaxAttempts() != 7 {
		t.Fatalf("custom Timeout/MaxAttempts = (%v, %d), want (12s, 7)", got, customW.MaxAttempts())
	}
	if err := customW.Handle(t.Context(), jobs.Job[events.DeliverEventJobArgs]{Args: deliver}); err != nil {
		t.Fatalf("DeliverWorker.Handle failed: %v", err)
	}
	if !strings.Contains(logBuf.String(), "domain_event_delivered") || !strings.Contains(logBuf.String(), "demo.consumer") {
		t.Fatalf("expected structured delivery log, got: %s", logBuf.String())
	}

	jobReg := jobs.NewRegistry()
	events.RegisterDeliverTask(jobReg, jobs.Queue{}, runner, reg, events.WithDeliverTimeout(15*time.Second), events.WithDeliverLogger(logger))
	if err := jobReg.Validate(10 * time.Minute); err != nil {
		t.Fatalf("RegisterDeliverTask failed Registry.Validate: %v", err)
	}
	if executed, err := jobstest.Drain(t.Context(), jobReg, enq, 10); err != nil || executed != 1 {
		t.Fatalf("jobstest.Drain(DeliverEventJobArgs) = (%d, %v), want (1, nil)", executed, err)
	}
}

func TestTxPublisherFailClosedWhenMisconfigured(t *testing.T) {
	t.Parallel()

	teamID := uuid.NewV7()
	env := events.Envelope{
		Source:  "domains/iam",
		Type:    "iam.team.created.v1",
		TeamID:  teamID,
		Subject: teamID.String(),
		Data:    map[string]string{"slug": "acme"},
	}

	for name, pub := range map[string]*events.TxPublisher{
		"nil_enqueuer":    events.NewTxPublisher(nil, events.NewSubscriberRegistry()),
		"nil_subscribers": events.NewTxPublisher(&jobstest.FakeEnqueuer{}, nil),
		"both_nil":        events.NewTxPublisher(nil, nil),
	} {
		recTx := &recordingPgxTx{}
		err := pub.PublishTx(t.Context(), raw.NewTx(recTx), env)
		if !errors.Is(err, events.ErrPublisherNotConfigured) {
			t.Fatalf("%s PublishTx err = %v, want ErrPublisherNotConfigured", name, err)
		}
		if recTx.execCount != 0 {
			t.Fatalf("%s PublishTx executed %d SQL statements before failing closed, want 0", name, recTx.execCount)
		}

		globalEnv := env
		globalEnv.TeamID = uuid.Nil()
		err = pub.PublishGlobalTx(t.Context(), raw.NewGlobalTx(recTx), globalEnv)
		if !errors.Is(err, events.ErrPublisherNotConfigured) {
			t.Fatalf("%s PublishGlobalTx err = %v, want ErrPublisherNotConfigured", name, err)
		}
	}
}

func TestDeliverWorkerOnDiscardLogsAndRecordsMetric(t *testing.T) {
	t.Parallel()

	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	reg := events.NewSubscriberRegistry()
	permErr := errors.New("permanent downstream rejection")
	reg.Register(events.Subscriber{
		Name:       "failing.consumer",
		EventTypes: []string{"demo.failed.v1"},
		HandleEffect: func(context.Context, events.StoredEvent) error {
			return jobs.Cancel(permErr)
		},
	})

	teamID := uuid.NewV7()
	eventID := uuid.NewV7()
	stub := newInboxPgxStub(events.StoredEvent{ID: eventID, TeamID: teamID})
	runner := &stubTransactor{pgxStub: stub}
	enq := &jobstest.FakeEnqueuer{}
	pub := events.NewTxPublisher(enq, reg)
	if err := pub.PublishTx(t.Context(), raw.NewTx(stub), events.Envelope{
		ID:      eventID,
		Source:  "domains/demo",
		Type:    "demo.failed.v1",
		TeamID:  teamID,
		Subject: teamID.String(),
		Data:    map[string]string{"k": "v"},
	}); err != nil {
		t.Fatalf("PublishTx failed: %v", err)
	}

	jobReg := jobs.NewRegistry()
	events.RegisterDeliverTask(
		jobReg,
		jobs.Queue{},
		runner,
		reg,
		events.WithDeliverLogger(logger),
		events.WithDeliverMeterProvider(mp),
	)
	if err := jobReg.Validate(10 * time.Minute); err != nil {
		t.Fatalf("Registry.Validate failed: %v", err)
	}

	executed, err := jobstest.Drain(t.Context(), jobReg, enq, 10)
	if executed != 1 || !jobs.IsCancel(err) {
		t.Fatalf("Drain = (%d, %v), want (1, Cancel)", executed, err)
	}
	if !strings.Contains(logBuf.String(), `"level":"ERROR"`) ||
		!strings.Contains(logBuf.String(), `"msg":"domain_event_delivery_discarded"`) ||
		!strings.Contains(logBuf.String(), `"consumer_name":"failing.consumer"`) {
		t.Fatalf("expected structured ERROR discard log, got: %s", logBuf.String())
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var discardedCount int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "events.deliver.discarded" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						discardedCount += dp.Value
					}
				}
			}
		}
	}
	if discardedCount != 1 {
		t.Fatalf("events.deliver.discarded = %d, want 1", discardedCount)
	}
}
