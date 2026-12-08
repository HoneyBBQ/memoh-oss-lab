package shared_test

import (
	"testing"
	"time"
	"uuid"

	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestSecurityRecorderPopulatesRequestAndTraceIDs(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	secRepo := iamtest.NewSecurityEventRepo()
	pub := &eventstest.FakePublisher{}
	rec := shared.NewSecurityRecorder(secRepo, pub, pub, nil, nil, shared.NewClock(func() time.Time { return now }))

	reqID := telemetry.NewRequestID().String()
	traceID, err := trace.TraceIDFromHex("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	spanID, err := trace.SpanIDFromHex("0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	ctx := telemetry.WithRequestID(t.Context(), reqID)
	ctx = trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	}))

	if recErr := rec.RecordEvent(ctx, nil, ports.AuthSecurityEvent{
		ID:         uuid.NewV7(),
		OccurredAt: now,
		ActorType:  shared.SecurityActorCustomer,
		Action:     shared.AuditPasswordLogin,
		TargetType: shared.AuditTargetUser,
		TargetID:   "usr_1",
		Outcome:    shared.SecurityOutcomeSuccess,
	}); recErr != nil {
		t.Fatal(recErr)
	}

	explicitReq := "req_explicit_01"
	explicitTrace := "fedcba9876543210fedcba9876543210"
	if recErr := rec.RecordEvent(ctx, nil, ports.AuthSecurityEvent{
		ID:         uuid.NewV7(),
		OccurredAt: now,
		ActorType:  shared.SecurityActorCustomer,
		Action:     shared.AuditPasswordLogin,
		TargetType: shared.AuditTargetUser,
		TargetID:   "usr_2",
		Outcome:    shared.SecurityOutcomeSuccess,
		RequestID:  explicitReq,
		TraceID:    explicitTrace,
	}); recErr != nil {
		t.Fatal(recErr)
	}

	evts := secRepo.Events()
	if len(evts) != 2 {
		t.Fatalf("got %d security events, want 2", len(evts))
	}
	if evts[0].RequestID != reqID || evts[0].TraceID != traceID.String() {
		t.Fatalf("auto-populated event IDs = (%q, %q), want (%q, %q)", evts[0].RequestID, evts[0].TraceID, reqID, traceID.String())
	}
	if evts[1].RequestID != explicitReq || evts[1].TraceID != explicitTrace {
		t.Fatalf("explicit event IDs overwritten = (%q, %q), want (%q, %q)", evts[1].RequestID, evts[1].TraceID, explicitReq, explicitTrace)
	}

	teamID := public.NewTeamID()
	actorID := public.NewUserID()
	if auditErr := rec.RecordTeamAudit(ctx, dbtest.FakeTx(), teamID, actorID, shared.AuditTeamUpdate, shared.AuditTargetTeam, teamID.String(), nil); auditErr != nil {
		t.Fatal(auditErr)
	}
	published := pub.Snapshot()
	if len(published) != 1 {
		t.Fatalf("got %d published outbox events, want 1", len(published))
	}
	payload, ok := published[0].Data.(public.TeamAuditRecordedV1)
	if !ok {
		t.Fatalf("published payload type = %T, want TeamAuditRecordedV1", published[0].Data)
	}
	if payload.RequestID != reqID || payload.TraceID != traceID.String() {
		t.Fatalf("TeamAuditRecordedV1 IDs = (%q, %q), want (%q, %q)", payload.RequestID, payload.TraceID, reqID, traceID.String())
	}
}
