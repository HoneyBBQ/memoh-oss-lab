package flags_test

import (
	"testing"
	"uuid"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestStoreKillSwitchOverridesAllowlistAndRollout(t *testing.T) {
	t.Parallel()

	whitelistedTeam := uuid.NewV7()
	store := flags.NewStore([]flags.Rule{
		{
			Key:            "llm.streaming_v2",
			Enabled:        false,
			AllowTeamIDs:   []uuid.UUID{whitelistedTeam},
			RolloutBasisPt: 10000,
		},
	})

	ctx := t.Context()
	if got := store.Bool(ctx, "llm.streaming_v2", whitelistedTeam, true); got {
		t.Fatalf("expected global kill switch (Enabled: false) to return false even for whitelisted team and defaultVal=true")
	}
	if got := store.Bool(ctx, "unknown.flag", whitelistedTeam, true); !got {
		t.Fatalf("expected missing flag key to fall back to defaultVal=true")
	}
	if got := store.Bool(ctx, "unknown.flag", whitelistedTeam, false); got {
		t.Fatalf("expected missing flag key to fall back to defaultVal=false")
	}
}

func TestStoreAllowTeamIDsWhitelist(t *testing.T) {
	t.Parallel()

	allowedTeam := uuid.NewV7()
	otherTeam := uuid.NewV7()

	store := flags.NewStore([]flags.Rule{
		{
			Key:            "billing.enterprise_invoice",
			Enabled:        true,
			AllowTeamIDs:   []uuid.UUID{allowedTeam},
			RolloutBasisPt: 0,
		},
	})

	ctx := t.Context()
	if !store.Bool(ctx, "billing.enterprise_invoice", allowedTeam, false) {
		t.Fatalf("expected whitelisted team to evaluate true when rollout_basis_pt=0")
	}
	if store.Bool(ctx, "billing.enterprise_invoice", otherTeam, true) {
		t.Fatalf("expected non-whitelisted team to evaluate false when rollout_basis_pt=0")
	}
	if store.Bool(ctx, "billing.enterprise_invoice", uuid.Nil(), false) {
		t.Fatalf("expected nil teamID to evaluate false when rollout_basis_pt=0")
	}
}

func TestStoreDeterministicBucketingAndIndependentSalt(t *testing.T) {
	t.Parallel()

	store := flags.NewStore([]flags.Rule{
		{
			Key:            "exp.alpha_planner",
			Enabled:        true,
			RolloutBasisPt: 5000, // 50%
		},
		{
			Key:            "exp.beta_retriever",
			Enabled:        true,
			RolloutBasisPt: 5000, // 50%
		},
	})

	ctx := t.Context()
	const sampleTeams = 400
	alphaHits := 0
	differingDecisions := 0

	for range sampleTeams {
		teamID := uuid.NewV7()
		first := store.Bool(ctx, "exp.alpha_planner", teamID, false)

		// Verify deterministic stickiness across repeated calls for the same team_id.
		for range 10 {
			if again := store.Bool(ctx, "exp.alpha_planner", teamID, false); again != first {
				t.Fatalf("non-deterministic rollout result for team %s", teamID)
			}
		}
		if first {
			alphaHits++
		}

		beta := store.Bool(ctx, "exp.beta_retriever", teamID, false)
		if first != beta {
			differingDecisions++
		}
	}

	// 50% of 400 has mean 200, stddev 10; [140, 260] is >6 sigma safe against flake.
	if alphaHits < 140 || alphaHits > 260 {
		t.Fatalf("unexpected 50%% rollout count: got %d/%d", alphaHits, sampleTeams)
	}
	// Independent per-flag salt must prevent identical cohort assignment across distinct flags.
	if differingDecisions == 0 || differingDecisions == sampleTeams {
		t.Fatalf("expected cross-flag independent bucketing, got differingDecisions=%d/%d", differingDecisions, sampleTeams)
	}
}

func TestStoreRecordsEvaluationsOnWideEvent(t *testing.T) {
	t.Parallel()

	teamID := uuid.NewV7()
	store := flags.NewStore([]flags.Rule{
		{
			Key:            "iam.passkey_v2",
			Enabled:        true,
			RolloutBasisPt: 10000,
		},
		{
			Key:     "iam.legacy_magic_link",
			Enabled: false,
		},
	})

	ctx, we := telemetry.NewWideEvent(t.Context())
	if !store.Bool(ctx, "iam.passkey_v2", teamID, false) {
		t.Fatalf("expected iam.passkey_v2 to evaluate true")
	}
	if store.Bool(ctx, "iam.legacy_magic_link", teamID, true) {
		t.Fatalf("expected iam.legacy_magic_link to evaluate false")
	}

	_, recordedFlags := we.Snapshot()
	if recordedFlags["iam.passkey_v2"] != true {
		t.Fatalf("expected WideEvent flag iam.passkey_v2=true, got %#v", recordedFlags)
	}
	if recordedFlags["iam.legacy_magic_link"] != false {
		t.Fatalf("expected WideEvent flag iam.legacy_magic_link=false, got %#v", recordedFlags)
	}
}

func TestStoreRecordsFeatureFlagEvaluationSpanEvent(t *testing.T) {
	t.Parallel()

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	teamID := uuid.NewV7()
	store := flags.NewStore([]flags.Rule{
		{
			Key:            "iam.passkey_v2",
			Enabled:        true,
			RolloutBasisPt: 10000,
		},
	})

	ctx, span := tp.Tracer("test").Start(t.Context(), "evaluate_flags")
	got := store.Bool(ctx, "iam.passkey_v2", teamID, false)
	span.End()

	if !got {
		t.Fatal("expected iam.passkey_v2 to evaluate true")
	}

	spans := memExp.GetSpans()
	if len(spans) != 1 || len(spans[0].Events) != 1 {
		t.Fatalf("expected 1 span with 1 event, got %+v", spans)
	}
	ev := spans[0].Events[0]
	if ev.Name != "feature_flag.evaluation" {
		t.Fatalf("event name = %q, want feature_flag.evaluation", ev.Name)
	}

	attrs := make(map[attribute.Key]attribute.Value, len(ev.Attributes))
	for _, kv := range ev.Attributes {
		attrs[kv.Key] = kv.Value
	}
	if attrs["feature_flag.key"].AsString() != "iam.passkey_v2" {
		t.Fatalf("feature_flag.key = %q, want iam.passkey_v2", attrs["feature_flag.key"].AsString())
	}
	if !attrs["feature_flag.result.value"].AsBool() {
		t.Fatalf("feature_flag.result.value = %v, want true", attrs["feature_flag.result.value"].AsBool())
	}
}
