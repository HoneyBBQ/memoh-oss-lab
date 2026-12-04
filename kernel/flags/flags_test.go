package flags_test

import (
	"errors"
	"testing"
	"time"
	"uuid"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestStoreKillSwitchOverridesAllowlistAndRollout(t *testing.T) {
	t.Parallel()

	whitelistedTeam := uuid.NewV7()
	store := flags.NewStore([]flags.Rule{
		{
			Key:            "llm.streaming",
			Enabled:        false,
			AllowTeamIDs:   []uuid.UUID{whitelistedTeam},
			RolloutBasisPt: 10000,
		},
	})

	ctx := t.Context()
	if got := store.Bool(ctx, "llm.streaming", whitelistedTeam, true); got {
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
			Key:            "iam.passkey_login",
			Enabled:        true,
			RolloutBasisPt: 10000,
		},
		{
			Key:     "iam.legacy_magic_link",
			Enabled: false,
		},
	})

	ctx, we := telemetry.NewWideEvent(t.Context())
	if !store.Bool(ctx, "iam.passkey_login", teamID, false) {
		t.Fatalf("expected iam.passkey_login to evaluate true")
	}
	if store.Bool(ctx, "iam.legacy_magic_link", teamID, true) {
		t.Fatalf("expected iam.legacy_magic_link to evaluate false")
	}

	_, recordedFlags := we.Snapshot()
	if recordedFlags["iam.passkey_login"] != true {
		t.Fatalf("expected WideEvent flag iam.passkey_login=true, got %#v", recordedFlags)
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
			Key:            "iam.passkey_login",
			Enabled:        true,
			RolloutBasisPt: 10000,
		},
	})

	ctx, span := tp.Tracer("test").Start(t.Context(), "evaluate_flags")
	got := store.Bool(ctx, "iam.passkey_login", teamID, false)
	span.End()

	if !got {
		t.Fatal("expected iam.passkey_login to evaluate true")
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
	if attrs["feature_flag.key"].AsString() != "iam.passkey_login" {
		t.Fatalf("feature_flag.key = %q, want iam.passkey_login", attrs["feature_flag.key"].AsString())
	}
	if !attrs["feature_flag.result.value"].AsBool() {
		t.Fatalf("feature_flag.result.value = %v, want true", attrs["feature_flag.result.value"].AsBool())
	}
}

func TestStoreStringHotReplaceAndSnapshotIsolation(t *testing.T) {
	t.Parallel()
	value := "WAITLIST"
	store := flags.NewStore([]flags.Rule{{Key: "admission", StringValue: &value}})
	value = "changed by caller"
	if got := store.String(t.Context(), "admission", "OPEN"); got != "WAITLIST" {
		t.Fatalf("Store.String read caller mutation: %q", got)
	}
	*store.Rules()["admission"].StringValue = "changed by inspector"
	if got := store.String(t.Context(), "admission", "OPEN"); got != "WAITLIST" {
		t.Fatalf("Store.String read inspector mutation: %q", got)
	}
	store.Replace([]flags.Rule{{Key: "admission", StringValue: new("INVITE_ONLY")}})
	if got := store.String(t.Context(), "admission", "OPEN"); got != "INVITE_ONLY" {
		t.Fatalf("Store.String did not read the hot replacement: %q", got)
	}
	if got := store.String(t.Context(), "missing", "OPEN"); got != "OPEN" {
		t.Fatalf("Store.String fallback = %q, want OPEN", got)
	}
}

func TestRegistryValidationAndRejectsWildKeys(t *testing.T) {
	t.Parallel()

	reg := flags.NewRegistry()
	err := reg.Register(
		flags.Definition{
			Key:            "iam.team_creation.paused",
			Kind:           flags.KindKillSwitch,
			Scope:          flags.ScopeGlobal,
			DefaultEnabled: false,
			ClientVisible:  true,
		},
		flags.Definition{
			Key:                 "ui.new_composer",
			Kind:                flags.KindRelease,
			Scope:               flags.ScopeUser,
			DefaultEnabled:      true,
			DefaultRolloutPt:    500,
			ClientVisible:       true,
			DefaultExpiresAfter: 30 * 24 * time.Hour,
		},
	)
	if err != nil {
		t.Fatalf("Register valid definitions failed: %v", err)
	}

	// Duplicate key must fail.
	if err := reg.Register(flags.Definition{
		Key:   "iam.team_creation.paused",
		Kind:  flags.KindKillSwitch,
		Scope: flags.ScopeGlobal,
	}); !errors.Is(err, flags.ErrInvalidFlagRule) {
		t.Fatalf("expected duplicate definition error, got %v", err)
	}

	// Release without DefaultExpiresAfter must fail.
	if err := reg.Register(flags.Definition{
		Key:   "bad.release",
		Kind:  flags.KindRelease,
		Scope: flags.ScopeTeam,
	}); !errors.Is(err, flags.ErrInvalidFlagRule) {
		t.Fatalf("expected missing DefaultExpiresAfter error, got %v", err)
	}

	// Global with partial rollout must fail.
	if err := reg.Register(flags.Definition{
		Key:              "bad.global",
		Kind:             flags.KindKillSwitch,
		Scope:            flags.ScopeGlobal,
		DefaultRolloutPt: 5000,
	}); !errors.Is(err, flags.ErrInvalidFlagRule) {
		t.Fatalf("expected invalid global rollout error, got %v", err)
	}

	// Unregistered wild key must be rejected by ValidateRule.
	if _, err := reg.ValidateRule(flags.Rule{
		Key:     "wild.unregistered.flag",
		Kind:    flags.KindKillSwitch,
		Scope:   flags.ScopeGlobal,
		Enabled: true,
	}); !errors.Is(err, flags.ErrUnknownFlagKey) {
		t.Fatalf("expected ErrUnknownFlagKey, got %v", err)
	}

	// Release rule without ExpiresAt must fail.
	if _, err := reg.ValidateRule(flags.Rule{
		Key:            "ui.new_composer",
		Kind:           flags.KindRelease,
		Scope:          flags.ScopeUser,
		Enabled:        true,
		RolloutBasisPt: 1000,
	}); !errors.Is(err, flags.ErrInvalidFlagRule) {
		t.Fatalf("expected ErrInvalidFlagRule for release without expires_at, got %v", err)
	}
}

func TestStoreFourTierEvaluationSegmentsExpiryAndClientFlags(t *testing.T) {
	t.Parallel()

	reg := flags.NewRegistry()
	reg.MustRegister(
		flags.Definition{
			Key:            "iam.team_creation.paused",
			Kind:           flags.KindKillSwitch,
			Scope:          flags.ScopeGlobal,
			DefaultEnabled: false,
			ClientVisible:  true,
		},
		flags.Definition{
			Key:                 "exp.team_feature",
			Kind:                flags.KindRelease,
			Scope:               flags.ScopeTeam,
			DefaultEnabled:      false,
			ClientVisible:       true,
			DefaultExpiresAfter: 7 * 24 * time.Hour,
		},
		flags.Definition{
			Key:                 "exp.expired_release",
			Kind:                flags.KindRelease,
			Scope:               flags.ScopeTeam,
			DefaultEnabled:      true,
			DefaultRolloutPt:    10000,
			ClientVisible:       true,
			DefaultExpiresAfter: 24 * time.Hour,
		},
		flags.Definition{
			Key:            "ops.internal_only",
			Kind:           flags.KindKillSwitch,
			Scope:          flags.ScopeGlobal,
			DefaultEnabled: true,
			ClientVisible:  false,
		},
	)

	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	blockedUser := uuid.NewV7()
	allowedUser := uuid.NewV7()
	segmentTeam := uuid.NewV7()
	blockedTeam := uuid.NewV7()
	otherTeam := uuid.NewV7()

	store := flags.NewStoreWithRegistry(
		reg,
		[]flags.Rule{
			{
				Key:            "exp.team_feature",
				Kind:           flags.KindRelease,
				Scope:          flags.ScopeTeam,
				Enabled:        true,
				Segments:       []string{"internal"},
				AllowTeamIDs:   []uuid.UUID{blockedTeam}, // Deny must beat Allow!
				BlockTeamIDs:   []uuid.UUID{blockedTeam},
				AllowUserIDs:   []uuid.UUID{allowedUser},
				BlockUserIDs:   []uuid.UUID{blockedUser},
				RolloutBasisPt: 0,
				ClientVisible:  true,
				ExpiresAt:      &future,
			},
			{
				Key:            "exp.expired_release",
				Kind:           flags.KindRelease,
				Scope:          flags.ScopeTeam,
				Enabled:        true,
				RolloutBasisPt: 10000,
				ClientVisible:  true,
				ExpiresAt:      &past,
			},
			{
				Key:            "ops.internal_only",
				Kind:           flags.KindKillSwitch,
				Scope:          flags.ScopeGlobal,
				Enabled:        true,
				RolloutBasisPt: 10000,
				ClientVisible:  false,
			},
		},
		[]flags.Segment{
			{
				Key:     "internal",
				TeamIDs: []uuid.UUID{segmentTeam, blockedTeam},
				UserIDs: []uuid.UUID{blockedUser}, // Deny must beat Segment!
			},
		},
	)
	store.SetNowFunc(func() time.Time { return now })

	// Auth context user & team resolution:
	ctxBlockedUser := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialSession,
		ActorID:        blockedUser,
		TeamID:         segmentTeam,
	})
	if store.Bool(ctxBlockedUser, "exp.team_feature", uuid.Nil(), true) {
		t.Fatal("expected block_user_ids to override segment team match")
	}

	ctxBlockedTeam := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialSession,
		ActorID:        allowedUser,
		TeamID:         blockedTeam,
	})
	if store.Bool(ctxBlockedTeam, "exp.team_feature", uuid.Nil(), true) {
		t.Fatal("expected block_team_ids to override allow_user_ids and allow_team_ids")
	}

	ctxSegmentTeam := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialSession,
		ActorID:        uuid.NewV7(),
		TeamID:         segmentTeam,
	})
	if !store.Bool(ctxSegmentTeam, "exp.team_feature", uuid.Nil(), false) {
		t.Fatal("expected segment team_ids match to evaluate true")
	}

	// Team API key actor_id is NOT a user_id, so UserID must not match AllowUserIDs.
	ctxTeamKey := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneMachine,
		CredentialKind: authctx.CredentialTeamAPIKey,
		ActorID:        allowedUser,
		TeamID:         otherTeam,
	})
	if store.Bool(ctxTeamKey, "exp.team_feature", uuid.Nil(), true) {
		t.Fatal("expected CredentialTeamAPIKey ActorID not to be treated as UserID")
	}

	// Expired RELEASE evaluates false even with rollout=10000.
	if store.Bool(ctxSegmentTeam, "exp.expired_release", uuid.Nil(), true) {
		t.Fatal("expected expired RELEASE flag to evaluate false")
	}

	// EvaluateClientFlags returns ONLY client_visible=true non-expired flags (including registry defaults).
	clientFlags := store.EvaluateClientFlags(ctxSegmentTeam)
	if len(clientFlags) != 2 {
		t.Fatalf("expected 2 client_visible non-expired flags, got %+v", clientFlags)
	}
	if clientFlags["iam.team_creation.paused"] != false {
		t.Fatalf("expected iam.team_creation.paused=false from registry default, got %+v", clientFlags)
	}
	if clientFlags["exp.team_feature"] != true {
		t.Fatalf("expected exp.team_feature=true for segment team, got %+v", clientFlags)
	}
	if _, hasExpired := clientFlags["exp.expired_release"]; hasExpired {
		t.Fatalf("expired flag must be excluded from EvaluateClientFlags: %+v", clientFlags)
	}
	if _, hasInternal := clientFlags["ops.internal_only"]; hasInternal {
		t.Fatalf("client_visible=false flag must be excluded from EvaluateClientFlags: %+v", clientFlags)
	}
}

func TestConfigDefaultPrecedenceOverStaticRegistryDefaults(t *testing.T) {
	t.Parallel()

	reg := flags.NewRegistry()
	staticOpen := "OPEN"
	reg.MustRegister(
		flags.Definition{
			Key:                "iam.registration.mode",
			Kind:               flags.KindAdmissionGate,
			Scope:              flags.ScopeGlobal,
			DefaultEnabled:     true,
			DefaultStringValue: &staticOpen,
			DefaultRolloutPt:   flags.MaxRolloutBasisPoints,
			ClientVisible:      true,
		},
		flags.Definition{
			Key:              "billing.payments.paused",
			Kind:             flags.KindKillSwitch,
			Scope:            flags.ScopeGlobal,
			DefaultEnabled:   false,
			DefaultRolloutPt: flags.MaxRolloutBasisPoints,
			ClientVisible:    true,
		},
	)

	// Empty DB snapshot: YAML/runtime defaults passed by caller MUST beat static registry defaults (P0-07).
	store := flags.NewStoreWithRegistry(reg, nil, nil)
	ctx := t.Context()

	if got := store.String(ctx, "iam.registration.mode", "WAITLIST"); got != "WAITLIST" {
		t.Fatalf("String(iam.registration.mode, WAITLIST) with empty DB snapshot = %q, want WAITLIST", got)
	}
	if got := store.String(ctx, "iam.registration.mode", ""); got != "OPEN" {
		t.Fatalf("String(iam.registration.mode, empty) with empty DB snapshot = %q, want OPEN fallback", got)
	}
	if got := store.Bool(ctx, "billing.payments.paused", uuid.Nil(), true); !got {
		t.Fatalf("Bool(billing.payments.paused, true) with empty DB snapshot = %v, want true", got)
	}
	if got := store.Bool(ctx, "billing.payments.paused", uuid.Nil(), false); got {
		t.Fatalf("Bool(billing.payments.paused, false) with empty DB snapshot = %v, want false", got)
	}

	// Registry.SetDefault updates client-visible discovery defaults and rejects unknown keys.
	if err := reg.SetDefault("unknown.key", true, nil); !errors.Is(err, flags.ErrUnknownFlagKey) {
		t.Fatalf("SetDefault(unknown) err = %v, want ErrUnknownFlagKey", err)
	}
	yamlMode := "WAITLIST"
	if err := reg.SetDefault("iam.registration.mode", true, &yamlMode); err != nil {
		t.Fatalf("SetDefault(iam.registration.mode) failed: %v", err)
	}
	if err := reg.SetDefault("billing.payments.paused", true, nil); err != nil {
		t.Fatalf("SetDefault(billing.payments.paused) failed: %v", err)
	}
	if got := store.EvaluateClientStringFlags(ctx)["iam.registration.mode"]; got != "WAITLIST" {
		t.Fatalf("EvaluateClientStringFlags(iam.registration.mode) = %q, want WAITLIST", got)
	}
	if got := store.EvaluateClientFlags(ctx)["billing.payments.paused"]; !got {
		t.Fatalf("EvaluateClientFlags(billing.payments.paused) = %v, want true", got)
	}

	// Explicit live DB snapshot override ALWAYS wins over both YAML caller defaults and registry defaults.
	dbMode := "INVITE_ONLY"
	store.Replace([]flags.Rule{
		{
			Key:            "iam.registration.mode",
			Kind:           flags.KindAdmissionGate,
			Scope:          flags.ScopeGlobal,
			Enabled:        true,
			StringValue:    &dbMode,
			RolloutBasisPt: flags.MaxRolloutBasisPoints,
			ClientVisible:  true,
		},
		{
			Key:            "billing.payments.paused",
			Kind:           flags.KindKillSwitch,
			Scope:          flags.ScopeGlobal,
			Enabled:        false,
			RolloutBasisPt: flags.MaxRolloutBasisPoints,
			ClientVisible:  true,
		},
	})
	if got := store.String(ctx, "iam.registration.mode", "WAITLIST"); got != "INVITE_ONLY" {
		t.Fatalf("String(iam.registration.mode) with DB override = %q, want INVITE_ONLY", got)
	}
	if got := store.Bool(ctx, "billing.payments.paused", uuid.Nil(), true); got {
		t.Fatalf("Bool(billing.payments.paused) with DB override Enabled=false = %v, want false", got)
	}
	if got := store.EvaluateClientStringFlags(ctx)["iam.registration.mode"]; got != "INVITE_ONLY" {
		t.Fatalf("EvaluateClientStringFlags with DB override = %q, want INVITE_ONLY", got)
	}
	if got := store.EvaluateClientFlags(ctx)["billing.payments.paused"]; got {
		t.Fatalf("EvaluateClientFlags with DB override = %v, want false", got)
	}
}
