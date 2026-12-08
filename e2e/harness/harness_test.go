package harness

import (
	"testing"
	"time"
	"uuid"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
)

func TestParseExplainJSONAndPredicates(t *testing.T) {
	t.Parallel()

	sample := []byte(`[
		{
			"Plan": {
				"Node Type": "Nested Loop",
				"Join Type": "Left",
				"Actual Rows": 1,
				"Actual Loops": 1,
				"Shared Hit Blocks": 14,
				"Shared Read Blocks": 2,
				"Temp Read Blocks": 0,
				"Temp Written Blocks": 0,
				"Plans": [
					{
						"Node Type": "Index Scan",
						"Parent Relationship": "Outer",
						"Relation Name": "iam_sessions",
						"Index Name": "iam_sessions_token_sha256_key",
						"Index Cond": "(token_sha256 = $2)",
						"Actual Rows": 1,
						"Actual Loops": 1,
						"Shared Hit Blocks": 4,
						"Shared Read Blocks": 0
					},
					{
						"Node Type": "Index Scan",
						"Parent Relationship": "Inner",
						"Relation Name": "iam_teams",
						"Index Name": "iam_teams_pkey",
						"Filter": "(id = $0)",
						"Actual Rows": 0.5,
						"Actual Loops": 2,
						"Rows Removed by Filter": 1.5,
						"Rows Removed by Index Recheck": 0.5,
						"Shared Hit Blocks": 10,
						"Shared Read Blocks": 2,
						"Plans": [
							{
								"Node Type": "Result",
								"Parent Relationship": "InitPlan",
								"Subplan Name": "InitPlan 1 (returns $0)",
								"Actual Rows": 1,
								"Actual Loops": 1
							}
						]
					}
				]
			}
		}
	]`)

	plan, err := ParseExplainJSON(sample)
	if err != nil {
		t.Fatalf("ParseExplainJSON failed: %v", err)
	}
	if len(plan.Nodes) != 4 {
		t.Fatalf("flattened node count = %d, want 4", len(plan.Nodes))
	}
	if plan.SharedHitBlocks != 14 || plan.SharedReadBlocks != 2 {
		t.Fatalf("buffers = (hit=%d read=%d), want (14, 2)", plan.SharedHitBlocks, plan.SharedReadBlocks)
	}
	if plan.TotalFilteredRows != 3 {
		t.Fatalf("TotalFilteredRows = %d, want 3 (1.5 * 2 loops)", plan.TotalFilteredRows)
	}
	if plan.TotalRecheckRows != 1 {
		t.Fatalf("TotalRecheckRows = %d, want 1 (0.5 * 2 loops)", plan.TotalRecheckRows)
	}
	if !HasInitPlan(plan) {
		t.Fatal("expected HasInitPlan to be true")
	}
	if HasSubPlan(plan) {
		t.Fatal("expected HasSubPlan to be false")
	}
	if HasBitmapOr(plan) {
		t.Fatal("expected HasBitmapOr to be false")
	}

	AssertNoSeqScan(t, plan)
	AssertMaxBuffers(t, plan, 16)
	AssertZeroTempBlocks(t, plan)
	AssertMaxFilteredRows(t, plan, 3)

	filters := PlanFilters(plan)
	if len(filters) != 1 {
		t.Fatalf("PlanFilters len = %d, want 1 (%v)", len(filters), filters)
	}
	if got := Summary(plan); got == "" {
		t.Fatal("Summary must not be empty")
	}
}

func TestParseExplainJSONErrors(t *testing.T) {
	t.Parallel()

	for _, raw := range [][]byte{
		[]byte(`not-json`),
		[]byte(`[]`),
		[]byte(`[{}]`),
	} {
		if _, err := ParseExplainJSON(raw); err == nil {
			t.Fatalf("expected error for invalid explain JSON %q", string(raw))
		}
	}
}

func TestTableStatsDiffAndBudgetAssertions(t *testing.T) {
	t.Parallel()

	before := map[string]TableStats{
		"public.iam_sessions": {SchemaName: "public", RelName: "iam_sessions", Ins: 10, Upd: 2, Del: 1, HotUpd: 1, SeqScan: 0},
		"public.iam_teams":    {SchemaName: "public", RelName: "iam_teams", Ins: 5, Upd: 0, Del: 0, HotUpd: 0, SeqScan: 1},
	}
	after := map[string]TableStats{
		"public.iam_sessions": {SchemaName: "public", RelName: "iam_sessions", Ins: 10, Upd: 3, Del: 3, HotUpd: 2, SeqScan: 0},
		"public.iam_teams":    {SchemaName: "public", RelName: "iam_teams", Ins: 5, Upd: 0, Del: 0, HotUpd: 0, SeqScan: 1},
		"public.notif_inbox":  {SchemaName: "public", RelName: "notif_inbox", Ins: 2, Upd: 0, Del: 0, HotUpd: 0, SeqScan: 0},
	}

	deltas := DiffTableStats(before, after)
	if len(deltas) != 2 {
		t.Fatalf("DiffTableStats len = %d, want 2 (%+v)", len(deltas), deltas)
	}
	if deltas[0].RelName != "iam_sessions" || deltas[0].TotalWrites() != 3 || deltas[0].HotUpd != 1 {
		t.Fatalf("unexpected iam_sessions delta: %+v", deltas[0])
	}
	if deltas[1].RelName != "notif_inbox" || deltas[1].TotalWrites() != 2 {
		t.Fatalf("unexpected notif_inbox delta: %+v", deltas[1])
	}

	AssertMaxWrites(t, deltas, 5)
	AssertZeroIdleWrites(t, deltas, "iam_sessions", "public.notif_inbox")

	spans := tracetest.SpanStubs{
		{
			Name:                 SpanWithinTeamRead,
			InstrumentationScope: instrumentation.Scope{Name: kernelDBScopeName},
			Attributes:           []attribute.KeyValue{attribute.String("tenant.id", "team-1")},
		},
		{
			Name:                 SpanWithinTeamTx,
			InstrumentationScope: instrumentation.Scope{Name: kernelDBScopeName},
			Attributes:           []attribute.KeyValue{attribute.String("tenant.id", "team-2")},
		},
		{
			Name:                 "pool.acquire",
			InstrumentationScope: instrumentation.Scope{Name: otelPGXScopeName},
		},
		{
			Name:                 "begin",
			InstrumentationScope: instrumentation.Scope{Name: otelPGXScopeName},
		},
		{
			Name:                 "SELECT",
			InstrumentationScope: instrumentation.Scope{Name: otelPGXScopeName},
		},
		{
			Name:                 "UPDATE",
			InstrumentationScope: instrumentation.Scope{Name: otelPGXScopeName},
		},
		{
			Name:                 "commit",
			InstrumentationScope: instrumentation.Scope{Name: otelPGXScopeName},
		},
	}

	snap := BudgetSnapshot{Spans: spans, Before: before, After: after, Deltas: deltas}
	if got := CountTxSpans(spans, SpanWithinTeamRead); got != 1 {
		t.Fatalf("CountTxSpans(WithinTeamRead) = %d, want 1", got)
	}
	if got := snap.TotalTxCount(); got != 2 {
		t.Fatalf("TotalTxCount = %d, want 2", got)
	}
	if got := CountSQLSpans(spans); got != 2 {
		t.Fatalf("CountSQLSpans = %d, want 2", got)
	}
	if ids := snap.TenantIDsInTxSpans(SpanWithinTeamRead); len(ids) != 1 || ids[0] != "team-1" {
		t.Fatalf("TenantIDsInTxSpans = %v, want [team-1]", ids)
	}
	snap.AssertMaxWrites(t, 5)
	snap.AssertZeroIdleWrites(t, "iam_sessions", "notif_inbox")
	snap.AssertMaxTx(t, SpanWithinTeamRead, 1)
	snap.AssertMaxTotalTx(t, 2)
	snap.AssertMaxSQLQueries(t, 2)
	if snap.Summary() == "" {
		t.Fatal("BudgetSnapshot.Summary must not be empty")
	}
}

func TestMemoryMailerSealsAndCapturesAllIAMMailTypesThroughRiver(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	mailer := NewMemoryMailer()
	reg := jobs.NewRegistry()
	jobs.RegisterStandardQueues(reg)
	mailer.RegisterWorker(reg)
	if err := reg.Validate(5 * time.Minute); err != nil {
		t.Fatalf("reg.Validate: %v", err)
	}

	enq := jobstest.NewFakeEnqueuer(reg)
	ctx := t.Context()
	teamID := uuid.NewV7()

	items := make([]jobs.BatchItem, 0, 5)
	it1, err := mailer.PrepareAuthOTP(ctx, iamspi.AuthOTPMail{
		DedupKey: "otp:1", ToEmail: "otp@example.com", Locale: "en-US",
		ExpiresAt: now.Add(10 * time.Minute), Code: crypto.NewBearer("482910"), ValidMinutes: 10,
	})
	if err != nil {
		t.Fatalf("PrepareAuthOTP: %v", err)
	}
	items = append(items, it1)

	it2, err := mailer.PrepareEmailChangeConfirm(ctx, iamspi.EmailChangeConfirmMail{
		DedupKey: "ec:1", ToEmail: "new@example.com", Locale: "zh-CN", NewEmailMasked: "n***@example.com",
		ExpiresAt: now.Add(15 * time.Minute), VerifyCode: crypto.NewBearer("739104"),
		CancelURL: crypto.NewBearer("https://api.example.com/cancel#mc_ecc_tok"), ValidMinutes: 15,
	})
	if err != nil {
		t.Fatalf("PrepareEmailChangeConfirm: %v", err)
	}
	items = append(items, it2)

	it3, err := mailer.PrepareSecurityAlert(ctx, iamspi.SecurityAlertMail{
		DedupKey: "sec:1", ToEmail: "old@example.com", Locale: "en-US", AlertKind: iampub.SecurityAlertEmailChanged,
		NewEmailMasked: "n***@example.com", OccurredAtUTC: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("PrepareSecurityAlert: %v", err)
	}
	items = append(items, it3)

	it4, err := mailer.PrepareBreakGlassAlert(ctx, iamspi.BreakGlassAlertMail{
		DedupKey: "bg:1", ToEmail: "ops@example.com", Locale: "en-US",
		OperatorID: "stf_1", Reason: "emergency-drill", ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("PrepareBreakGlassAlert: %v", err)
	}
	items = append(items, it4)

	it5, err := mailer.PrepareTeamInvitation(ctx, iamspi.TeamInvitationMail{
		DedupKey: "inv:1", ToEmail: "guest@example.com", Locale: "ja-JP",
		TeamName: "Alpha", InviterName: "Alice", ScopeTeamID: teamID,
		ActionPath: crypto.NewBearer("/teams/invites/mc_inv_abc"),
	})
	if err != nil {
		t.Fatalf("PrepareTeamInvitation: %v", err)
	}
	items = append(items, it5)

	if _, err := enq.InsertMany(ctx, items); err != nil {
		t.Fatalf("InsertMany: %v", err)
	}
	if _, err := jobstest.Drain(ctx, reg, enq, 16); err != nil {
		t.Fatalf("jobstest.Drain: %v", err)
	}

	if got := mailer.Count(); got != 5 {
		t.Fatalf("MemoryMailer.Count() = %d, want 5", got)
	}
	if got := mailer.WaitAuthOTP(t, 0, "otp@example.com"); got.Code != "482910" || got.Locale != "en-US" {
		t.Fatalf("unexpected AuthOTP capture: %+v", got)
	}
	if got := mailer.WaitEmailChangeConfirm(t, 0, "new@example.com"); got.VerifyCode != "739104" || got.CancelURL != "https://api.example.com/cancel#mc_ecc_tok" {
		t.Fatalf("unexpected EmailChangeConfirm capture: %+v", got)
	}
	if got := mailer.WaitSecurityAlert(t, 0, "old@example.com", iampub.SecurityAlertEmailChanged); got.NewEmailMasked != "n***@example.com" {
		t.Fatalf("unexpected SecurityAlert capture: %+v", got)
	}
	if got := mailer.WaitBreakGlassAlert(t, 0, "ops@example.com"); got.Reason != "emergency-drill" || got.OperatorID != "stf_1" {
		t.Fatalf("unexpected BreakGlassAlert capture: %+v", got)
	}
	if got := mailer.WaitTeamInvitation(t, 0, "guest@example.com"); got.ActionPath != "/teams/invites/mc_inv_abc" || got.ScopeTeamID != teamID {
		t.Fatalf("unexpected TeamInvitation capture: %+v", got)
	}
}
