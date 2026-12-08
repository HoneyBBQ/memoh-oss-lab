package item_test

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/domains/_template/internal/service/item"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type fakeItemRepo struct {
	items           []public.Item
	lastAdminParams ports.ListAdminItemsParams
}

type fakeMetricsRecorder struct {
	createdCount int
}

func (f *fakeItemRepo) InsertItem(_ context.Context, _ db.Tx, it public.Item) (public.Item, error) {
	f.items = append(f.items, it)
	return it, nil
}

func (f *fakeItemRepo) CountItems(_ context.Context, _ db.Reader, teamID uuid.UUID) (int64, error) {
	var n int64
	for _, it := range f.items {
		if it.TeamID == teamID {
			n++
		}
	}
	return n, nil
}

func (f *fakeItemRepo) ListItems(_ context.Context, _ db.Reader, teamID uuid.UUID, _ int32) ([]public.Item, error) {
	var out []public.Item
	for _, it := range f.items {
		if it.TeamID == teamID {
			out = append(out, it)
		}
	}
	return out, nil
}

func (f *fakeItemRepo) ListAdminItems(_ context.Context, _ db.GlobalReader, params ports.ListAdminItemsParams) ([]public.Item, error) {
	f.lastAdminParams = params
	sorted := slices.Clone(f.items)
	slices.SortFunc(sorted, func(a, b public.Item) int {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			if a.CreatedAt.After(b.CreatedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(b.ID.UUID().String(), a.ID.UUID().String())
	})

	var out []public.Item
	for _, it := range sorted {
		if params.TeamID != nil && it.TeamID != *params.TeamID {
			continue
		}
		if params.QueryLike != "" && !strings.Contains(strings.ToLower(it.Name), strings.ToLower(unescapeLike(params.QueryLike))) {
			continue
		}
		if params.CursorTS != nil && params.CursorID != nil {
			if it.CreatedAt.After(*params.CursorTS) {
				continue
			}
			if it.CreatedAt.Equal(*params.CursorTS) && it.ID.UUID().String() >= params.CursorID.String() {
				continue
			}
		}
		out = append(out, it)
		if int32(len(out)) >= params.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeMetricsRecorder) RecordItemCreated(_ context.Context) {
	f.createdCount++
}

func unescapeLike(escaped string) string {
	return strings.NewReplacer(`\\`, `\`, `\%`, `%`, `\_`, `_`).Replace(escaped)
}

func TestCreateAndListItems(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	pub := &eventstest.FakePublisher{}
	enq := &jobstest.FakeEnqueuer{}
	rec := &fakeMetricsRecorder{}
	flagStore := flags.NewStore([]flags.Rule{
		{Key: item.FlagEnableTemplateWrites, Enabled: true, RolloutBasisPt: 10000},
	})
	repo := &fakeItemRepo{}
	fixedNow := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)

	svc := item.New(
		item.Options{MaxItemsPerTeam: 1},
		item.Dependencies{
			TeamTx:  tx,
			Repo:    repo,
			Events:  pub,
			Jobs:    enq,
			Flags:   flagStore,
			Metrics: rec,
			Now:     func() time.Time { return fixedNow },
		},
	)

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()

	created, err := svc.CreateItem(t.Context(), public.CreateItemInput{
		TeamID:  teamID,
		ActorID: actorID,
		Name:    "  Starter Agent  ",
	})
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}
	if created.Name != "Starter Agent" || created.ID.IsZero() || !created.CreatedAt.Equal(fixedNow) {
		t.Fatalf("unexpected created item: %+v", created)
	}
	if rec.createdCount != 1 {
		t.Fatalf("createdCount = %d, want 1", rec.createdCount)
	}
	if len(tx.WriteCalls) != 1 || tx.WriteCalls[0].TeamID != teamID {
		t.Fatalf("expected 1 WithinTeamTx call for team %s, got %+v", teamID, tx.WriteCalls)
	}
	if len(pub.Events) != 1 || pub.Events[0].Type != public.EventItemCreatedV1 {
		t.Fatalf("expected published event %s, got %+v", public.EventItemCreatedV1, pub.Events)
	}
	if len(enq.Items) != 1 || enq.Items[0].Opts.Queue != ports.QueueName {
		t.Fatalf("expected 1 enqueued job on %s, got %+v", ports.QueueName, enq.Items)
	}

	_, dupErr := svc.CreateItem(t.Context(), public.CreateItemInput{
		TeamID:  teamID,
		ActorID: actorID,
		Name:    "Second Agent",
	})
	_ = apperrtest.RequireCode(t, dupErr, public.CodeQuotaExceeded)

	_, negLimitErr := svc.ListItems(t.Context(), teamID, -1)
	_ = apperrtest.RequireError(t, negLimitErr, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_ = apperrtest.RequireViolationWithParam(t, negLimitErr, "limit", apperr.ViolationMinValue, "min", "0")

	listed, err := svc.ListItems(t.Context(), teamID, 20)
	if err != nil {
		t.Fatalf("ListItems failed: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("unexpected listed items: %+v", listed)
	}
}

func TestHandleItemCreatedTx(t *testing.T) {
	t.Parallel()

	repo := &fakeItemRepo{}
	svc := item.New(item.Options{}, item.Dependencies{Repo: repo})

	teamID := uuid.NewV7()
	payload, err := json.Marshal(public.ItemCreatedV1{
		ItemID: uuid.NewV7(),
		TeamID: teamID,
		Name:   "Demo",
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	if handleErr := svc.HandleItemCreatedTx(t.Context(), dbtest.FakeTx(), events.StoredEvent{
		ID:      uuid.NewV7(),
		Type:    public.EventItemCreatedV1,
		TeamID:  teamID,
		Payload: payload,
	}); handleErr != nil {
		t.Fatalf("HandleItemCreatedTx valid event failed: %v", handleErr)
	}

	err = svc.HandleItemCreatedTx(t.Context(), dbtest.FakeTx(), events.StoredEvent{
		ID:      uuid.NewV7(),
		Type:    public.EventItemCreatedV1,
		Payload: []byte("{invalid"),
	})
	_ = apperrtest.RequireCode(t, err, public.CodeInvalidInput)
	_ = apperrtest.RequireViolation(t, err, "payload", apperr.ViolationInvalidSyntax)

	err = svc.HandleItemCreatedTx(t.Context(), dbtest.FakeTx(), events.StoredEvent{
		ID:   uuid.NewV7(),
		Type: public.EventItemCreatedV1,
	})
	_ = apperrtest.RequireCode(t, err, public.CodeInvalidInput)
	_ = apperrtest.RequireViolation(t, err, "team_id", apperr.ViolationRequired)
}

func TestListAdminItemsPaginationFilteringAndStaffGuard(t *testing.T) {
	t.Parallel()

	teamA := uuid.NewV7()
	teamB := uuid.NewV7()
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	repo := &fakeItemRepo{
		items: []public.Item{
			{ID: public.NewItemID(), TeamID: teamA, Name: "100%_Match Alpha", CreatedAt: base.Add(3 * time.Minute)},
			{ID: public.NewItemID(), TeamID: teamA, Name: "100%_Match Beta", CreatedAt: base.Add(2 * time.Minute)},
			{ID: public.NewItemID(), TeamID: teamA, Name: "100%_Match Gamma", CreatedAt: base.Add(1 * time.Minute)},
			{ID: public.NewItemID(), TeamID: teamB, Name: "Other Team Item", CreatedAt: base.Add(4 * time.Minute)},
		},
	}

	auditor := &authctxtest.FakeAdminAuditor{}
	svc := item.New(item.Options{}, item.Dependencies{
		AdminReader:  dbtest.FakeGlobalReader(),
		Repo:         repo,
		StaffAuditor: auditor,
	})

	// Unauthenticated and non-staff principals fail closed.
	_, err := svc.ListAdminItems(t.Context(), ports.AdminListItemsInput{Limit: 10})
	_ = apperrtest.RequireCode(t, err, authctx.CodeUnauthenticated)

	custCtx := authctxtest.WithCustomer(t.Context(), uuid.NewV7(), teamA, public.DefaultOwnerPermissions()...)
	_, err = svc.ListAdminItems(custCtx, ports.AdminListItemsInput{Limit: 10})
	_ = apperrtest.RequireCode(t, err, authctx.CodeStaffRequired)

	staffCtx := authctxtest.WithStaff(t.Context(), uuid.NewV7(), string(authctx.StaffReadOnly), authctx.StaffReadOnly)

	// Reject malformed team_id, page_token, and negative limit.
	_, err = svc.ListAdminItems(staffCtx, ports.AdminListItemsInput{TeamID: "not-a-uuid"})
	_ = apperrtest.RequireCode(t, err, public.CodeInvalidInput)
	_ = apperrtest.RequireViolation(t, err, "team_id", apperr.ViolationInvalidFormat)

	_, err = svc.ListAdminItems(staffCtx, ports.AdminListItemsInput{PageToken: "corrupt-token"})
	_ = apperrtest.RequireCode(t, err, pagination.CodeInvalidPageToken)
	_ = apperrtest.RequireViolation(t, err, "page_token", apperr.ViolationInvalidFormat)

	_, err = svc.ListAdminItems(staffCtx, ports.AdminListItemsInput{Limit: -5})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_ = apperrtest.RequireViolationWithParam(t, err, "limit", apperr.ViolationMinValue, "min", "0")

	// Page 1: filter by teamA + escaped LIKE query + limit=2 (requests limit+1 = 3).
	tracedCtx, we := telemetry.NewWideEvent(staffCtx)
	page1, err := svc.ListAdminItems(tracedCtx, ports.AdminListItemsInput{
		TeamID: teamA.String(),
		Query:  "100%_Match",
		Limit:  2,
	})
	if err != nil {
		t.Fatalf("page 1 ListAdminItems failed: %v", err)
	}
	if repo.lastAdminParams.Limit != 3 {
		t.Fatalf("repo limit = %d, want 3 (limit+1)", repo.lastAdminParams.Limit)
	}
	if repo.lastAdminParams.QueryLike != `100\%\_Match` {
		t.Fatalf("QueryLike = %q, want escaped LIKE literal", repo.lastAdminParams.QueryLike)
	}
	if len(page1.Items) != 2 || page1.NextPageToken == "" {
		t.Fatalf("unexpected page 1: len=%d next=%q", len(page1.Items), page1.NextPageToken)
	}
	if page1.Items[0].Name != "100%_Match Alpha" || page1.Items[1].Name != "100%_Match Beta" {
		t.Fatalf("unexpected page 1 items: %+v", page1.Items)
	}

	// Page 2: resume with page1.NextPageToken -> returns final item and empty NextPageToken.
	page2, err := svc.ListAdminItems(staffCtx, ports.AdminListItemsInput{
		TeamID:    teamA.String(),
		Query:     "100%_Match",
		Limit:     2,
		PageToken: page1.NextPageToken,
	})
	if err != nil {
		t.Fatalf("page 2 ListAdminItems failed: %v", err)
	}
	if len(page2.Items) != 1 || page2.Items[0].Name != "100%_Match Gamma" || page2.NextPageToken != "" {
		t.Fatalf("unexpected page 2: items=%+v next=%q", page2.Items, page2.NextPageToken)
	}
	if len(auditor.Inputs()) != 0 {
		t.Fatalf("expected 0 WORM staff audit writes for routine read, got %d", len(auditor.Inputs()))
	}
	attrs, _ := we.Snapshot()
	if attrs["admin_target_team_id"] != teamA.String() || attrs["admin_target_type"] != "template_items" {
		t.Fatalf("expected WideEvent admin target correlation attrs, got %+v", attrs)
	}
}

func TestCreateAdminItemUsesAuditedAdminWriter(t *testing.T) {
	t.Parallel()

	repo := &fakeItemRepo{}
	adminWriter := dbtest.NewFakeTransactor()
	auditor := &authctxtest.FakeTxAdminAuditor{RequireReason: true}
	svc := item.New(item.Options{}, item.Dependencies{
		AdminWriter:  adminWriter,
		Repo:         repo,
		StaffAuditor: auditor,
	})

	staffCtx := authctxtest.WithStaff(t.Context(), uuid.NewV7(), string(authctx.StaffReadOnly), authctx.StaffReadOnly)
	teamID := uuid.NewV7()
	actorID := uuid.NewV7()

	created, err := svc.CreateAdminItem(staffCtx, public.CreateItemInput{
		TeamID:  teamID,
		ActorID: actorID,
		Name:    "Staff Seeded Item",
	}, "support provisioning")
	if err != nil {
		t.Fatalf("CreateAdminItem failed: %v", err)
	}
	if created.TeamID != teamID || created.Name != "Staff Seeded Item" {
		t.Fatalf("unexpected created admin item: %+v", created)
	}
	if adminWriter.GlobalCalls != 1 || auditor.TxCalls() != 1 || auditor.CommitCalls() != 1 {
		t.Fatalf("expected 1 atomic audited write, got global=%d tx=%d commits=%d", adminWriter.GlobalCalls, auditor.TxCalls(), auditor.CommitCalls())
	}
}
