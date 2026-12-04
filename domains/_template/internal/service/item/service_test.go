package item_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/domains/_template/internal/service/item"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type fakeItemRepo struct {
	items           []public.Item
	lastAdminParams ports.ListAdminItemsParams
}

type fakeMetricsRecorder struct {
	createdCount int
}

type fakeAdminAuditor struct {
	inputs []authctx.AdminAuditInput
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

func (f *fakeAdminAuditor) WithAdminAuditScope(
	ctx context.Context,
	in authctx.AdminAuditInput,
	fn func(context.Context) error,
) error {
	f.inputs = append(f.inputs, in)
	return fn(ctx)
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

	if _, dupErr := svc.CreateItem(t.Context(), public.CreateItemInput{
		TeamID:  teamID,
		ActorID: actorID,
		Name:    "Second Agent",
	}); dupErr == nil {
		t.Fatal("expected MaxItemsPerTeam limit rejection on second CreateItem")
	} else if ae, ok := errors.AsType[*apperr.Error](dupErr); !ok || ae.Code != public.CodeQuotaExceeded {
		t.Fatalf("expected %s, got %v", public.CodeQuotaExceeded, dupErr)
	}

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

	if err := svc.HandleItemCreatedTx(t.Context(), dbtest.FakeTx(), events.StoredEvent{
		ID:      uuid.NewV7(),
		Type:    public.EventItemCreatedV1,
		TeamID:  teamID,
		Payload: payload,
	}); err != nil {
		t.Fatalf("HandleItemCreatedTx valid event failed: %v", err)
	}

	if err := svc.HandleItemCreatedTx(t.Context(), dbtest.FakeTx(), events.StoredEvent{
		ID:      uuid.NewV7(),
		Type:    public.EventItemCreatedV1,
		Payload: []byte("{invalid"),
	}); err == nil {
		t.Fatal("expected invalid JSON payload error")
	} else if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != public.CodeInvalidInput {
		t.Fatalf("expected %s, got %v", public.CodeInvalidInput, err)
	}

	if err := svc.HandleItemCreatedTx(t.Context(), dbtest.FakeTx(), events.StoredEvent{
		ID:   uuid.NewV7(),
		Type: public.EventItemCreatedV1,
	}); err == nil {
		t.Fatal("expected missing team_id error")
	} else if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != public.CodeInvalidInput {
		t.Fatalf("expected %s, got %v", public.CodeInvalidInput, err)
	}
}

func TestListAdminItemsPaginationFilteringAndFailClosedAudit(t *testing.T) {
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

	unconfigured := item.New(item.Options{}, item.Dependencies{
		AdminReader: dbtest.FakeSystemReadTx(),
		Repo:        repo,
	})
	if _, err := unconfigured.ListAdminItems(t.Context(), ports.AdminListItemsInput{
		Limit:  10,
		Reason: "support review",
	}); err == nil {
		t.Fatal("expected fail-closed error when StaffAuditor is nil")
	} else if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != public.CodeStoreFailed {
		t.Fatalf("expected %s, got %v", public.CodeStoreFailed, err)
	}

	auditor := &fakeAdminAuditor{}
	svc := item.New(item.Options{}, item.Dependencies{
		AdminReader:  dbtest.FakeSystemReadTx(),
		Repo:         repo,
		StaffAuditor: auditor,
	})

	// Reject malformed team_id and page_token.
	if _, err := svc.ListAdminItems(t.Context(), ports.AdminListItemsInput{TeamID: "not-a-uuid", Reason: "audit review"}); err == nil {
		t.Fatal("expected invalid team_id error")
	} else if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != public.CodeInvalidInput {
		t.Fatalf("expected %s, got %v", public.CodeInvalidInput, err)
	}

	if _, err := svc.ListAdminItems(t.Context(), ports.AdminListItemsInput{PageToken: "corrupt-token", Reason: "audit review"}); err == nil {
		t.Fatal("expected invalid page_token error")
	} else if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Code != pagination.CodeInvalidPageToken {
		t.Fatalf("expected %s, got %v", pagination.CodeInvalidPageToken, err)
	}

	// Page 1: filter by teamA + escaped LIKE query + limit=2 (requests limit+1 = 3).
	page1, err := svc.ListAdminItems(t.Context(), ports.AdminListItemsInput{
		TeamID: teamA.String(),
		Query:  "100%_Match",
		Limit:  2,
		Reason: "support review",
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
	page2, err := svc.ListAdminItems(t.Context(), ports.AdminListItemsInput{
		TeamID:    teamA.String(),
		Query:     "100%_Match",
		Limit:     2,
		PageToken: page1.NextPageToken,
		Reason:    "support review",
	})
	if err != nil {
		t.Fatalf("page 2 ListAdminItems failed: %v", err)
	}
	if len(page2.Items) != 1 || page2.Items[0].Name != "100%_Match Gamma" || page2.NextPageToken != "" {
		t.Fatalf("unexpected page 2: items=%+v next=%q", page2.Items, page2.NextPageToken)
	}
	if len(auditor.inputs) != 2 || auditor.inputs[0].TargetID != teamA.String() || auditor.inputs[0].Reason != "support review" {
		t.Fatalf("unexpected audit inputs: %+v", auditor.inputs)
	}
}
