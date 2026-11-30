package service_test

import (
	"context"
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/internal/service"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
)

type fakeTemplateStore struct {
	items []public.Item
}

func (f *fakeTemplateStore) InsertItem(_ context.Context, _ db.Tx, item public.Item) (public.Item, error) {
	f.items = append(f.items, item)
	return item, nil
}

func (f *fakeTemplateStore) ListItems(_ context.Context, _ db.Reader, teamID uuid.UUID, _ int32) ([]public.Item, error) {
	var out []public.Item
	for _, it := range f.items {
		if it.TeamID == teamID {
			out = append(out, it)
		}
	}
	return out, nil
}

func (f *fakeTemplateStore) ListAdminItems(_ context.Context, _ db.GlobalReader, _ int32) ([]public.Item, error) {
	return f.items, nil
}

func (f *fakeTemplateStore) RecordInboxEvent(_ context.Context, _ db.Tx, _ string, _ uuid.UUID) (bool, error) {
	return true, nil
}

func TestCreateAndListItems(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	pub := &eventstest.FakePublisher{}
	enq := &jobstest.FakeEnqueuer{}
	flagStore := flags.NewStore([]flags.Rule{
		{Key: service.FlagEnableTemplateWrites, Enabled: true, RolloutBasisPt: 10000},
	})
	st := &fakeTemplateStore{}

	svc := service.New(service.Options{MaxItemsPerTeam: 10}, tx, nil, st, pub, enq, flagStore)

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()

	created, err := svc.CreateItem(t.Context(), public.CreateItemInput{
		TeamID:  teamID,
		ActorID: actorID,
		Name:    "Starter Agent",
	})
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}
	if created.Name != "Starter Agent" || created.ID.IsZero() {
		t.Fatalf("unexpected created item: %+v", created)
	}
	if len(tx.WriteCalls) != 1 || tx.WriteCalls[0].TeamID != teamID {
		t.Fatalf("expected 1 WithinTeamTx call for team %s, got %+v", teamID, tx.WriteCalls)
	}
	if len(pub.Events) != 1 || pub.Events[0].Type != public.EventItemCreatedV1 {
		t.Fatalf("expected published event %s, got %+v", public.EventItemCreatedV1, pub.Events)
	}
	if len(enq.Items) != 1 || enq.Items[0].Opts.Queue != service.QueueName {
		t.Fatalf("expected 1 enqueued job on %s, got %+v", service.QueueName, enq.Items)
	}

	listed, err := svc.ListItems(t.Context(), teamID, 20)
	if err != nil {
		t.Fatalf("ListItems failed: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("unexpected listed items: %+v", listed)
	}
}
