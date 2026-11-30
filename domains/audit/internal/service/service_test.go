package service_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/domains/audit/internal/service"
	"github.com/felinics/memoh/v2/domains/audit/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

type fakeAuditStore struct {
	events []public.TeamEvent
}

func (f *fakeAuditStore) InsertTeamEvent(_ context.Context, _ db.Tx, evt public.TeamEvent) (public.TeamEvent, error) {
	f.events = append(f.events, evt)
	return evt, nil
}

func (f *fakeAuditStore) ListTeamEvents(_ context.Context, _ db.Reader, params public.ListTeamEventsParams) ([]public.TeamEvent, error) {
	var out []public.TeamEvent
	for _, evt := range f.events {
		if evt.TeamID != params.TeamID {
			continue
		}
		if params.Action != "" && evt.Action != params.Action {
			continue
		}
		out = append(out, evt)
		if int32(len(out)) >= params.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeAuditStore) ListAdminTeamEvents(_ context.Context, _ db.GlobalReader, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error) {
	var out []public.TeamEvent
	for _, evt := range f.events {
		if teamID != uuid.Nil() && evt.TeamID != teamID {
			continue
		}
		if action != "" && evt.Action != action {
			continue
		}
		out = append(out, evt)
		if int32(len(out)) >= limit {
			break
		}
	}
	return out, nil
}

func TestRecordAndListTeamEvents(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	st := &fakeAuditStore{}
	adminReader, ok := dbtest.FakeGlobalExec().(db.GlobalReader)
	if !ok {
		t.Fatalf("expected FakeGlobalExec handle to satisfy GlobalReader")
	}
	svc := service.New(service.Options{DefaultPageSize: 20, MaxPageSize: 100}, tx, adminReader, st)

	teamA := uuid.NewV7()
	teamB := uuid.NewV7()
	actorID := uuid.NewV7()

	recorded, err := svc.RecordTeamEvent(t.Context(), public.TeamEventInput{
		TeamID:     teamA,
		ActorType:  public.ActorCustomer,
		ActorID:    actorID,
		Action:     "iam.team.created",
		TargetType: "team",
		TargetID:   teamA.String(),
		Metadata:   map[string]any{"slug": "acme"},
	})
	if err != nil {
		t.Fatalf("RecordTeamEvent failed: %v", err)
	}
	if recorded.ID.IsZero() || recorded.Action != "iam.team.created" {
		t.Fatalf("unexpected recorded event: %+v", recorded)
	}
	if len(tx.WriteCalls) != 1 || tx.WriteCalls[0].TeamID != teamA {
		t.Fatalf("expected WithinTeamTx scoped to teamA, got %+v", tx.WriteCalls)
	}

	// Team B cannot see Team A events.
	teamBEvents, err := svc.ListTeamEvents(t.Context(), teamB, "", 10)
	if err != nil {
		t.Fatalf("ListTeamEvents(teamB) failed: %v", err)
	}
	if len(teamBEvents) != 0 {
		t.Fatalf("expected 0 events for teamB, got %d", len(teamBEvents))
	}

	// Team A sees its recorded event.
	teamAEvents, err := svc.ListTeamEvents(t.Context(), teamA, "iam.team.created", 10)
	if err != nil {
		t.Fatalf("ListTeamEvents(teamA) failed: %v", err)
	}
	if len(teamAEvents) != 1 || teamAEvents[0].ID != recorded.ID {
		t.Fatalf("unexpected teamA events: %+v", teamAEvents)
	}

	// Admin plane lists across teams.
	adminEvents, err := svc.ListAdminEvents(t.Context(), uuid.Nil(), "", 10)
	if err != nil {
		t.Fatalf("ListAdminEvents failed: %v", err)
	}
	if len(adminEvents) != 1 {
		t.Fatalf("expected 1 admin event, got %d", len(adminEvents))
	}
}

func TestRecordTeamEventRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tx := &dbtest.FakeTeamTransactor{}
	svc := service.New(service.Options{}, tx, nil, &fakeAuditStore{})

	_, err := svc.RecordTeamEvent(t.Context(), public.TeamEventInput{
		TeamID:  uuid.Nil(),
		ActorID: uuid.NewV7(),
		Action:  "iam.team.created",
	})
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok || ae.Kind != apperr.KindInvalidInput {
		t.Fatalf("expected KindInvalidInput, got %v", err)
	}
}
