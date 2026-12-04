package dbtest_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

func TestFakeSystemReadRunnerBehavior(t *testing.T) {
	t.Parallel()

	var _ db.SystemReadRunner = (*dbtest.FakeSystemReadRunner)(nil)
	var _ db.GlobalReader = dbtest.FakeGlobalExec()
	var _ db.GlobalReader = dbtest.FakeTx()
	var _ db.GlobalReader = dbtest.FakeReader()
	var _ db.GlobalReader = dbtest.FakeScopedReader()
	var _ db.WriteTx = dbtest.FakeTx()
	var _ db.WriteTx = dbtest.FakeGlobalTx()
	_ = dbtest.FakeWriteTx()
	var _ db.ScopedReader = dbtest.FakeTx()
	if dbtest.FakeGlobalReader() == nil || dbtest.FakeSystemReadTx() == nil {
		t.Fatal("expected non-nil fake global readers")
	}
	if _, ok := any(dbtest.FakeGlobalExec()).(db.WriteTx); ok {
		t.Fatal("FakeGlobalExec (non-tx handle) must not satisfy db.WriteTx")
	}

	runner := &dbtest.FakeSystemReadRunner{}
	var called bool
	if err := runner.WithinSystemRead(t.Context(), func(txCtx context.Context, r db.GlobalReader) error {
		called = true
		if r == nil {
			t.Fatal("expected non-nil GlobalReader token")
		}
		if _, ok := r.(db.GlobalExec); ok {
			t.Fatal("fake system read token must not satisfy GlobalExec")
		}
		if _, ok := r.(db.WriteTx); ok {
			t.Fatal("fake system read token must not satisfy WriteTx")
		}
		if _, ok := r.(db.Reader); ok {
			t.Fatal("fake system read token must not satisfy team-scoped Reader")
		}
		if _, ok := r.(db.ScopedReader); ok {
			t.Fatal("fake system read token must not satisfy ScopedReader")
		}
		if nestedErr := runner.WithinSystemRead(txCtx, func(context.Context, db.GlobalReader) error {
			return nil
		}); !errors.Is(nestedErr, db.ErrNestedTx) {
			t.Fatalf("nested WithinSystemRead err = %v, want ErrNestedTx", nestedErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithinSystemRead failed: %v", err)
	}
	if !called || runner.ReadCalls != 1 {
		t.Fatalf("called=%v ReadCalls=%d, want true and 1", called, runner.ReadCalls)
	}

	injected := errors.New("db unavailable")
	runner.InjectError = injected
	if err := runner.WithinSystemRead(t.Context(), func(context.Context, db.GlobalReader) error {
		t.Fatal("callback must not execute when InjectError is set")
		return nil
	}); !errors.Is(err, injected) {
		t.Fatalf("InjectError err = %v, want %v", err, injected)
	}
	if runner.ReadCalls != 2 {
		t.Fatalf("ReadCalls = %d, want 2", runner.ReadCalls)
	}
}

func TestFakeTransactorAndScopeHelpers(t *testing.T) {
	t.Parallel()

	var _ db.Transactor = (*dbtest.FakeTransactor)(nil)
	var _ db.GlobalReadRunner = (*dbtest.FakeGlobalTransactor)(nil)
	var _ db.ActorReadRunner = (*dbtest.FakeActorReadRunner)(nil)

	ft := dbtest.NewFakeTransactor()
	teamID := uuid.NewV7()
	actorID := uuid.NewV7()

	if err := ft.WithinTeamTx(t.Context(), uuid.Nil(), nil, func(context.Context, db.Tx) error { return nil }); !errors.Is(err, db.ErrInvalidTeamID) {
		t.Fatalf("WithinTeamTx(nil) err = %v, want ErrInvalidTeamID", err)
	}
	if err := ft.WithinTeamRead(t.Context(), uuid.Nil(), func(context.Context, db.Reader) error { return nil }); !errors.Is(err, db.ErrInvalidTeamID) {
		t.Fatalf("WithinTeamRead(nil) err = %v, want ErrInvalidTeamID", err)
	}
	if err := ft.WithinActorRead(t.Context(), uuid.Nil(), func(context.Context, db.GlobalReader) error { return nil }); !errors.Is(err, db.ErrInvalidActorID) {
		t.Fatalf("WithinActorRead(nil) err = %v, want ErrInvalidActorID", err)
	}

	if err := ft.WithinTeamTx(t.Context(), teamID, nil, func(txCtx context.Context, tx db.Tx) error {
		if nestedErr := ft.WithinGlobalTx(txCtx, nil, func(context.Context, db.GlobalTx) error { return nil }); !errors.Is(nestedErr, db.ErrNestedTx) {
			t.Fatalf("nested WithinGlobalTx inside WithinTeamTx err = %v, want ErrNestedTx", nestedErr)
		}
		if actorErr := db.WithActorScope(txCtx, tx, actorID, func(context.Context) error { return nil }); actorErr != nil {
			return actorErr
		}
		otherTeam := uuid.NewV7()
		return db.WithTeamReadScope(txCtx, tx, otherTeam, func(context.Context, db.Reader) error {
			return nil
		})
	}); err != nil {
		t.Fatalf("WithinTeamTx failed: %v", err)
	}

	if err := ft.WithinTeamRead(t.Context(), teamID, func(txCtx context.Context, _ db.Reader) error {
		if nestedErr := ft.WithinTeamRead(txCtx, teamID, func(context.Context, db.Reader) error { return nil }); !errors.Is(nestedErr, db.ErrNestedTx) {
			t.Fatalf("nested WithinTeamRead err = %v, want ErrNestedTx", nestedErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithinTeamRead failed: %v", err)
	}

	if err := ft.WithinGlobalRead(t.Context(), &db.TxOptions{IsoLevel: db.IsoRepeatableRead}, func(txCtx context.Context, r db.GlobalReader) error {
		if _, ok := r.(db.WriteTx); ok {
			t.Fatal("WithinGlobalRead token must not satisfy WriteTx")
		}
		if nestedErr := ft.WithinGlobalRead(txCtx, nil, func(context.Context, db.GlobalReader) error { return nil }); !errors.Is(nestedErr, db.ErrNestedTx) {
			t.Fatalf("nested WithinGlobalRead err = %v, want ErrNestedTx", nestedErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithinGlobalRead failed: %v", err)
	}

	if err := ft.WithinActorRead(t.Context(), actorID, func(txCtx context.Context, r db.GlobalReader) error {
		if _, ok := r.(db.WriteTx); ok {
			t.Fatal("WithinActorRead token must not satisfy WriteTx")
		}
		if nestedErr := ft.WithinActorRead(txCtx, actorID, func(context.Context, db.GlobalReader) error { return nil }); !errors.Is(nestedErr, db.ErrNestedTx) {
			t.Fatalf("nested WithinActorRead err = %v, want ErrNestedTx", nestedErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithinActorRead failed: %v", err)
	}

	if err := ft.WithinGlobalTx(t.Context(), nil, func(txCtx context.Context, tx db.GlobalTx) error {
		if nestedErr := ft.WithinTeamTx(txCtx, teamID, nil, func(context.Context, db.Tx) error { return nil }); !errors.Is(nestedErr, db.ErrNestedTx) {
			t.Fatalf("nested WithinTeamTx inside WithinGlobalTx err = %v, want ErrNestedTx", nestedErr)
		}
		if scopeErr := db.WithTeamScope(txCtx, tx, teamID, func(context.Context, db.Tx) error {
			return nil
		}); scopeErr != nil {
			return scopeErr
		}
		return db.WithTeamReadScope(txCtx, tx, teamID, func(context.Context, db.Reader) error {
			return nil
		})
	}); err != nil {
		t.Fatalf("WithinGlobalTx failed: %v", err)
	}

	if len(ft.WriteCalls) != 1 || len(ft.ReadCalls) != 1 || ft.GlobalCalls != 1 || ft.GlobalReadCalls != 1 || len(ft.ActorReadCalls) != 1 {
		t.Fatalf("unexpected FakeTransactor call counts: write=%d read=%d global=%d globalRead=%d actorRead=%d",
			len(ft.WriteCalls), len(ft.ReadCalls), ft.GlobalCalls, ft.GlobalReadCalls, len(ft.ActorReadCalls))
	}

	injected := errors.New("injected failure")
	ft.InjectError = injected
	if err := ft.WithinGlobalTx(t.Context(), nil, func(context.Context, db.GlobalTx) error { return nil }); !errors.Is(err, injected) {
		t.Fatalf("InjectError err = %v, want %v", err, injected)
	}
}
