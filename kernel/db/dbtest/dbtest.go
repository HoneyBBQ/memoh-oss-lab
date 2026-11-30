// Package dbtest provides pure in-memory fake transactors and opaque tokens for unit testing domain services.
package dbtest

import (
	"context"
	"sync"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

type fakeInTxKey struct{}

// TeamTxCall records each WithinTeamTx invocation for unit test assertions.
type TeamTxCall struct {
	TeamID uuid.UUID
	Opts   *db.TxOptions
}

// FakeTeamTransactor implements db.TeamTransactor without touching PostgreSQL.
type FakeTeamTransactor struct {
	mu          sync.Mutex
	WriteCalls  []TeamTxCall
	ReadCalls   []uuid.UUID
	InjectError error
}

// WithinTeamTx executes fn with an in-memory fake team-scoped read-write transaction token.
func (f *FakeTeamTransactor) WithinTeamTx(
	ctx context.Context,
	teamID uuid.UUID,
	opts *db.TxOptions,
	fn func(ctx context.Context, tx db.Tx) error,
) error {
	if teamID == uuid.Nil() {
		return db.ErrInvalidTeamID
	}
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.WriteCalls = append(f.WriteCalls, TeamTxCall{TeamID: teamID, Opts: opts})
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeTx())
}

// WithinTeamRead executes fn with an in-memory fake team-scoped read-only transaction token.
func (f *FakeTeamTransactor) WithinTeamRead(
	ctx context.Context,
	teamID uuid.UUID,
	fn func(ctx context.Context, r db.ReadTx) error,
) error {
	if teamID == uuid.Nil() {
		return db.ErrInvalidTeamID
	}
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.ReadCalls = append(f.ReadCalls, teamID)
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeReadTx())
}

// FakeGlobalTransactor implements db.GlobalTransactor in memory.
type FakeGlobalTransactor struct {
	InjectError error
}

// WithinGlobalTx executes fn with an in-memory fake global transaction token.
func (f *FakeGlobalTransactor) WithinGlobalTx(
	ctx context.Context,
	_ *db.TxOptions,
	fn func(ctx context.Context, tx db.GlobalTx) error,
) error {
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	if f.InjectError != nil {
		return f.InjectError
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalTx())
}

// FakeGlobalExec returns an opaque fake GlobalExec token for unit tests.
func FakeGlobalExec() db.GlobalExec {
	return raw.NewFakeGlobalHandle()
}
