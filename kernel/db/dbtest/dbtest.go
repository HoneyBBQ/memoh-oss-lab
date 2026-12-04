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
	// TeamID is the tenant team ID passed to WithinTeamTx.
	TeamID uuid.UUID
	// Opts is the TxOptions pointer passed to WithinTeamTx.
	Opts *db.TxOptions
}

// FakeTeamTransactor implements db.TeamTransactor without touching PostgreSQL.
type FakeTeamTransactor struct {
	mu sync.Mutex
	// WriteCalls records all WithinTeamTx invocations in call order.
	WriteCalls []TeamTxCall
	// ReadCalls records all WithinTeamRead team IDs in call order.
	ReadCalls []uuid.UUID
	// InjectError causes WithinTeamTx and WithinTeamRead to fail immediately when non-nil.
	InjectError error
}

// FakeGlobalTransactor implements db.GlobalTransactor (including GlobalReadRunner) in memory.
type FakeGlobalTransactor struct {
	mu sync.Mutex
	// GlobalCalls counts WithinGlobalTx invocations.
	GlobalCalls int
	// GlobalReadCalls counts WithinGlobalRead invocations.
	GlobalReadCalls int
	// LastReadOpts records the most recent TxOptions passed to WithinGlobalRead.
	LastReadOpts *db.TxOptions
	// InjectError causes WithinGlobalTx and WithinGlobalRead to fail immediately when non-nil.
	InjectError error
}

// FakeActorReadRunner implements db.ActorReadRunner in memory.
type FakeActorReadRunner struct {
	mu sync.Mutex
	// ActorCalls records all WithinActorRead actor IDs in call order.
	ActorCalls []uuid.UUID
	// InjectError causes WithinActorRead to fail immediately when non-nil.
	InjectError error
}

// FakeTransactor implements db.Transactor (TeamTransactor, GlobalTransactor, ActorReadRunner, and GlobalReader) in memory.
type FakeTransactor struct {
	raw.GlobalHandle
	mu sync.Mutex
	// WriteCalls records all WithinTeamTx invocations in call order.
	WriteCalls []TeamTxCall
	// ReadCalls records all WithinTeamRead team IDs in call order.
	ReadCalls []uuid.UUID
	// GlobalCalls counts WithinGlobalTx invocations.
	GlobalCalls int
	// GlobalReadCalls counts WithinGlobalRead invocations.
	GlobalReadCalls int
	// ActorReadCalls records all WithinActorRead actor IDs in call order.
	ActorReadCalls []uuid.UUID
	// InjectError causes Within* calls to fail immediately when non-nil.
	InjectError error
}

// FakeSystemReadRunner implements db.SystemReadRunner in memory.
type FakeSystemReadRunner struct {
	mu sync.Mutex
	// ReadCalls counts WithinSystemRead invocations.
	ReadCalls int
	// InjectError causes WithinSystemRead to fail immediately when non-nil.
	InjectError error
}

// NewFakeTransactor constructs a FakeTransactor initialized with a fake GlobalHandle token.
func NewFakeTransactor() *FakeTransactor {
	return &FakeTransactor{GlobalHandle: raw.NewFakeGlobalHandle()}
}

// FakeTx returns an opaque fake team-scoped read-write transaction token for unit tests.
func FakeTx() db.Tx {
	return raw.NewFakeTx()
}

// FakeReader returns an opaque fake team-scoped read-only Reader token for unit tests.
func FakeReader() db.Reader {
	return raw.NewFakeReader()
}

// FakeGlobalTx returns an opaque fake global read-write transaction token for unit tests.
func FakeGlobalTx() db.GlobalTx {
	return raw.NewFakeGlobalTx()
}

// FakeWriteTx returns an opaque fake active read-write WriteTx token for unit tests.
func FakeWriteTx() db.WriteTx {
	return raw.NewFakeGlobalTx()
}

// FakeGlobalExec returns an opaque fake GlobalExec token for unit tests.
func FakeGlobalExec() db.GlobalExec {
	return raw.NewFakeGlobalHandle()
}

// FakeGlobalReader returns an opaque fake read-only GlobalReader token for unit tests.
func FakeGlobalReader() db.GlobalReader {
	return raw.NewFakeSystemReader()
}

// FakeScopedReader returns an opaque fake ScopedReader handle for unit tests.
func FakeScopedReader() db.ScopedReader {
	return raw.NewFakeGlobalTx()
}

// FakeSystemReadTx returns an opaque fake read-only system transaction token as db.GlobalReader for unit tests.
func FakeSystemReadTx() db.GlobalReader {
	return raw.NewFakeSystemReader()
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

// WithinTeamRead executes fn with an in-memory fake team-scoped read-only Reader token.
func (f *FakeTeamTransactor) WithinTeamRead(
	ctx context.Context,
	teamID uuid.UUID,
	fn func(ctx context.Context, r db.Reader) error,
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
	return fn(txCtx, raw.NewFakeReader())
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
	f.mu.Lock()
	f.GlobalCalls++
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalTx())
}

// WithinGlobalRead executes fn with an in-memory fake read-only global transaction token.
func (f *FakeGlobalTransactor) WithinGlobalRead(
	ctx context.Context,
	opts *db.TxOptions,
	fn func(ctx context.Context, r db.GlobalReader) error,
) error {
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.GlobalReadCalls++
	f.LastReadOpts = opts
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalReaderTx())
}

// WithinActorRead executes fn with an in-memory fake actor-scoped read-only transaction token.
func (f *FakeActorReadRunner) WithinActorRead(
	ctx context.Context,
	actorID uuid.UUID,
	fn func(ctx context.Context, r db.GlobalReader) error,
) error {
	if actorID == uuid.Nil() {
		return db.ErrInvalidActorID
	}
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.ActorCalls = append(f.ActorCalls, actorID)
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalReaderTx())
}

// WithinTeamTx executes fn with an in-memory fake team-scoped read-write transaction token.
func (f *FakeTransactor) WithinTeamTx(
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

// WithinTeamRead executes fn with an in-memory fake team-scoped read-only Reader token.
func (f *FakeTransactor) WithinTeamRead(
	ctx context.Context,
	teamID uuid.UUID,
	fn func(ctx context.Context, r db.Reader) error,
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
	return fn(txCtx, raw.NewFakeReader())
}

// WithinGlobalTx executes fn with an in-memory fake global transaction token.
func (f *FakeTransactor) WithinGlobalTx(
	ctx context.Context,
	_ *db.TxOptions,
	fn func(ctx context.Context, tx db.GlobalTx) error,
) error {
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.GlobalCalls++
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalTx())
}

// WithinGlobalRead executes fn with an in-memory fake read-only global transaction token.
func (f *FakeTransactor) WithinGlobalRead(
	ctx context.Context,
	_ *db.TxOptions,
	fn func(ctx context.Context, r db.GlobalReader) error,
) error {
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.GlobalReadCalls++
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalReaderTx())
}

// WithinActorRead executes fn with an in-memory fake actor-scoped read-only transaction token.
func (f *FakeTransactor) WithinActorRead(
	ctx context.Context,
	actorID uuid.UUID,
	fn func(ctx context.Context, r db.GlobalReader) error,
) error {
	if actorID == uuid.Nil() {
		return db.ErrInvalidActorID
	}
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.ActorReadCalls = append(f.ActorReadCalls, actorID)
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeGlobalReaderTx())
}

// WithinSystemRead executes fn with an in-memory fake read-only system transaction token.
func (f *FakeSystemReadRunner) WithinSystemRead(
	ctx context.Context,
	fn func(ctx context.Context, r db.GlobalReader) error,
) error {
	if v, _ := ctx.Value(fakeInTxKey{}).(bool); v {
		return db.ErrNestedTx
	}
	f.mu.Lock()
	f.ReadCalls++
	injErr := f.InjectError
	f.mu.Unlock()

	if injErr != nil {
		return injErr
	}
	txCtx := context.WithValue(ctx, fakeInTxKey{}, true)
	return fn(txCtx, raw.NewFakeSystemReader())
}
