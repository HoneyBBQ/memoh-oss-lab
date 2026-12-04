// Package db provides transaction-pooler-safe pgx/v5 connection pools and compile-time opaque RLS transaction tokens.
package db

import (
	"context"
	"errors"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// DefaultMaxRetries is the default retry budget for transient serialization/deadlock errors.
const DefaultMaxRetries = 3

// Supported PostgreSQL transaction isolation levels.
const (
	// IsoDefault uses the PostgreSQL connection's default isolation level.
	IsoDefault IsoLevel = ""
	// IsoReadCommitted uses PostgreSQL READ COMMITTED isolation.
	IsoReadCommitted IsoLevel = "read committed"
	// IsoRepeatableRead uses PostgreSQL REPEATABLE READ isolation.
	IsoRepeatableRead IsoLevel = "repeatable read"
	// IsoSerializable uses PostgreSQL SERIALIZABLE isolation.
	IsoSerializable IsoLevel = "serializable"
)

// Sentinel errors returned by transaction runners when invariants are violated.
var (
	// ErrNestedTx is returned when WithinTeamTx/WithinTeamRead/WithinGlobalTx/WithinSystemRead is called inside an active transaction.
	ErrNestedTx = errors.New("db: nested transaction is not allowed")
	// ErrInvalidTeamID is returned when a team-scoped transaction is requested with a nil TeamID.
	ErrInvalidTeamID = errors.New("db: team ID must not be nil")
	// ErrInvalidScopedGUC is returned when a registered scoped GUC name violates ^app\.[a-z][a-z0-9_]*$.
	ErrInvalidScopedGUC = errors.New("db: invalid scoped GUC name")
)

type (
	// Tx is an opaque read-write team-scoped FORCE RLS transaction token.
	Tx = raw.Tx
	// ReadTx is an opaque read-only team-scoped FORCE RLS transaction token.
	ReadTx = raw.ReadTx
	// GlobalTx is an opaque read-write transaction token for non-RLS global tables.
	GlobalTx = raw.GlobalTx
	// Reader is satisfied exclusively by team-scoped Tx and ReadTx tokens.
	Reader = raw.Reader
	// GlobalReader is satisfied by *Pool, GlobalHandle, GlobalTx, Tx, ReadTx, and read-only system transaction tokens.
	GlobalReader = raw.GlobalReader
	// GlobalExec is satisfied by *Pool, GlobalHandle, GlobalTx, and Tx tokens.
	GlobalExec = raw.GlobalExec
	// ScopedReader is satisfied exclusively by Tx and GlobalTx tokens for read-only global queries and
	// temporary read-only team scope switching via WithTeamReadScope without exposing write methods.
	ScopedReader = raw.ScopedReader
)

// IsoLevel specifies a PostgreSQL transaction isolation level.
type IsoLevel string

// TxOptions configures transaction isolation and serialization retry behavior.
type TxOptions struct {
	// IsoLevel overrides the PostgreSQL transaction isolation level.
	IsoLevel IsoLevel
	// MaxRetries overrides the serialization/deadlock retry budget when positive.
	MaxRetries int
	// DisableRetry disables automatic retries on serialization/deadlock errors.
	DisableRetry bool
}

// TeamTransactor is the minimal port domain services depend on for team-scoped FORCE RLS operations.
type TeamTransactor interface {
	// WithinTeamTx executes fn inside a read-write team-scoped FORCE RLS transaction.
	WithinTeamTx(ctx context.Context, teamID uuid.UUID, opts *TxOptions, fn func(ctx context.Context, tx Tx) error) error
	// WithinTeamRead executes fn inside a read-only team-scoped FORCE RLS transaction.
	WithinTeamRead(ctx context.Context, teamID uuid.UUID, fn func(ctx context.Context, r ReadTx) error) error
}

// GlobalTransactor is the port domain services depend on for multi-statement non-RLS global transactions.
type GlobalTransactor interface {
	// WithinGlobalTx executes fn inside a read-write transaction for non-RLS global tables.
	WithinGlobalTx(ctx context.Context, opts *TxOptions, fn func(ctx context.Context, tx GlobalTx) error) error
}

// Transactor combines team-scoped transactions, global transactions, and non-RLS global reads (implemented by *Pool).
type Transactor interface {
	TeamTransactor
	GlobalTransactor
	GlobalReader
}

// SystemReadRunner is the port background workers depend on for controlled cross-tenant read-only queries under role_system_ro.
type SystemReadRunner interface {
	// WithinSystemRead executes fn inside a READ ONLY transaction with scope GUCs reset and SET LOCAL ROLE role_system_ro active.
	WithinSystemRead(ctx context.Context, fn func(ctx context.Context, r GlobalReader) error) error
}
