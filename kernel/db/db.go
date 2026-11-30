// Package db provides PgBouncer-safe pgx/v5 connection pools and compile-time opaque RLS transaction tokens.
package db

import (
	"context"
	"errors"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/db/raw"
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
	// GlobalReader is satisfied by *Pool, GlobalHandle, GlobalTx, Tx, and ReadTx tokens.
	GlobalReader = raw.GlobalReader
	// GlobalExec is satisfied by *Pool, GlobalHandle, GlobalTx, and Tx tokens.
	GlobalExec = raw.GlobalExec
)

// Sentinel errors returned by transaction runners when invariants are violated.
var (
	ErrNestedTx      = errors.New("db: nested transaction is not allowed")
	ErrInvalidTeamID = errors.New("db: team ID must not be nil")
)

// IsoLevel specifies a PostgreSQL transaction isolation level.
type IsoLevel string

// Supported PostgreSQL transaction isolation levels.
const (
	IsoDefault        IsoLevel = ""
	IsoReadCommitted  IsoLevel = "read committed"
	IsoRepeatableRead IsoLevel = "repeatable read"
	IsoSerializable   IsoLevel = "serializable"
)

// TxOptions configures transaction isolation and serialization retry behavior.
type TxOptions struct {
	IsoLevel     IsoLevel
	MaxRetries   int
	DisableRetry bool
}

// DefaultMaxRetries is the default retry budget for transient serialization/deadlock errors.
const DefaultMaxRetries = 3

// TeamTransactor is the minimal port domain services depend on for team-scoped FORCE RLS operations.
type TeamTransactor interface {
	WithinTeamTx(ctx context.Context, teamID uuid.UUID, opts *TxOptions, fn func(ctx context.Context, tx Tx) error) error
	WithinTeamRead(ctx context.Context, teamID uuid.UUID, fn func(ctx context.Context, r ReadTx) error) error
}

// GlobalTransactor is the port domain services depend on for multi-statement non-RLS global transactions.
type GlobalTransactor interface {
	WithinGlobalTx(ctx context.Context, opts *TxOptions, fn func(ctx context.Context, tx GlobalTx) error) error
}
