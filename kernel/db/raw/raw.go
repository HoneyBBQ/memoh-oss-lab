// Package raw holds sealed opaque transaction tokens unwrapped exclusively by store/, jobs/, and events/.
package raw

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DBTX matches pgx.Tx, *pgxpool.Pool, and sqlcgen's generated DBTX interface.
type DBTX interface {
	// Exec executes a SQL statement without returning rows.
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	// Query executes a SQL query returning multiple rows.
	Query(context.Context, string, ...any) (pgx.Rows, error)
	// QueryRow executes a SQL query expected to return at most one row.
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Tx is an opaque read-write team-scoped transaction token (with SET LOCAL app.team_id).
type Tx struct {
	tx   pgx.Tx
	fake bool
}

// ReadTx is an opaque read-only team-scoped transaction token (pgx.ReadOnly + SET LOCAL app.team_id).
type ReadTx struct {
	tx   pgx.Tx
	fake bool
}

// GlobalTx is an opaque read-write transaction token for non-RLS global tables.
type GlobalTx struct {
	tx   pgx.Tx
	fake bool
}

// SystemReadTx is an opaque read-only cross-tenant transaction token (pgx.ReadOnly + SET LOCAL ROLE role_system_ro).
type SystemReadTx struct {
	tx   pgx.Tx
	fake bool
}

// GlobalHandle wraps a pool or DBTX for non-RLS global tables.
type GlobalHandle struct {
	dbtx DBTX
	fake bool
}

// GlobalReader is satisfied by *Pool, GlobalHandle, GlobalTx, SystemReadTx, Tx, and ReadTx.
type GlobalReader interface {
	globalReaderSeal()
	unwrapDBTX() DBTX
}

// Reader is satisfied ONLY by Tx and ReadTx (both guarantee SET LOCAL app.team_id).
type Reader interface {
	GlobalReader
	teamReaderSeal()
}

// GlobalExec is satisfied by *Pool, GlobalHandle, GlobalTx, and Tx.
type GlobalExec interface {
	GlobalReader
	globalExecSeal()
}

// ScopedReader is satisfied ONLY by Tx and GlobalTx, exposing read-only global query access and
// internal transaction-local GUC scope switching via db.WithTeamReadScope without write methods.
type ScopedReader interface {
	GlobalReader
	scopedReaderSeal()
	unwrapScopedTx() (pgx.Tx, bool)
}

// NewTx wraps a real pgx.Tx into a sealed team-scoped read-write Tx token.
func NewTx(tx pgx.Tx) Tx { return Tx{tx: tx} }

// NewReadTx wraps a real pgx.Tx into a sealed team-scoped read-only ReadTx token.
func NewReadTx(tx pgx.Tx) ReadTx { return ReadTx{tx: tx} }

// NewGlobalTx wraps a real pgx.Tx into a sealed non-RLS GlobalTx token.
func NewGlobalTx(tx pgx.Tx) GlobalTx { return GlobalTx{tx: tx} }

// NewSystemReadTx wraps a real pgx.Tx into a sealed read-only system SystemReadTx token.
func NewSystemReadTx(tx pgx.Tx) SystemReadTx { return SystemReadTx{tx: tx} }

// NewGlobalHandle wraps a real DBTX into a sealed non-RLS GlobalHandle.
func NewGlobalHandle(dbtx DBTX) GlobalHandle { return GlobalHandle{dbtx: dbtx} }

// NewFakeTx constructs an opaque fake Tx token for in-memory unit tests.
func NewFakeTx() Tx { return Tx{fake: true} }

// NewFakeReadTx constructs an opaque fake ReadTx token for in-memory unit tests.
func NewFakeReadTx() ReadTx { return ReadTx{fake: true} }

// NewFakeGlobalTx constructs an opaque fake GlobalTx token for in-memory unit tests.
func NewFakeGlobalTx() GlobalTx { return GlobalTx{fake: true} }

// NewFakeSystemReadTx constructs an opaque fake SystemReadTx token for in-memory unit tests.
func NewFakeSystemReadTx() SystemReadTx { return SystemReadTx{fake: true} }

// NewFakeGlobalHandle constructs an opaque fake GlobalHandle for in-memory unit tests.
func NewFakeGlobalHandle() GlobalHandle { return GlobalHandle{fake: true} }

// UnwrapTx extracts the underlying pgx.Tx from a sealed Tx token.
func UnwrapTx(tx Tx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "Tx") }

// UnwrapReadTx extracts the underlying pgx.Tx from a sealed ReadTx token.
func UnwrapReadTx(tx ReadTx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "ReadTx") }

// UnwrapGlobalTx extracts the underlying pgx.Tx from a sealed GlobalTx token.
func UnwrapGlobalTx(tx GlobalTx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "GlobalTx") }

// UnwrapSystemReadTx extracts the underlying pgx.Tx from a sealed SystemReadTx token.
func UnwrapSystemReadTx(tx SystemReadTx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "SystemReadTx") }

// UnwrapReader extracts the underlying DBTX from a team-scoped Reader token.
func UnwrapReader(r Reader) DBTX {
	if r == nil {
		panic("db/raw: attempted to unwrap nil Reader")
	}
	return r.unwrapDBTX()
}

// UnwrapGlobalReader extracts the underlying DBTX from a GlobalReader handle.
func UnwrapGlobalReader(r GlobalReader) DBTX {
	if r == nil {
		panic("db/raw: attempted to unwrap nil GlobalReader")
	}
	return r.unwrapDBTX()
}

// UnwrapGlobalExec extracts the underlying DBTX from a GlobalExec handle.
func UnwrapGlobalExec(g GlobalExec) DBTX {
	if g == nil {
		panic("db/raw: attempted to unwrap nil GlobalExec")
	}
	return g.unwrapDBTX()
}

// UnwrapScopedReaderTx extracts the underlying pgx.Tx from a ScopedReader token, reporting fake=true
// for in-memory dbtest tokens so db.WithTeamReadScope can operate offline without touching PostgreSQL.
func UnwrapScopedReaderTx(s ScopedReader) (pgx.Tx, bool) {
	if s == nil {
		panic("db/raw: attempted to unwrap nil ScopedReader")
	}
	return s.unwrapScopedTx()
}

func (Tx) teamReaderSeal()    {}
func (Tx) globalReaderSeal()  {}
func (Tx) globalExecSeal()    {}
func (Tx) scopedReaderSeal()  {}
func (t Tx) unwrapDBTX() DBTX { return unwrapPgxTx(t.tx, t.fake, "Tx") }
func (t Tx) unwrapScopedTx() (pgx.Tx, bool) {
	if t.fake {
		return nil, true
	}
	return unwrapPgxTx(t.tx, false, "Tx"), false
}

func (ReadTx) teamReaderSeal()    {}
func (ReadTx) globalReaderSeal()  {}
func (r ReadTx) unwrapDBTX() DBTX { return unwrapPgxTx(r.tx, r.fake, "ReadTx") }

func (GlobalTx) globalReaderSeal()  {}
func (GlobalTx) globalExecSeal()    {}
func (GlobalTx) scopedReaderSeal()  {}
func (g GlobalTx) unwrapDBTX() DBTX { return unwrapPgxTx(g.tx, g.fake, "GlobalTx") }
func (g GlobalTx) unwrapScopedTx() (pgx.Tx, bool) {
	if g.fake {
		return nil, true
	}
	return unwrapPgxTx(g.tx, false, "GlobalTx"), false
}

func (SystemReadTx) globalReaderSeal()  {}
func (s SystemReadTx) unwrapDBTX() DBTX { return unwrapPgxTx(s.tx, s.fake, "SystemReadTx") }

func (GlobalHandle) globalReaderSeal() {}
func (GlobalHandle) globalExecSeal()   {}
func (h GlobalHandle) unwrapDBTX() DBTX {
	if h.fake {
		panic("db/raw: attempted to unwrap fake GlobalHandle created by dbtest")
	}
	if h.dbtx == nil {
		panic("db/raw: attempted to unwrap zero-value GlobalHandle")
	}
	return h.dbtx
}

func unwrapPgxTx(tx pgx.Tx, fake bool, kind string) pgx.Tx {
	if fake {
		panic("db/raw: attempted to unwrap fake " + kind + " created by dbtest")
	}
	if tx == nil {
		panic("db/raw: attempted to unwrap zero-value " + kind)
	}
	return tx
}
