// Package raw holds sealed opaque transaction tokens unwrapped exclusively by store/, jobs/, and events/.
package raw

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DBTX matches pgx.Tx, *pgxpool.Pool, and sqlcgen's generated DBTX interface.
type DBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Tx is an opaque read-write team-scoped transaction token (with SET LOCAL app.team_id).
type Tx struct {
	tx   pgx.Tx
	fake bool
}

func (Tx) teamReaderSeal()    {}
func (Tx) globalReaderSeal()  {}
func (Tx) globalExecSeal()    {}
func (t Tx) unwrapDBTX() DBTX { return unwrapPgxTx(t.tx, t.fake, "Tx") }

// ReadTx is an opaque read-only team-scoped transaction token (pgx.ReadOnly + SET LOCAL app.team_id).
type ReadTx struct {
	tx   pgx.Tx
	fake bool
}

func (ReadTx) teamReaderSeal()    {}
func (ReadTx) globalReaderSeal()  {}
func (r ReadTx) unwrapDBTX() DBTX { return unwrapPgxTx(r.tx, r.fake, "ReadTx") }

// GlobalTx is an opaque read-write transaction token for non-RLS global tables.
type GlobalTx struct {
	tx   pgx.Tx
	fake bool
}

func (GlobalTx) globalReaderSeal()  {}
func (GlobalTx) globalExecSeal()    {}
func (g GlobalTx) unwrapDBTX() DBTX { return unwrapPgxTx(g.tx, g.fake, "GlobalTx") }

// GlobalHandle wraps a pool or DBTX for non-RLS global tables.
type GlobalHandle struct {
	dbtx DBTX
	fake bool
}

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

// Reader is satisfied ONLY by Tx and ReadTx (both guarantee SET LOCAL app.team_id).
type Reader interface {
	teamReaderSeal()
	unwrapDBTX() DBTX
}

// GlobalReader is satisfied by *Pool, GlobalHandle, GlobalTx, Tx, and ReadTx.
type GlobalReader interface {
	globalReaderSeal()
	unwrapDBTX() DBTX
}

// GlobalExec is satisfied by *Pool, GlobalHandle, GlobalTx, and Tx.
type GlobalExec interface {
	globalExecSeal()
	unwrapDBTX() DBTX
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

// NewTx wraps a real pgx.Tx into a sealed team-scoped read-write Tx token.
func NewTx(tx pgx.Tx) Tx { return Tx{tx: tx} }

// NewReadTx wraps a real pgx.Tx into a sealed team-scoped read-only ReadTx token.
func NewReadTx(tx pgx.Tx) ReadTx { return ReadTx{tx: tx} }

// NewGlobalTx wraps a real pgx.Tx into a sealed non-RLS GlobalTx token.
func NewGlobalTx(tx pgx.Tx) GlobalTx { return GlobalTx{tx: tx} }

// NewGlobalHandle wraps a real DBTX into a sealed non-RLS GlobalHandle.
func NewGlobalHandle(dbtx DBTX) GlobalHandle { return GlobalHandle{dbtx: dbtx} }

// NewFakeTx constructs an opaque fake Tx token for in-memory unit tests.
func NewFakeTx() Tx { return Tx{fake: true} }

// NewFakeReadTx constructs an opaque fake ReadTx token for in-memory unit tests.
func NewFakeReadTx() ReadTx { return ReadTx{fake: true} }

// NewFakeGlobalTx constructs an opaque fake GlobalTx token for in-memory unit tests.
func NewFakeGlobalTx() GlobalTx { return GlobalTx{fake: true} }

// NewFakeGlobalHandle constructs an opaque fake GlobalHandle for in-memory unit tests.
func NewFakeGlobalHandle() GlobalHandle { return GlobalHandle{fake: true} }

// UnwrapTx extracts the underlying pgx.Tx from a sealed Tx token.
func UnwrapTx(tx Tx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "Tx") }

// UnwrapReadTx extracts the underlying pgx.Tx from a sealed ReadTx token.
func UnwrapReadTx(tx ReadTx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "ReadTx") }

// UnwrapGlobalTx extracts the underlying pgx.Tx from a sealed GlobalTx token.
func UnwrapGlobalTx(tx GlobalTx) pgx.Tx { return unwrapPgxTx(tx.tx, tx.fake, "GlobalTx") }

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
