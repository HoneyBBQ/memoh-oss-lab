package authctx_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

type optsCapturingGlobalTransactor struct {
	inner      *dbtest.FakeGlobalTransactor
	seenOpts   []*db.TxOptions
	committed  int
	rolledBack int
}

type retryingGlobalTransactor struct {
	failCommitAttempts int
	attempts           int
	commitErr          error
}

type observingTxAuditor struct {
	recordingTxAuditor
	committed []authctx.AdminAuditReceipt
}

func (g *optsCapturingGlobalTransactor) WithinGlobalRead(
	ctx context.Context,
	opts *db.TxOptions,
	fn func(context.Context, db.GlobalReader) error,
) error {
	return g.inner.WithinGlobalRead(ctx, opts, fn)
}

func (g *optsCapturingGlobalTransactor) WithinGlobalTx(
	ctx context.Context,
	opts *db.TxOptions,
	fn func(context.Context, db.GlobalTx) error,
) error {
	g.seenOpts = append(g.seenOpts, opts)
	err := g.inner.WithinGlobalTx(ctx, opts, fn)
	if err != nil {
		g.rolledBack++
		return err
	}
	g.committed++
	return nil
}

func TestWithinAuditedGlobalTxWithOptsForwardsTxOptionsAndPreservesAtomicity(t *testing.T) {
	t.Parallel()

	staffCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:     authctx.PlaneStaff,
		ActorID:   uuid.NewV7(),
		StaffRole: "ADMIN",
	})
	validIn := authctx.AdminAuditInput{
		Action:     "iam.staff.flag.upsert",
		TargetType: "FLAG",
		TargetID:   "feature.beta",
		Reason:     "ticket #401",
	}

	// 1. Atomic TxAdminAuditor path forwards db.IsoSerializable on a pure db.GlobalTransactor and commits atomically.
	gtx := &optsCapturingGlobalTransactor{inner: &dbtest.FakeGlobalTransactor{}}
	aud := &recordingTxAuditor{durable: true}
	isoOpts := &db.TxOptions{IsoLevel: db.IsoSerializable, MaxRetries: 5}

	var fnRan bool
	if err := authctx.WithinAuditedGlobalTxWithOpts(staffCtx, aud, gtx, isoOpts, validIn, func(context.Context, db.GlobalTx) error {
		fnRan = true
		return nil
	}); err != nil {
		t.Fatalf("WithinAuditedGlobalTxWithOpts happy path failed: %v", err)
	}
	if !fnRan || gtx.committed != 1 || gtx.rolledBack != 0 || aud.recordTxCalls != 1 || aud.failureCalls != 0 {
		t.Fatalf("unexpected atomic state: fnRan=%v committed=%d rolledBack=%d record=%d fail=%d",
			fnRan, gtx.committed, gtx.rolledBack, aud.recordTxCalls, aud.failureCalls)
	}
	if len(gtx.seenOpts) != 1 || gtx.seenOpts[0] == nil || gtx.seenOpts[0].IsoLevel != db.IsoSerializable || gtx.seenOpts[0].MaxRetries != 5 {
		t.Fatalf("expected IsoSerializable/MaxRetries=5 forwarded to WithinGlobalTx, got %+v", gtx.seenOpts)
	}

	// 2. Audit persistence error rolls back the serializable transaction without invoking failure logger.
	auditErr := errors.New("audit insert failed")
	aud.recordTxErr = auditErr
	if err := authctx.WithinAuditedGlobalTxWithOpts(staffCtx, aud, gtx, isoOpts, validIn, func(context.Context, db.GlobalTx) error {
		return nil
	}); !errors.Is(err, auditErr) {
		t.Fatalf("expected auditErr, got %v", err)
	}
	if gtx.rolledBack != 1 || aud.failureCalls != 0 {
		t.Fatalf("expected rollback without failure logging: rolledBack=%d fail=%d", gtx.rolledBack, aud.failureCalls)
	}
	aud.recordTxErr = nil

	// 3. Callback error rolls back the serializable transaction and calls best-effort failure audit outside tx.
	bizErr := errors.New("segment still referenced")
	if err := authctx.WithinAuditedGlobalTxWithOpts(staffCtx, aud, gtx, isoOpts, validIn, func(context.Context, db.GlobalTx) error {
		return bizErr
	}); !errors.Is(err, bizErr) {
		t.Fatalf("expected bizErr, got %v", err)
	}
	if gtx.rolledBack != 2 || aud.failureCalls != 1 || !errors.Is(aud.lastFailureErr, bizErr) {
		t.Fatalf("expected rollback with best-effort failure audit: rolledBack=%d fail=%d lastErr=%v",
			gtx.rolledBack, aud.failureCalls, aud.lastFailureErr)
	}

	// 4. Legacy non-TxAdminAuditor fallback also forwards opts to WithinGlobalTx.
	legacyGtx := &optsCapturingGlobalTransactor{inner: &dbtest.FakeGlobalTransactor{}}
	legacyAud := &legacyOnlyAuditor{}
	if err := authctx.WithinAuditedGlobalTxWithOpts(staffCtx, legacyAud, legacyGtx, isoOpts, validIn, func(context.Context, db.GlobalTx) error {
		return nil
	}); err != nil {
		t.Fatalf("legacy WithinAuditedGlobalTxWithOpts failed: %v", err)
	}
	if legacyAud.scopeCalls != 1 || len(legacyGtx.seenOpts) != 1 || legacyGtx.seenOpts[0] == nil || legacyGtx.seenOpts[0].IsoLevel != db.IsoSerializable {
		t.Fatalf("expected legacy fallback to forward IsoSerializable, got scope=%d opts=%+v", legacyAud.scopeCalls, legacyGtx.seenOpts)
	}

	// 5. WithinAuditedGlobalTx delegates with nil opts.
	nilOptsGtx := &optsCapturingGlobalTransactor{inner: &dbtest.FakeGlobalTransactor{}}
	if err := authctx.WithinAuditedGlobalTx(staffCtx, aud, nilOptsGtx, validIn, func(context.Context, db.GlobalTx) error {
		return nil
	}); err != nil {
		t.Fatalf("WithinAuditedGlobalTx with GlobalTransactor failed: %v", err)
	}
	if len(nilOptsGtx.seenOpts) != 1 || nilOptsGtx.seenOpts[0] != nil {
		t.Fatalf("expected WithinAuditedGlobalTx to pass nil opts, got %+v", nilOptsGtx.seenOpts)
	}
}

func (r *retryingGlobalTransactor) WithinGlobalRead(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalReader) error) error {
	return fn(ctx, dbtest.FakeGlobalReader())
}

func (r *retryingGlobalTransactor) WithinGlobalTx(ctx context.Context, _ *db.TxOptions, fn func(context.Context, db.GlobalTx) error) error {
	for {
		r.attempts++
		if err := fn(ctx, dbtest.FakeGlobalTx()); err != nil {
			return err
		}
		if r.attempts <= r.failCommitAttempts {
			if r.commitErr != nil {
				return r.commitErr
			}
			continue
		}
		return nil
	}
}

func (o *observingTxAuditor) RecordStaffAuditCommitted(_ context.Context, receipt authctx.AdminAuditReceipt) {
	o.committed = append(o.committed, receipt)
}

func TestStaffAuditCommitObserverFiresOnceAfterRetryAndNeverOnCommitFailure(t *testing.T) {
	t.Parallel()

	staffCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:     authctx.PlaneStaff,
		ActorID:   uuid.NewV7(),
		StaffRole: "ADMIN",
	})
	validIn := authctx.AdminAuditInput{
		Action:     "iam.staff.setting.update",
		TargetType: "SETTING",
		TargetID:   "setting-1",
		Reason:     "change request #555",
	}

	// 1. Retried commit invokes RecordStaffAuditGlobalTx twice, but RecordStaffAuditCommitted strictly once after commit.
	retrying := &retryingGlobalTransactor{failCommitAttempts: 1}
	obs := &observingTxAuditor{}
	obs.durable = true
	if err := authctx.WithinAuditedGlobalTx(staffCtx, obs, retrying, validIn, func(context.Context, db.GlobalTx) error {
		return nil
	}); err != nil {
		t.Fatalf("WithinAuditedGlobalTx retry failed: %v", err)
	}
	if retrying.attempts != 2 || obs.recordTxCalls != 2 || len(obs.committed) != 1 || !obs.committed[0].Durable {
		t.Fatalf("expected 2 tx attempts and exactly 1 post-commit observer call, got attempts=%d record=%d committed=%+v",
			retrying.attempts, obs.recordTxCalls, obs.committed)
	}

	// 2. Terminal commit failure invokes RecordStaffAuditCommitted zero times.
	commitErr := errors.New("serialization failure exhausted")
	failing := &retryingGlobalTransactor{failCommitAttempts: 1, commitErr: commitErr}
	obsFail := &observingTxAuditor{}
	obsFail.durable = true
	if err := authctx.WithinAuditedGlobalTx(staffCtx, obsFail, failing, validIn, func(context.Context, db.GlobalTx) error {
		return nil
	}); !errors.Is(err, commitErr) {
		t.Fatalf("expected commitErr, got %v", err)
	}
	if obsFail.recordTxCalls != 1 || len(obsFail.committed) != 0 {
		t.Fatalf("observer must not fire on failed commit: record=%d committed=%+v", obsFail.recordTxCalls, obsFail.committed)
	}
}
