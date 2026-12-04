package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/felinics/memoh/v2/db/migrations"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/store"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

func TestUpdateDeliveryStatusByProviderMessageIDMonotonicOnPostgres(t *testing.T) {
	ctx := t.Context()
	dbtest.RequirePostgres(t)

	cluster, err := dbtest.StartTemplatePostgres(ctx, dbtest.ClusterSpec{
		Migrate: func(mCtx context.Context, cfg db.MigrateConfig) error {
			return db.MigrateUp(mCtx, cfg, migrations.FS, ".")
		},
	})
	if err != nil {
		t.Fatalf("StartTemplatePostgres: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := cluster.Close(context.WithoutCancel(ctx)); closeErr != nil {
			t.Errorf("cluster.Close: %v", closeErr)
		}
	})

	pools := cluster.NewDatabase(t).OpenRolePools(t)
	st := store.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	pepper := []byte("test-monotonic-pepper-0123456789")

	insertRow := func(t *testing.T, msgID string, status public.DeliveryStatus, errCode string) []byte {
		t.Helper()
		rcptHMAC := domain.RecipientHMAC(pepper, msgID+"@example.com")
		if insErr := st.InsertDelivery(ctx, pools.Worker, public.DeliveryRecord{
			CreatedAt:         now,
			ID:                public.NewDeliveryID(),
			Stream:            public.StreamTransactional,
			RecipientHMAC:     rcptHMAC,
			RecipientMasked:   "m***@example.com",
			TemplateID:        public.TemplateTeamInvitedV1,
			ProviderMessageID: msgID,
			Status:            status,
			ErrorCode:         errCode,
		}); insErr != nil {
			t.Fatalf("InsertDelivery(%s, %s): %v", msgID, status, insErr)
		}
		return rcptHMAC
	}

	readRow := func(t *testing.T, rcptHMAC []byte) public.DeliveryRecord {
		t.Helper()
		rows, listErr := st.ListDeliveries(ctx, pools.AdminRO, ports.DeliveriesListQuery{
			RecipientHMAC: rcptHMAC,
			PageLimit:     10,
		})
		if listErr != nil || len(rows) != 1 {
			t.Fatalf("ListDeliveries: rows=%d err=%v", len(rows), listErr)
		}
		return rows[0]
	}

	// 1. Valid forward progression: QUEUED -> SENT -> DELIVERED -> BOUNCED (post-delivery bounce) -> COMPLAINED.
	hmac1 := insertRow(t, "msg-forward-1", public.DeliveryQueued, "")
	for _, step := range []struct {
		next    public.DeliveryStatus
		errCode string
	}{
		{public.DeliverySent, ""},
		{public.DeliveryDelivered, ""},
		{public.DeliveryBounced, "resend.bounce.permanent"},
		{public.DeliveryComplained, "resend.spam_complaint"},
	} {
		n, updErr := st.UpdateDeliveryStatusByProviderMessageID(ctx, pools.AdminRW, step.next, step.errCode, "msg-forward-1")
		if updErr != nil || n != 1 {
			t.Fatalf("forward transition to %s: updated=%d err=%v, want (1, nil)", step.next, n, updErr)
		}
		got := readRow(t, hmac1)
		if got.Status != step.next {
			t.Fatalf("after transition to %s: status=%s", step.next, got.Status)
		}
	}

	// 2. Late/out-of-order regressions from COMPLAINED must all be rejected (0 rows updated).
	for _, regressed := range []public.DeliveryStatus{
		public.DeliveryQueued,
		public.DeliverySent,
		public.DeliveryDelivered,
		public.DeliveryBounced,
		public.DeliveryFailed,
		public.DeliverySuppressed,
	} {
		n, updErr := st.UpdateDeliveryStatusByProviderMessageID(ctx, pools.AdminRW, regressed, "late_err", "msg-forward-1")
		if updErr != nil || n != 0 {
			t.Fatalf("regression COMPLAINED -> %s: updated=%d err=%v, want (0, nil)", regressed, n, updErr)
		}
	}
	if got := readRow(t, hmac1); got.Status != public.DeliveryComplained || got.ErrorCode != "resend.spam_complaint" {
		t.Fatalf("COMPLAINED row was mutated by out-of-order updates: %+v", got)
	}

	// 3. DELIVERED must never regress to SENT or QUEUED.
	hmac2 := insertRow(t, "msg-delivered-2", public.DeliveryDelivered, "")
	for _, regressed := range []public.DeliveryStatus{public.DeliveryQueued, public.DeliverySent} {
		n, updErr := st.UpdateDeliveryStatusByProviderMessageID(ctx, pools.AdminRW, regressed, "", "msg-delivered-2")
		if updErr != nil || n != 0 {
			t.Fatalf("regression DELIVERED -> %s: updated=%d err=%v, want (0, nil)", regressed, n, updErr)
		}
	}
	if got := readRow(t, hmac2); got.Status != public.DeliveryDelivered {
		t.Fatalf("DELIVERED row regressed to %s", got.Status)
	}

	// 4. BOUNCED must never regress to DELIVERED, SENT, QUEUED, or FAILED.
	hmac3 := insertRow(t, "msg-bounced-3", public.DeliveryBounced, "hard_bounce")
	for _, regressed := range []public.DeliveryStatus{
		public.DeliveryQueued,
		public.DeliverySent,
		public.DeliveryDelivered,
		public.DeliveryFailed,
	} {
		n, updErr := st.UpdateDeliveryStatusByProviderMessageID(ctx, pools.AdminRW, regressed, "", "msg-bounced-3")
		if updErr != nil || n != 0 {
			t.Fatalf("regression BOUNCED -> %s: updated=%d err=%v, want (0, nil)", regressed, n, updErr)
		}
	}
	if got := readRow(t, hmac3); got.Status != public.DeliveryBounced || got.ErrorCode != "hard_bounce" {
		t.Fatalf("BOUNCED row was mutated: %+v", got)
	}

	// 5. FAILED must never regress to DELIVERED, SENT, QUEUED, or BOUNCED.
	hmac4 := insertRow(t, "msg-failed-4", public.DeliveryFailed, "smtp.timeout")
	for _, regressed := range []public.DeliveryStatus{
		public.DeliveryQueued,
		public.DeliverySent,
		public.DeliveryDelivered,
		public.DeliveryBounced,
	} {
		n, updErr := st.UpdateDeliveryStatusByProviderMessageID(ctx, pools.AdminRW, regressed, "", "msg-failed-4")
		if updErr != nil || n != 0 {
			t.Fatalf("regression FAILED -> %s: updated=%d err=%v, want (0, nil)", regressed, n, updErr)
		}
	}
	if got := readRow(t, hmac4); got.Status != public.DeliveryFailed {
		t.Fatalf("FAILED row was mutated: %+v", got)
	}

	// 6. SUPPRESSED must never be overwritten by any webhook status.
	hmac5 := insertRow(t, "msg-suppressed-5", public.DeliverySuppressed, "suppressed_hard_bounce")
	for _, incoming := range []public.DeliveryStatus{
		public.DeliveryDelivered,
		public.DeliveryBounced,
		public.DeliveryComplained,
		public.DeliveryFailed,
	} {
		n, updErr := st.UpdateDeliveryStatusByProviderMessageID(ctx, pools.AdminRW, incoming, "", "msg-suppressed-5")
		if updErr != nil || n != 0 {
			t.Fatalf("SUPPRESSED -> %s: updated=%d err=%v, want (0, nil)", incoming, n, updErr)
		}
	}
	if got := readRow(t, hmac5); got.Status != public.DeliverySuppressed {
		t.Fatalf("SUPPRESSED row was mutated: %+v", got)
	}

	// 7. Corrupt template_meta JSONB (non-object JSON) MUST return CodeStoreFailed instead of swallowing json.Unmarshal errors.
	corruptHMAC := domain.RecipientHMAC(pepper, "corrupt-meta@example.com")
	if _, execErr := pools.Worker.RawPool().Exec(
		ctx,
		`INSERT INTO notif_deliveries (
			created_at, id, stream, recipient_hmac, recipient_masked, template_id, template_meta, provider_message_id, status, error_code
		) VALUES ($1, $2, $3, $4, $5, $6, '["not-an-object"]'::jsonb, $7, $8, '')`,
		now, public.NewDeliveryID().UUID(), string(public.StreamTransactional), corruptHMAC, "c***@example.com",
		public.TemplateTeamInvitedV1, "msg-corrupt-meta", string(public.DeliverySent),
	); execErr != nil {
		t.Fatalf("insert corrupt template_meta row: %v", execErr)
	}
	_, corruptErr := st.ListDeliveries(ctx, pools.AdminRO, ports.DeliveriesListQuery{
		RecipientHMAC: corruptHMAC,
		PageLimit:     10,
	})
	_ = apperrtest.RequireError(t, corruptErr, apperr.KindInternal, public.CodeStoreFailed)
}
