// Package store implements PostgreSQL persistence for notif_* tables using sqlc and kernel/db/raw.
package store

import (
	"context"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

var (
	_ ports.EmailStore         = (*Store)(nil)
	_ ports.InboxStore         = (*Store)(nil)
	_ ports.EventsStore        = (*Store)(nil)
	_ ports.AdminStore         = (*Store)(nil)
	_ ports.StateMetricsReader = (*Store)(nil)
)

// Store adapts sqlcgen.Queries to pure notifications domain models and safe apperr values.
type Store struct {
	q *sqlcgen.Queries
}

// New constructs a notifications Store.
func New() *Store {
	return &Store{q: sqlcgen.New()}
}

// EraseUserNotifications hard-deletes the customer's personal notification data.
func (s *Store) EraseUserNotifications(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error {
	conn := raw.UnwrapGlobalTx(tx)
	if err := s.q.EraseUserInbox(ctx, conn, userID); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to erase personal inbox")
	}
	if err := s.q.EraseUserPreferences(ctx, conn, userID); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to erase notification preferences")
	}
	if err := s.q.EraseUserAnnouncementDismissals(ctx, conn, userID); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to erase announcement dismissals")
	}
	return nil
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return in
}

func nonNilBytes(in []byte) []byte {
	if len(in) == 0 {
		return []byte{}
	}
	return in
}
