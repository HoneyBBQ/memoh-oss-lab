// Package store is the exclusive persistence boundary for the template domain, unwrapping opaque db tokens via kernel/db/raw.
package store

import (
	"context"
	"errors"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// Store implements service.Store and translates driver errors into safe domain apperr values.
type Store struct{}

// New constructs a Store instance.
func New() *Store {
	return &Store{}
}

// InsertItem demonstrates unwrapping db.Tx; replace with sqlcgen queries when scaffolding a concrete domain.
func (s *Store) InsertItem(_ context.Context, tx db.Tx, item public.Item) (public.Item, error) {
	_ = raw.UnwrapTx(tx)
	return item, nil
}

// ListItems demonstrates unwrapping db.Reader (guaranteed to carry SET LOCAL app.team_id).
func (s *Store) ListItems(_ context.Context, r db.Reader, _ uuid.UUID, _ int32) ([]public.Item, error) {
	_ = raw.UnwrapReader(r)
	return []public.Item{}, nil
}

// ListAdminItems demonstrates unwrapping db.GlobalReader on the isolated admin plane.
func (s *Store) ListAdminItems(_ context.Context, r db.GlobalReader, _ int32) ([]public.Item, error) {
	_ = raw.UnwrapGlobalReader(r)
	return []public.Item{}, nil
}

// RecordInboxEvent inserts into event_inbox with ON CONFLICT DO NOTHING for at-least-once consumer idempotency.
func (s *Store) RecordInboxEvent(ctx context.Context, tx db.Tx, consumerName string, eventID uuid.UUID) (bool, error) {
	pgxTx := raw.UnwrapTx(tx)
	tag, err := pgxTx.Exec(
		ctx,
		`INSERT INTO event_inbox (consumer_name, event_id) VALUES ($1, $2) ON CONFLICT (consumer_name, event_id) DO NOTHING`,
		consumerName,
		eventID,
	)
	if err != nil {
		return false, translateError(err)
	}
	return tag.RowsAffected() == 1, nil
}

func translateError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return public.ErrNotFound()
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
		return apperr.Wrap(err, apperr.KindConflict, public.CodeConflict, "template item already exists")
	}
	return apperr.Wrap(err, apperr.KindInternal, "template.store_error", "failed to execute template database operation")
}
