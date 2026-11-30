// Package store implements PostgreSQL persistence for audit_team_events using sqlc and kernel/db/raw.
package store

import (
	"context"
	"encoding/json/v2"
	"uuid"

	"github.com/felinics/memoh/v2/domains/audit/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/audit/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

// Store adapts sqlcgen.Queries to pure domain types and apperr errors.
type Store struct {
	q *sqlcgen.Queries
}

// New constructs an audit Store.
func New() *Store {
	return &Store{q: sqlcgen.New()}
}

// InsertTeamEvent appends an immutable row to audit_team_events inside caller's team-scoped transaction.
func (s *Store) InsertTeamEvent(ctx context.Context, tx db.Tx, evt public.TeamEvent) (public.TeamEvent, error) {
	metaBytes, err := marshalMetadata(evt.Metadata)
	if err != nil {
		return public.TeamEvent{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid audit event metadata")
	}

	pgxTx := raw.UnwrapTx(tx)
	row, err := s.q.InsertTeamEvent(ctx, pgxTx, sqlcgen.InsertTeamEventParams{
		ID:         evt.ID.UUID(),
		TeamID:     evt.TeamID,
		ActorType:  string(evt.ActorType),
		ActorID:    evt.ActorID,
		Action:     evt.Action,
		TargetType: evt.TargetType,
		TargetID:   evt.TargetID,
		Metadata:   metaBytes,
		OccurredAt: evt.OccurredAt,
	})
	if err != nil {
		return public.TeamEvent{}, apperr.Wrap(err, apperr.KindInternal, public.CodePersistFailed, "failed to persist team audit event")
	}
	return toDomainEvent(row)
}

// ListTeamEvents lists audit events for a single team inside a FORCE RLS read transaction.
func (s *Store) ListTeamEvents(ctx context.Context, r db.Reader, params public.ListTeamEventsParams) ([]public.TeamEvent, error) {
	dbtx := raw.UnwrapReader(r)
	rows, err := s.q.ListTeamEvents(ctx, dbtx, sqlcgen.ListTeamEventsParams{
		TeamID:    params.TeamID,
		Action:    params.Action,
		PageLimit: params.Limit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeQueryFailed, "failed to list team audit events")
	}
	return toDomainEvents(rows)
}

// ListAdminTeamEvents lists audit events on the isolated staff read-only plane.
func (s *Store) ListAdminTeamEvents(ctx context.Context, r db.GlobalReader, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListAdminTeamEvents(ctx, dbtx, sqlcgen.ListAdminTeamEventsParams{
		TeamID:    teamID,
		Action:    action,
		PageLimit: limit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeQueryFailed, "failed to list admin audit events")
	}
	return toDomainEvents(rows)
}

func marshalMetadata(meta map[string]any) ([]byte, error) {
	if len(meta) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(meta)
}

func toDomainEvent(row sqlcgen.AuditTeamEvent) (public.TeamEvent, error) {
	meta := make(map[string]any)
	if len(row.Metadata) > 0 {
		if err := json.Unmarshal(row.Metadata, &meta); err != nil {
			return public.TeamEvent{}, apperr.Wrap(err, apperr.KindInternal, public.CodeQueryFailed, "failed to decode audit event metadata")
		}
	}
	return public.TeamEvent{
		ID:         public.EventIDFromUUID(row.ID),
		TeamID:     row.TeamID,
		ActorType:  public.ActorType(row.ActorType),
		ActorID:    row.ActorID,
		Action:     row.Action,
		TargetType: row.TargetType,
		TargetID:   row.TargetID,
		Metadata:   meta,
		OccurredAt: row.OccurredAt,
	}, nil
}

func toDomainEvents(rows []sqlcgen.AuditTeamEvent) ([]public.TeamEvent, error) {
	out := make([]public.TeamEvent, 0, len(rows))
	for _, row := range rows {
		evt, err := toDomainEvent(row)
		if err != nil {
			return nil, err
		}
		out = append(out, evt)
	}
	return out, nil
}
