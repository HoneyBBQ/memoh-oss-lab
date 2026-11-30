package service

import (
	"context"
	"maps"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/audit/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

// Options configures pagination limits for the audit Service.
type Options struct {
	DefaultPageSize int32
	MaxPageSize     int32
}

// Service implements immutable team audit event recording and tenant/admin querying.
type Service struct {
	opts        Options
	tx          db.TeamTransactor
	adminReader db.GlobalReader
	store       Store
}

// New constructs an audit Service.
func New(
	opts Options,
	tx db.TeamTransactor,
	adminReader db.GlobalReader,
	store Store,
) *Service {
	if opts.DefaultPageSize <= 0 {
		opts.DefaultPageSize = 50
	}
	if opts.MaxPageSize <= 0 {
		opts.MaxPageSize = 100
	}
	return &Service{
		opts:        opts,
		tx:          tx,
		adminReader: adminReader,
		store:       store,
	}
}

// RecordTeamEvent validates and persists an immutable team audit event inside its own WithinTeamTx.
func (s *Service) RecordTeamEvent(ctx context.Context, in public.TeamEventInput) (public.TeamEvent, error) {
	candidate, err := prepareEvent(in)
	if err != nil {
		return public.TeamEvent{}, err
	}
	if s.tx == nil {
		return public.TeamEvent{}, apperr.New(apperr.KindInternal, public.CodePersistFailed, "database transactor is not configured")
	}

	var recorded public.TeamEvent
	err = s.tx.WithinTeamTx(ctx, candidate.TeamID, nil, func(txCtx context.Context, tx db.Tx) error {
		saved, insertErr := s.store.InsertTeamEvent(txCtx, tx, candidate)
		if insertErr != nil {
			return insertErr
		}
		recorded = saved
		return nil
	})
	if err != nil {
		return public.TeamEvent{}, err
	}
	return recorded, nil
}

// RecordTeamEventTx validates and persists an immutable team audit event inside the caller's existing db.Tx.
func (s *Service) RecordTeamEventTx(ctx context.Context, tx db.Tx, in public.TeamEventInput) (public.TeamEvent, error) {
	candidate, err := prepareEvent(in)
	if err != nil {
		return public.TeamEvent{}, err
	}
	return s.store.InsertTeamEvent(ctx, tx, candidate)
}

// ListTeamEvents returns team-scoped audit events inside a FORCE RLS read-only transaction.
func (s *Service) ListTeamEvents(ctx context.Context, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error) {
	if teamID == uuid.Nil() {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id is required")
	}
	if s.tx == nil {
		return nil, apperr.New(apperr.KindInternal, public.CodeQueryFailed, "database transactor is not configured")
	}
	params := public.ListTeamEventsParams{
		TeamID: teamID,
		Action: strings.TrimSpace(action),
		Limit:  s.clampLimit(limit),
	}

	var events []public.TeamEvent
	err := s.tx.WithinTeamRead(ctx, teamID, func(txCtx context.Context, r db.ReadTx) error {
		rows, readErr := s.store.ListTeamEvents(txCtx, r, params)
		if readErr != nil {
			return readErr
		}
		events = rows
		return nil
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

// ListAdminEvents returns audit events across teams via the isolated staff read-only database handle.
func (s *Service) ListAdminEvents(ctx context.Context, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error) {
	if s.adminReader == nil {
		return nil, apperr.New(apperr.KindInternal, public.CodeQueryFailed, "admin read-only database pool is not configured")
	}
	return s.store.ListAdminTeamEvents(ctx, s.adminReader, teamID, strings.TrimSpace(action), s.clampLimit(limit))
}

func (s *Service) clampLimit(limit int32) int32 {
	if limit <= 0 {
		return s.opts.DefaultPageSize
	}
	if limit > s.opts.MaxPageSize {
		return s.opts.MaxPageSize
	}
	return limit
}

func prepareEvent(in public.TeamEventInput) (public.TeamEvent, error) {
	action := strings.TrimSpace(in.Action)
	targetType := strings.TrimSpace(in.TargetType)
	targetID := strings.TrimSpace(in.TargetID)
	actorType := in.ActorType
	if actorType == "" {
		actorType = public.ActorCustomer
	}

	if in.TeamID == uuid.Nil() {
		return public.TeamEvent{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "audit event team_id is required")
	}
	if in.ActorID == uuid.Nil() {
		return public.TeamEvent{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "audit event actor_id is required")
	}
	if action == "" || targetType == "" || targetID == "" {
		return public.TeamEvent{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "audit event action, target_type, and target_id are required")
	}

	occurredAt := in.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}

	meta := maps.Clone(in.Metadata)
	if meta == nil {
		meta = make(map[string]any)
	}

	return public.TeamEvent{
		ID:         public.NewEventID(),
		TeamID:     in.TeamID,
		ActorType:  actorType,
		ActorID:    in.ActorID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Metadata:   meta,
		OccurredAt: occurredAt,
	}, nil
}
