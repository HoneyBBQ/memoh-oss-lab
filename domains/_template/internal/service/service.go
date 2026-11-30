package service

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

// FlagEnableTemplateWrites gates write operations for progressive rollout or emergency kill-switch.
const FlagEnableTemplateWrites = "template.writes_enabled"

// Options configures domain service limits without creating package import cycles.
type Options struct {
	MaxItemsPerTeam int
}

// Service coordinates transactions, domain events, background jobs, and feature flags.
type Service struct {
	opts        Options
	tx          db.TeamTransactor
	adminReader db.GlobalReader
	store       Store
	events      events.Publisher
	jobs        jobs.Enqueuer
	flags       flags.Evaluator
}

// New constructs a template domain Service.
func New(
	opts Options,
	tx db.TeamTransactor,
	adminReader db.GlobalReader,
	store Store,
	pub events.Publisher,
	enq jobs.Enqueuer,
	flagEval flags.Evaluator,
) *Service {
	if opts.MaxItemsPerTeam <= 0 {
		opts.MaxItemsPerTeam = 100
	}
	return &Service{
		opts:        opts,
		tx:          tx,
		adminReader: adminReader,
		store:       store,
		events:      pub,
		jobs:        enq,
		flags:       flagEval,
	}
}

// CreateItem validates input, enforces feature flags, persists the item inside WithinTeamTx,
// and atomically publishes a CloudEvent plus a background job.
func (s *Service) CreateItem(ctx context.Context, in public.CreateItemInput) (public.Item, error) {
	name := strings.TrimSpace(in.Name)
	if in.TeamID == uuid.Nil() || in.ActorID == uuid.Nil() || name == "" {
		return public.Item{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id, actor_id, and non-empty name are required")
	}
	if s.flags != nil && !s.flags.Bool(ctx, FlagEnableTemplateWrites, in.TeamID, true) {
		return public.Item{}, apperr.New(apperr.KindPermissionDenied, public.CodeFeatureBlocked, "template item creation is currently disabled")
	}
	if s.tx == nil {
		return public.Item{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "database transactor is not configured")
	}

	candidate := public.Item{
		ID:        public.NewItemID(),
		TeamID:    in.TeamID,
		Name:      name,
		CreatedBy: in.ActorID,
		CreatedAt: time.Now().UTC(),
	}

	var created public.Item
	err := s.tx.WithinTeamTx(ctx, in.TeamID, nil, func(txCtx context.Context, tx db.Tx) error {
		saved, err := s.store.InsertItem(txCtx, tx, candidate)
		if err != nil {
			return err
		}
		created = saved

		if s.events != nil {
			if err := s.events.PublishTx(txCtx, tx, events.Envelope{
				ID:      uuid.NewV7(),
				Source:  public.EventSource,
				Type:    public.EventItemCreatedV1,
				TeamID:  in.TeamID,
				Subject: saved.ID.String(),
				Time:    saved.CreatedAt,
				Data: public.ItemCreatedV1{
					ItemID:    saved.ID.UUID(),
					TeamID:    saved.TeamID,
					Name:      saved.Name,
					CreatedBy: saved.CreatedBy,
					CreatedAt: saved.CreatedAt,
				},
			}); err != nil {
				return err
			}
		}

		if s.jobs != nil {
			if err := s.jobs.InsertTx(txCtx, tx, SyncItemJobArgs{
				TeamID: in.TeamID,
				ItemID: saved.ID.UUID(),
			}, &jobs.InsertOpts{Queue: QueueName}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return public.Item{}, err
	}
	return created, nil
}

// ListItems reads team-scoped items inside a FORCE RLS read-only transaction.
func (s *Service) ListItems(ctx context.Context, teamID uuid.UUID, limit int32) ([]public.Item, error) {
	if teamID == uuid.Nil() {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id is required")
	}
	if s.tx == nil {
		return []public.Item{}, nil
	}
	clamped := clampLimit(limit)

	var out []public.Item
	err := s.tx.WithinTeamRead(ctx, teamID, func(txCtx context.Context, r db.ReadTx) error {
		items, err := s.store.ListItems(txCtx, r, teamID, clamped)
		if err != nil {
			return err
		}
		out = items
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListAdminItems reads items across teams using the isolated read-only admin handle.
func (s *Service) ListAdminItems(ctx context.Context, limit int32) ([]public.Item, error) {
	if s.adminReader == nil {
		return []public.Item{}, nil
	}
	return s.store.ListAdminItems(ctx, s.adminReader, clampLimit(limit))
}

// HandleInboxEvent records an upstream CloudEvent idempotently inside the team's RLS sandbox.
func (s *Service) HandleInboxEvent(ctx context.Context, consumerName string, evt events.Envelope) error {
	if evt.TeamID == uuid.Nil() || evt.ID == uuid.Nil() {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "event team_id and id are required")
	}
	return s.tx.WithinTeamTx(ctx, evt.TeamID, nil, func(txCtx context.Context, tx db.Tx) error {
		_, err := s.store.RecordInboxEvent(txCtx, tx, consumerName, evt.ID)
		return err
	})
}

// SyncItem executes background reconciliation for a single team item.
func (s *Service) SyncItem(ctx context.Context, teamID, itemID uuid.UUID) error {
	if teamID == uuid.Nil() || itemID == uuid.Nil() {
		return nil
	}
	_, err := s.ListItems(ctx, teamID, 1)
	return err
}

func clampLimit(limit int32) int32 {
	if limit <= 0 {
		return 50
	}
	if limit > 100 {
		return 100
	}
	return limit
}
