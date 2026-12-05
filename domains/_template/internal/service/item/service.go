// Package item coordinates team-scoped template item use cases and their transactional side effects.
package item

import (
	"context"
	"encoding/json/v2"
	"log/slog"
	"strings"
	"time"
	"uuid"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/domains/_template/internal/domain"
	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

// FlagEnableTemplateWrites gates write operations for progressive rollout or emergency kill-switch.
const FlagEnableTemplateWrites = "template.writes_enabled"

const (
	defaultMaxItemsPerTeam = 100
	telemetryScope         = "memoh.domain.template"
	auditActionListItems   = "template.items.list"
	auditActionCreateItem  = "template.items.create"
	auditTargetTypeItems   = "template_items"
)

var _ public.API = (*Service)(nil)

// Options configures item service limits without duplicating root Config structs.
type Options struct {
	MaxItemsPerTeam int
}

// Dependencies bundles narrow runtime ports, audit, and telemetry providers for Service.
type Dependencies struct {
	TeamTx         db.TeamTransactor
	AdminReader    db.GlobalReader
	AdminWriter    db.Transactor
	Repo           ports.ItemRepo
	Events         events.Publisher
	Jobs           jobs.Enqueuer
	Flags          flags.Evaluator
	StaffAuditor   authctx.AdminAuditor
	Metrics        ports.MetricsRecorder
	TracerProvider trace.TracerProvider
	Logger         *slog.Logger
	Now            func() time.Time
}

// Service coordinates transactions, domain invariants, outbox events, background jobs, and pagination.
type Service struct {
	opts         Options
	tx           db.TeamTransactor
	adminReader  db.GlobalReader
	adminWriter  db.Transactor
	repo         ports.ItemRepo
	events       events.Publisher
	jobs         jobs.Enqueuer
	flags        flags.Evaluator
	staffAuditor authctx.AdminAuditor
	metrics      ports.MetricsRecorder
	logger       *slog.Logger
	tracer       trace.Tracer
	now          func() time.Time
}

// New constructs a template item Service.
func New(opts Options, deps Dependencies) *Service {
	if opts.MaxItemsPerTeam <= 0 {
		opts.MaxItemsPerTeam = defaultMaxItemsPerTeam
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	tracerProvider := deps.TracerProvider
	if tracerProvider == nil {
		tracerProvider = otel.GetTracerProvider()
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		opts:         opts,
		tx:           deps.TeamTx,
		adminReader:  deps.AdminReader,
		adminWriter:  deps.AdminWriter,
		repo:         deps.Repo,
		events:       deps.Events,
		jobs:         deps.Jobs,
		flags:        deps.Flags,
		staffAuditor: deps.StaffAuditor,
		metrics:      deps.Metrics,
		logger:       logger,
		tracer:       tracerProvider.Tracer(telemetryScope),
		now:          nowFn,
	}
}

// CreateItem validates invariants, checks feature flags, persists the item inside WithinTeamTx,
// and atomically publishes a CloudEvent plus a background job.
func (s *Service) CreateItem(ctx context.Context, in public.CreateItemInput) (public.Item, error) {
	ctx, span := s.tracer.Start(ctx, "template.CreateItem")
	defer span.End()

	candidate, err := domain.NewItem(in.TeamID, in.ActorID, in.Name, s.now())
	if err != nil {
		return public.Item{}, err
	}
	if s.flags != nil && !s.flags.Bool(ctx, FlagEnableTemplateWrites, in.TeamID, true) {
		return public.Item{}, apperr.New(apperr.KindPermissionDenied, public.CodeFeatureBlocked, "template item creation is currently disabled")
	}
	if s.tx == nil || s.repo == nil {
		return public.Item{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "database transactor is not configured")
	}

	var created public.Item
	if txErr := s.tx.WithinTeamTx(ctx, in.TeamID, nil, func(txCtx context.Context, tx db.Tx) error {
		return s.createItemTx(txCtx, tx, candidate, &created)
	}); txErr != nil {
		return public.Item{}, txErr
	}
	if s.metrics != nil {
		s.metrics.RecordItemCreated(ctx)
	}
	return created, nil
}

// ListItems reads team-scoped items inside a FORCE RLS read-only transaction.
func (s *Service) ListItems(ctx context.Context, teamID uuid.UUID, limit int32) ([]public.Item, error) {
	if teamID == uuid.Nil() {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "team_id is required")
	}
	clamped, err := pagination.ValidateLimit(limit, pagination.DefaultLimit, pagination.MaxLimit)
	if err != nil {
		return nil, err
	}
	if s.tx == nil || s.repo == nil {
		return []public.Item{}, nil
	}

	var out []public.Item
	err = s.tx.WithinTeamRead(ctx, teamID, func(txCtx context.Context, r db.Reader) error {
		items, listErr := s.repo.ListItems(txCtx, r, teamID, clamped)
		if listErr != nil {
			return listErr
		}
		out = items
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateAdminItem creates a team-scoped item on the staff plane inside an audited transaction on AdminWriter.
func (s *Service) CreateAdminItem(ctx context.Context, in public.CreateItemInput, reason string) (public.Item, error) {
	candidate, err := domain.NewItem(in.TeamID, in.ActorID, in.Name, s.now())
	if err != nil {
		return public.Item{}, err
	}
	if s.repo == nil {
		return public.Item{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "item repository is not configured")
	}
	teamID := in.TeamID
	auditIn := authctx.AdminAuditInput{
		TargetTeamID: &teamID,
		Action:       auditActionCreateItem,
		TargetType:   auditTargetTypeItems,
		TargetID:     candidate.ID.String(),
		Reason:       strings.TrimSpace(reason),
	}
	var created public.Item
	if txErr := authctx.WithinAuditedTeamTx(ctx, s.staffAuditor, s.adminWriter, teamID, auditIn, func(txCtx context.Context, tx db.Tx) error {
		return s.createItemTx(txCtx, tx, candidate, &created)
	}); txErr != nil {
		return public.Item{}, txErr
	}
	if s.metrics != nil {
		s.metrics.RecordItemCreated(ctx)
	}
	return created, nil
}

// ListAdminItems reads items across teams with keyset cursor pagination under fail-closed staff auditing.
func (s *Service) ListAdminItems(ctx context.Context, in ports.AdminListItemsInput) (ports.AdminListItemsPage, error) {
	params, limit, err := buildAdminListParams(in)
	if err != nil {
		return ports.AdminListItemsPage{}, err
	}
	if s.adminReader == nil || s.repo == nil {
		return ports.AdminListItemsPage{Items: []public.Item{}}, nil
	}
	if s.staffAuditor == nil {
		return ports.AdminListItemsPage{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "staff auditor is not configured")
	}

	var page ports.AdminListItemsPage
	err = s.staffAuditor.WithAdminAuditScope(ctx, buildAdminListAuditInput(params.TeamID, limit, in.Reason), func(scopedCtx context.Context) error {
		rows, listErr := s.repo.ListAdminItems(scopedCtx, s.adminReader, params)
		if listErr != nil {
			return listErr
		}
		page = buildAdminItemsPage(rows, limit)
		return nil
	})
	if err != nil {
		return ports.AdminListItemsPage{}, err
	}
	return page, nil
}

// HandleItemCreatedTx processes template.item.created.v1 inside the team-scoped ACID inbox transaction managed by kernel/events.
func (s *Service) HandleItemCreatedTx(ctx context.Context, tx db.Tx, evt events.StoredEvent) error {
	var payload public.ItemCreatedV1
	if len(evt.Payload) > 0 {
		if err := json.Unmarshal(evt.Payload, &payload); err != nil {
			return apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid item created event payload")
		}
	}
	teamID := payload.TeamID
	if teamID == uuid.Nil() {
		teamID = evt.TeamID
	}
	if teamID == uuid.Nil() {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "event team_id is required")
	}
	if s.repo == nil {
		return nil
	}
	count, err := s.repo.CountItems(ctx, tx, teamID)
	if err != nil {
		return err
	}
	s.logger.DebugContext(ctx, "template_item_created_event_processed",
		slog.String("event_id", evt.ID.String()),
		slog.String("team_id", teamID.String()),
		slog.Int64("item_count", count),
	)
	return nil
}

// SyncItem executes background reconciliation for a single team item.
func (s *Service) SyncItem(ctx context.Context, teamID, itemID uuid.UUID) error {
	if teamID == uuid.Nil() || itemID == uuid.Nil() {
		return nil
	}
	_, err := s.ListItems(ctx, teamID, 1)
	return err
}

func (s *Service) createItemTx(txCtx context.Context, tx db.Tx, candidate domain.Item, out *public.Item) error {
	count, err := s.repo.CountItems(txCtx, tx, candidate.TeamID)
	if err != nil {
		return err
	}
	if quotaErr := domain.CheckTeamQuota(count, s.opts.MaxItemsPerTeam); quotaErr != nil {
		return quotaErr
	}
	saved, err := s.repo.InsertItem(txCtx, tx, candidate.ToPublic())
	if err != nil {
		return err
	}
	*out = saved
	return s.emitItemCreatedEffects(txCtx, tx, saved)
}

func (s *Service) emitItemCreatedEffects(txCtx context.Context, tx db.Tx, saved public.Item) error {
	if s.events != nil {
		if err := s.events.PublishTx(txCtx, tx, events.Envelope{
			ID:      uuid.NewV7(),
			Source:  public.EventSource,
			Type:    public.EventItemCreatedV1,
			TeamID:  saved.TeamID,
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
		if err := s.jobs.InsertTx(txCtx, tx, ports.SyncItemJobArgs{
			TeamID: saved.TeamID,
			ItemID: saved.ID.UUID(),
		}, &jobs.InsertOpts{Queue: ports.QueueName}); err != nil {
			return err
		}
	}
	return nil
}

func buildAdminListParams(in ports.AdminListItemsInput) (ports.ListAdminItemsParams, int32, error) {
	var teamIDPtr *uuid.UUID
	if trimmedTeamID := strings.TrimSpace(in.TeamID); trimmedTeamID != "" {
		parsed, err := uuid.Parse(trimmedTeamID)
		if err != nil || parsed == uuid.Nil() {
			return ports.ListAdminItemsParams{}, 0, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid team_id")
		}
		teamIDPtr = &parsed
	}
	cursorTS, cursorID, err := pagination.DecodeTimeUUID(strings.TrimSpace(in.PageToken))
	if err != nil {
		return ports.ListAdminItemsParams{}, 0, err
	}
	limit, err := pagination.ValidateLimit(in.Limit, pagination.DefaultLimit, pagination.MaxLimit)
	if err != nil {
		return ports.ListAdminItemsParams{}, 0, err
	}
	return ports.ListAdminItemsParams{
		TeamID:    teamIDPtr,
		QueryLike: pagination.EscapeLike(strings.TrimSpace(in.Query)),
		CursorTS:  cursorTS,
		CursorID:  cursorID,
		Limit:     limit + 1,
	}, limit, nil
}

func buildAdminListAuditInput(teamID *uuid.UUID, limit int32, reason string) authctx.AdminAuditInput {
	targetID := "*"
	if teamID != nil {
		targetID = teamID.String()
	}
	return authctx.AdminAuditInput{
		TargetTeamID: teamID,
		Action:       auditActionListItems,
		TargetType:   auditTargetTypeItems,
		TargetID:     targetID,
		Reason:       strings.TrimSpace(reason),
		Metadata:     map[string]any{"limit": limit},
	}
}

func buildAdminItemsPage(rows []public.Item, limit int32) ports.AdminListItemsPage {
	trimmed, hasMore := pagination.TrimPage(rows, limit)
	var nextToken string
	if hasMore && len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		nextToken = pagination.EncodeTimeUUID(last.CreatedAt, last.ID.UUID())
	}
	return ports.AdminListItemsPage{
		Items:         trimmed,
		NextPageToken: nextToken,
	}
}
