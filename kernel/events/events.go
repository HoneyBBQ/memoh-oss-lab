// Package events provides CloudEvents v1.0 transactional domain event publishing over River + append-only archive.
package events

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"time"
	"uuid"

	"go.opentelemetry.io/otel/propagation"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

// Envelope represents a CloudEvents v1.0 domain event published atomically inside a DB transaction.
type Envelope struct {
	ID          uuid.UUID
	Source      string
	Type        string // Must carry version suffix, e.g. "iam.team.created.v1"
	TeamID      uuid.UUID
	Subject     string
	Time        time.Time
	TraceParent string
	Data        any
}

// FanoutJobArgs is the River job enqueued atomically alongside sys_domain_events inserts.
type FanoutJobArgs struct {
	EventID        uuid.UUID `json:"event_id"`
	EventType      string    `json:"event_type"`
	TeamID         uuid.UUID `json:"team_id"`
	RawTraceParent string    `json:"traceparent,omitzero"`
}

var _ jobs.TraceCarrier = FanoutJobArgs{}

// Kind returns the canonical River job kind identifier for domain event fanout.
func (FanoutJobArgs) Kind() string { return "kernel.domain_event_fanout" }

// TraceParent returns the W3C traceparent captured from the publishing transaction context.
func (a FanoutJobArgs) TraceParent() string { return a.RawTraceParent }

// CaptureTraceParent returns explicit if non-empty, or extracts the active W3C traceparent from ctx.
func CaptureTraceParent(ctx context.Context, explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if ctx == nil {
		return ""
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	return carrier.Get("traceparent")
}

// Publisher writes domain events atomically inside the caller's opaque db.Tx.
type Publisher interface {
	PublishTx(ctx context.Context, tx db.Tx, evt Envelope) error
}

// TxPublisher persists CloudEvents into sys_domain_events and enqueues FanoutJobArgs on the same pgx.Tx.
type TxPublisher struct {
	enqueuer jobs.Enqueuer
}

// NewTxPublisher constructs a transactional Publisher backed by sys_domain_events and optional River fanout.
func NewTxPublisher(enqueuer jobs.Enqueuer) *TxPublisher {
	return &TxPublisher{enqueuer: enqueuer}
}

// PublishTx inserts the immutable event archive row (with W3C traceparent) and enqueues async fanout in the same ACID transaction.
func (p *TxPublisher) PublishTx(ctx context.Context, tx db.Tx, evt Envelope) error {
	if evt.ID == uuid.Nil() {
		evt.ID = uuid.NewV7()
	}
	if evt.Time.IsZero() {
		evt.Time = time.Now().UTC()
	}
	evt.TraceParent = CaptureTraceParent(ctx, evt.TraceParent)

	payload, err := json.Marshal(evt.Data)
	if err != nil {
		return fmt.Errorf("events: marshal payload (%s): %w", evt.Type, err)
	}

	pgxTx := raw.UnwrapTx(tx)
	_, err = pgxTx.Exec(
		ctx,
		`INSERT INTO sys_domain_events (id, source, event_type, team_id, subject, occurred_at, traceparent, payload)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		evt.ID, evt.Source, evt.Type, evt.TeamID, evt.Subject, evt.Time, evt.TraceParent, payload,
	)
	if err != nil {
		return fmt.Errorf("events: insert sys_domain_events (%s): %w", evt.Type, err)
	}

	if p.enqueuer != nil {
		if err := p.enqueuer.InsertTx(ctx, tx, FanoutJobArgs{
			EventID:        evt.ID,
			EventType:      evt.Type,
			TeamID:         evt.TeamID,
			RawTraceParent: evt.TraceParent,
		}, &jobs.InsertOpts{Queue: "domain_events"}); err != nil {
			return err
		}
	}
	return nil
}
