// Package eventstest provides an in-memory events.Publisher fake for unit testing domain services.
package eventstest

import (
	"context"
	"sync"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
)

// FakePublisher captures published domain events in memory without touching PostgreSQL.
type FakePublisher struct {
	mu     sync.Mutex
	Events []events.Envelope
}

// PublishTx captures active W3C traceparent onto evt (if unset) and appends evt to f.Events in memory.
func (f *FakePublisher) PublishTx(ctx context.Context, _ db.Tx, evt events.Envelope) error {
	evt.TraceParent = events.CaptureTraceParent(ctx, evt.TraceParent)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Events = append(f.Events, evt)
	return nil
}
