// Package jobs registers bounded River background workers for the template domain.
package jobs

import (
	"context"
	"time"

	"github.com/riverqueue/river"

	"github.com/felinics/memoh/v2/domains/_template/internal/service"
	kerneljobs "github.com/felinics/memoh/v2/kernel/jobs"
)

// SyncItemWorker executes SyncItemJobArgs with a finite per-attempt timeout.
type SyncItemWorker struct {
	river.WorkerDefaults[service.SyncItemJobArgs]
	svc *service.Service
}

// NewSyncItemWorker constructs a SyncItemWorker backed by Service.
func NewSyncItemWorker(svc *service.Service) *SyncItemWorker {
	return &SyncItemWorker{svc: svc}
}

// Timeout enforces a bounded execution window so stuck jobs can be rescued safely.
func (w *SyncItemWorker) Timeout(*river.Job[service.SyncItemJobArgs]) time.Duration {
	return 2 * time.Minute
}

// Work processes a single SyncItemJobArgs inside the team's RLS sandbox.
func (w *SyncItemWorker) Work(ctx context.Context, job *river.Job[service.SyncItemJobArgs]) error {
	return w.svc.SyncItem(ctx, job.Args.TeamID, job.Args.ItemID)
}

// Register mounts queues and workers for the template domain onto reg.
func Register(reg *kerneljobs.Registry, svc *service.Service) {
	reg.AddQueue(service.QueueName, 8)
	kerneljobs.AddWorker(reg, NewSyncItemWorker(svc))
}
