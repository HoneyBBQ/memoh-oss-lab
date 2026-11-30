// Package jobstest provides an in-memory jobs.Enqueuer fake for unit testing domain services.
package jobstest

import (
	"context"
	"sync"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

// Enqueued records a job captured by FakeEnqueuer.
type Enqueued struct {
	Args jobs.JobArgs
	Opts *jobs.InsertOpts
}

// FakeEnqueuer implements jobs.Enqueuer in memory.
type FakeEnqueuer struct {
	mu    sync.Mutex
	Items []Enqueued
}

// InsertTx records args and opts in memory without touching PostgreSQL.
func (f *FakeEnqueuer) InsertTx(_ context.Context, _ db.Tx, args jobs.JobArgs, opts *jobs.InsertOpts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Items = append(f.Items, Enqueued{Args: args, Opts: opts})
	return nil
}
