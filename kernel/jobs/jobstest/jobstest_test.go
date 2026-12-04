package jobstest_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
)

type (
	parentJobArgs struct {
		ID string `json:"id"`
	}

	childJobArgs struct {
		ParentID string `json:"parent_id"`
	}

	flakyJobArgs struct {
		ID string `json:"id"`
	}

	snoozeJobArgs struct {
		ID string `json:"id"`
	}

	cancelJobArgs struct {
		ID string `json:"id"`
	}

	scanTargetArgs struct {
		ItemID int `json:"item_id"`
	}
)

func (parentJobArgs) Kind() string  { return "test.parent" }
func (childJobArgs) Kind() string   { return "test.child" }
func (flakyJobArgs) Kind() string   { return "test.flaky" }
func (snoozeJobArgs) Kind() string  { return "test.snooze" }
func (cancelJobArgs) Kind() string  { return "test.cancel" }
func (scanTargetArgs) Kind() string { return "test.scan_target" }

func (parentJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{Queue: "drain_q", MaxAttempts: 3}
}

func (childJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{Queue: "drain_q", MaxAttempts: 3}
}

func (flakyJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{Queue: "drain_q", MaxAttempts: 3}
}

func (snoozeJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{Queue: "drain_q", MaxAttempts: 2}
}

func (cancelJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{Queue: "drain_q", MaxAttempts: 5}
}

func (scanTargetArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{
		Queue:       "contract_exec",
		MaxAttempts: 3,
		Unique:      &jobs.UniqueOpts{ByArgs: true},
	}
}

func TestFakeEnqueuerDedupAndReset(t *testing.T) {
	t.Parallel()

	enq := &jobstest.FakeEnqueuer{}
	res, err := enq.InsertMany(t.Context(), []jobs.BatchItem{
		{Args: parentJobArgs{ID: "a"}, Opts: &jobs.InsertOpts{Unique: &jobs.UniqueOpts{ByArgs: true}}},
		{Args: parentJobArgs{ID: "a"}, Opts: &jobs.InsertOpts{Unique: &jobs.UniqueOpts{ByArgs: true}}},
		{Args: parentJobArgs{ID: "b"}, Opts: &jobs.InsertOpts{Unique: &jobs.UniqueOpts{ByArgs: true}}},
	})
	if err != nil {
		t.Fatalf("InsertMany failed: %v", err)
	}
	if res.Inserted != 2 || res.Deduplicated != 1 || len(enq.Enqueued()) != 2 {
		t.Fatalf("unexpected dedup batch result: res=%+v enqueued=%d", res, len(enq.Enqueued()))
	}

	enq.Reset()
	if len(enq.Enqueued()) != 0 {
		t.Fatalf("expected 0 items after Reset, got %d", len(enq.Enqueued()))
	}
	if err := enq.Insert(t.Context(), parentJobArgs{ID: "a"}, &jobs.InsertOpts{Unique: &jobs.UniqueOpts{ByArgs: true}}); err != nil {
		t.Fatalf("Insert after Reset failed: %v", err)
	}
	if len(enq.Enqueued()) != 1 {
		t.Fatalf("expected item accepted after Reset, got %d", len(enq.Enqueued()))
	}
}

func TestDrainCascadingRetrySnoozeCancelAndMaxSteps(t *testing.T) {
	t.Parallel()

	reg := jobs.NewRegistry()
	reg.DefineQueue("drain_q", 4)
	enq := jobstest.NewFakeEnqueuer(reg)

	var traceOrder []string
	jobs.RegisterTask(reg, jobs.TaskSpec[parentJobArgs]{
		Timeout:  30 * time.Second,
		Recovery: jobs.Recovery{Kind: jobs.RecoveryDisposable, Reason: "unit test parent job"},
		Handle: func(ctx context.Context, job jobs.Job[parentJobArgs]) error {
			traceOrder = append(traceOrder, "parent:"+job.Args.ID)
			return enq.Insert(ctx, childJobArgs{ParentID: job.Args.ID}, nil)
		},
	})
	jobs.RegisterTask(reg, jobs.TaskSpec[childJobArgs]{
		Timeout:  30 * time.Second,
		Recovery: jobs.Recovery{Kind: jobs.RecoveryDisposable, Reason: "unit test child job"},
		Handle: func(_ context.Context, job jobs.Job[childJobArgs]) error {
			traceOrder = append(traceOrder, "child:"+job.Args.ParentID)
			return nil
		},
	})

	flakyAttempts := 0
	jobs.RegisterTask(reg, jobs.TaskSpec[flakyJobArgs]{
		Timeout:  30 * time.Second,
		Recovery: jobs.Recovery{Kind: jobs.RecoveryDisposable, Reason: "unit test flaky job"},
		Handle: func(_ context.Context, job jobs.Job[flakyJobArgs]) error {
			flakyAttempts++
			if job.Attempt < 2 {
				return errors.New("transient 503")
			}
			traceOrder = append(traceOrder, "flaky_ok:"+job.Args.ID)
			return nil
		},
	})

	snoozeCalls := 0
	var snoozeObservedAttempt int
	jobs.RegisterTask(reg, jobs.TaskSpec[snoozeJobArgs]{
		Timeout:  30 * time.Second,
		Recovery: jobs.Recovery{Kind: jobs.RecoveryDisposable, Reason: "unit test snooze job"},
		Handle: func(_ context.Context, job jobs.Job[snoozeJobArgs]) error {
			snoozeCalls++
			snoozeObservedAttempt = job.Attempt
			if snoozeCalls < 3 {
				return jobs.Snooze(5 * time.Second)
			}
			traceOrder = append(traceOrder, "snooze_done:"+job.Args.ID)
			return nil
		},
	})

	discardedID := ""
	jobs.RegisterTask(reg, jobs.TaskSpec[cancelJobArgs]{
		Timeout:  30 * time.Second,
		Recovery: jobs.Recovery{Kind: jobs.RecoveryOnDiscard},
		Handle: func(_ context.Context, _ jobs.Job[cancelJobArgs]) error {
			return jobs.Cancel(errors.New("deterministic 4xx"))
		},
		OnDiscard: func(_ context.Context, job jobs.Job[cancelJobArgs], _ error) error {
			discardedID = job.Args.ID
			return nil
		},
	})

	// 1. Happy path: parent cascades to child + flaky retries to success + snooze succeeds without burning attempts.
	_ = enq.Insert(t.Context(), parentJobArgs{ID: "p1"}, nil)
	_ = enq.Insert(t.Context(), flakyJobArgs{ID: "f1"}, nil)
	_ = enq.Insert(t.Context(), snoozeJobArgs{ID: "s1"}, nil)

	executed, err := jobstest.Drain(t.Context(), reg, enq, 50)
	if err != nil {
		t.Fatalf("Drain happy path failed: %v", err)
	}
	if executed != 7 { // parent(1) + flaky(2) + snooze(3) + child(1)
		t.Fatalf("executed = %d, want 7", executed)
	}
	if flakyAttempts != 2 || snoozeObservedAttempt != 1 {
		t.Fatalf("flakyAttempts=%d snoozeObservedAttempt=%d, want 2 and 1", flakyAttempts, snoozeObservedAttempt)
	}
	wantOrder := []string{"parent:p1", "child:p1", "flaky_ok:f1", "snooze_done:s1"}
	if !slices.Equal(traceOrder, wantOrder) {
		t.Fatalf("traceOrder = %v, want %v", traceOrder, wantOrder)
	}

	// 2. Cancel runs OnDiscard once and returns cancel error.
	_ = enq.Insert(t.Context(), cancelJobArgs{ID: "c1"}, nil)
	execCancel, cancelErr := jobstest.Drain(t.Context(), reg, enq, 10)
	if execCancel != 1 || !jobs.IsCancel(cancelErr) || discardedID != "c1" {
		t.Fatalf("Cancel drain: exec=%d err=%v discardedID=%q", execCancel, cancelErr, discardedID)
	}

	// 3. MaxSteps cap catches infinite snooze loop.
	snoozeCalls = -100
	_ = enq.Insert(t.Context(), snoozeJobArgs{ID: "inf"}, nil)
	execCap, capErr := jobstest.Drain(t.Context(), reg, enq, 3)
	if execCap != 3 || capErr == nil || !strings.Contains(capErr.Error(), "maxSteps") {
		t.Fatalf("maxSteps drain: exec=%d err=%v, want maxSteps error", execCap, capErr)
	}
}

func TestAssertFanoutContractAndAssertCleanupContract(t *testing.T) {
	t.Parallel()

	var fanoutItems []int
	jobstest.AssertFanoutContract(t, jobstest.FanoutContract[int, int, scanTargetArgs]{
		SeedItems: func(_ *testing.T, count int) {
			fanoutItems = make([]int, count)
			for i := range count {
				fanoutItems[i] = i + 1
			}
		},
		BuildSpec: func(enq jobs.Enqueuer, pageSize, maxEmit int) jobs.FanoutSpec[int, int, scanTargetArgs] {
			return jobs.FanoutSpec[int, int, scanTargetArgs]{
				ID:       "contract.fanout",
				Interval: time.Minute,
				Timeout:  30 * time.Second,
				PageSize: pageSize,
				MaxEmit:  maxEmit,
				Enqueuer: enq,
				ScanPage: func(_ context.Context, _ time.Time, cursor, limit int) ([]int, int, bool, error) {
					if cursor >= len(fanoutItems) {
						return nil, cursor, false, nil
					}
					end := min(cursor+limit, len(fanoutItems))
					return fanoutItems[cursor:end], end, end < len(fanoutItems), nil
				},
				BuildJob: func(item int) (scanTargetArgs, *jobs.InsertOpts) {
					return scanTargetArgs{ItemID: item}, &jobs.InsertOpts{
						Unique: &jobs.UniqueOpts{ByArgs: true},
					}
				},
			}
		},
	})

	var expiredCount int64
	jobstest.AssertCleanupContract(t, jobstest.CleanupContract{
		SeedExpired: func(_ *testing.T, count int) {
			expiredCount = int64(count)
		},
		CountRemaining: func(*testing.T) int64 {
			return expiredCount
		},
		BuildSpec: func(batchLimit, maxBatches int) jobs.CleanupSpec {
			return jobs.CleanupSpec{
				ID:         "contract.cleanup",
				Interval:   5 * time.Minute,
				Timeout:    45 * time.Second,
				BatchLimit: batchLimit,
				MaxBatches: maxBatches,
				DeleteBatch: func(_ context.Context, _ time.Time, limit int) (int64, error) {
					del := min(expiredCount, int64(limit))
					expiredCount -= del
					return del, nil
				},
			}
		},
	})
}
