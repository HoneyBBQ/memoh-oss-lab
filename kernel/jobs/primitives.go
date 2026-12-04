package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/riverqueue/river"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	fanoutScanJobKind      = "kernel.fanout_scan"
	periodicCleanupJobKind = "kernel.periodic_cleanup"
	periodicTickerJobKind  = "kernel.periodic_ticker"
	periodicMaxAttempts    = 3

	metricFanoutScanned      = "jobs.fanout.scanned"
	metricFanoutEmitted      = "jobs.fanout.emitted"
	metricFanoutDeduplicated = "jobs.fanout.deduplicated"
	metricFanoutBudgetHit    = "jobs.fanout.budget_hit"
	metricUnitItem           = "{item}"
	metricUnitHit            = "{hit}"
	attrScannerID            = "scanner_id"

	cronFieldCount          = 5
	cronMaxYears            = 4
	fanoutMaxScanMultiplier = 10
	minFanoutMaxScanned     = 1000
)

// FanoutSpec configures a Type 3 state-driven periodic scanner that keyset-paginates
// candidate rows on the isolated scheduler queue and batch-emits single-item target jobs.
type FanoutSpec[Cursor, Item any, TargetArgs JobArgs] struct {
	// ID uniquely identifies this periodic scanner across the Registry.
	ID string
	// Interval sets the periodic cadence and UniqueOpts.ByPeriod deduplication window.
	Interval time.Duration
	// Timeout bounds a single scanner execution (must be positive and < RescueStuckJobsAfter).
	Timeout time.Duration
	// PageSize bounds items fetched per ScanPage call (must be positive).
	PageSize int
	// MaxEmit caps total newly emitted target jobs in a single run (must be positive);
	// total scanned items are additionally capped at max(MaxEmit*10, 1000).
	MaxEmit int
	// RunOnStart controls whether an immediate run is scheduled on leader start (defaults to true when nil).
	RunOnStart *bool
	// Enqueuer is used to batch-emit target jobs via InsertMany.
	Enqueuer Enqueuer
	// Now optionally overrides the clock passed to ScanPage (defaults to time.Now().UTC).
	Now func() time.Time
	// ScanPage fetches one keyset-paginated slice of candidate items up to limit.
	ScanPage func(ctx context.Context, now time.Time, cursor Cursor, limit int) (items []Item, nextCursor Cursor, hasMore bool, err error)
	// BuildJob maps one scanned item into its target JobArgs and optional InsertOpts.
	BuildJob func(item Item) (TargetArgs, *InsertOpts)
}

// CleanupSpec configures a Type 2 periodic local DB batch cleanup task on the isolated maintenance queue.
type CleanupSpec struct {
	// ID uniquely identifies this periodic cleanup across the Registry.
	ID string
	// Interval sets the periodic cadence and UniqueOpts.ByPeriod deduplication window.
	Interval time.Duration
	// Timeout bounds a single cleanup execution (must be positive and < RescueStuckJobsAfter).
	Timeout time.Duration
	// BatchLimit bounds rows deleted per DeleteBatch call (must be positive).
	BatchLimit int
	// MaxBatches caps total batch iterations per run (must be positive).
	MaxBatches int
	// RunOnStart controls whether an immediate run is scheduled on leader start (defaults to true when nil).
	RunOnStart *bool
	// Now optionally overrides the clock passed to DeleteBatch (defaults to time.Now().UTC).
	Now func() time.Time
	// DeleteBatch deletes up to limit expired rows in a bounded statement and returns rows deleted.
	DeleteBatch func(ctx context.Context, now time.Time, limit int) (deleted int64, err error)
}

// TickerSpec configures a controlled periodic ticker on the isolated scheduler queue
// (for CAS dynamic schedule polling or fixed daily UTC summaries).
type TickerSpec struct {
	// ID uniquely identifies this periodic ticker across the Registry.
	ID string
	// Interval sets a fixed periodic cadence (and serves as UniqueOpts.ByPeriod when Schedule/Next are also set).
	Interval time.Duration
	// Schedule optionally configures a 5-field UTC cron expression (e.g. "0 8 * * *" for daily 08:00 UTC).
	Schedule string
	// Next optionally supplies a custom next-run calculator when Interval and Schedule are insufficient.
	Next func(time.Time) time.Time
	// Timeout bounds a single ticker execution (must be positive and < RescueStuckJobsAfter).
	Timeout time.Duration
	// RunOnStart controls whether an immediate run is scheduled on leader start.
	RunOnStart bool
	// Now optionally overrides the clock passed to Run (defaults to time.Now().UTC).
	Now func() time.Time
	// Run executes one periodic tick at now.
	Run func(ctx context.Context, now time.Time) error
}

type (
	fanoutScanJobArgs struct {
		ScannerID string `json:"scanner_id"`
	}

	periodicCleanupJobArgs struct {
		CleanupID string `json:"cleanup_id"`
	}

	periodicTickerJobArgs struct {
		TickerID string `json:"ticker_id"`
	}

	fanoutDispatcherWorker struct {
		river.WorkerDefaults[fanoutScanJobArgs]
		reg *Registry
	}

	cleanupDispatcherWorker struct {
		river.WorkerDefaults[periodicCleanupJobArgs]
		reg *Registry
	}

	tickerDispatcherWorker struct {
		river.WorkerDefaults[periodicTickerJobArgs]
		reg *Registry
	}

	funcSchedule struct {
		next func(time.Time) time.Time
	}

	cronSchedule struct {
		minutes  [60]bool
		hours    [24]bool
		dom      [32]bool
		months   [13]bool
		dow      [7]bool
		domWild  bool
		dowWild  bool
		rawInput string
	}

	fanoutTotals struct {
		scanned      int64
		emitted      int64
		deduplicated int64
		budgetHit    bool
	}

	fanoutMetricsRecorder struct {
		mu              sync.Mutex
		mp              metric.MeterProvider
		initialized     bool
		scannedCounter  metric.Int64Counter
		emittedCounter  metric.Int64Counter
		dedupCounter    metric.Int64Counter
		budgetHitCountr metric.Int64Counter
	}
)

// RegisterFanoutScanner registers a Type 3 periodic fanout scanner on the scheduler queue with
// automatic UniqueOpts{ByArgs: true, ByPeriod: spec.Interval}, keyset pagination, MaxEmit budget capping,
// OTel fanout metrics, and startup validation that TargetArgs has a registered task worker.
func RegisterFanoutScanner[Cursor, Item any, TargetArgs JobArgs](
	reg *Registry,
	spec FanoutSpec[Cursor, Item, TargetArgs],
) {
	if reg == nil {
		return
	}
	id := strings.TrimSpace(spec.ID)
	var zeroTarget TargetArgs
	targetKind := strings.TrimSpace(zeroTarget.Kind())

	reg.mu.Lock()
	defer reg.mu.Unlock()

	if errs := validateFanoutRegistration(id, targetKind, spec); len(errs) > 0 {
		reg.registrationErrs = append(reg.registrationErrs, errs...)
	}
	if !reg.claimPeriodicIDLocked(id, QueueScheduler, spec.Timeout, targetKind) {
		return
	}
	reg.ensureFanoutDispatcherLocked()

	runFn := func(ctx context.Context) error {
		return executeFanoutScan(ctx, id, spec, reg.fanoutMetrics, reg.currentLogger())
	}
	reg.fanoutRunners[id] = periodicExecEntry{timeout: spec.Timeout, run: runFn}
	reg.periodicRunners[id] = runFn

	if spec.Interval <= 0 {
		return
	}
	runOnStart := true
	if spec.RunOnStart != nil {
		runOnStart = *spec.RunOnStart
	}
	period := spec.Interval
	pj := river.NewPeriodicJob(
		river.PeriodicInterval(period),
		func() (river.JobArgs, *river.InsertOpts) {
			return fanoutScanJobArgs{ScannerID: id}, &river.InsertOpts{
				Queue:       QueueScheduler,
				MaxAttempts: periodicMaxAttempts,
				UniqueOpts:  river.UniqueOpts{ByArgs: true, ByPeriod: period},
			}
		},
		&river.PeriodicJobOpts{ID: id, RunOnStart: runOnStart},
	)
	reg.periodicJobs = append(reg.periodicJobs, pj)
}

// RegisterPeriodicCleanup registers a Type 2 bounded batch deletion job on the maintenance queue
// with RunOnStart defaulting to true and UniqueOpts{ByArgs: true, ByPeriod: spec.Interval}.
func RegisterPeriodicCleanup(reg *Registry, spec CleanupSpec) {
	if reg == nil {
		return
	}
	id := strings.TrimSpace(spec.ID)

	reg.mu.Lock()
	defer reg.mu.Unlock()

	if errs := validateCleanupRegistration(id, spec); len(errs) > 0 {
		reg.registrationErrs = append(reg.registrationErrs, errs...)
	}
	if !reg.claimPeriodicIDLocked(id, QueueMaintenance, spec.Timeout, "") {
		return
	}
	reg.ensureCleanupDispatcherLocked()

	runFn := func(ctx context.Context) error {
		return executePeriodicCleanup(ctx, id, spec, reg.currentLogger())
	}
	reg.cleanupRunners[id] = periodicExecEntry{timeout: spec.Timeout, run: runFn}
	reg.periodicRunners[id] = runFn

	if spec.Interval <= 0 {
		return
	}
	runOnStart := true
	if spec.RunOnStart != nil {
		runOnStart = *spec.RunOnStart
	}
	period := spec.Interval
	pj := river.NewPeriodicJob(
		river.PeriodicInterval(period),
		func() (river.JobArgs, *river.InsertOpts) {
			return periodicCleanupJobArgs{CleanupID: id}, &river.InsertOpts{
				Queue:       QueueMaintenance,
				MaxAttempts: periodicMaxAttempts,
				UniqueOpts:  river.UniqueOpts{ByArgs: true, ByPeriod: period},
			}
		},
		&river.PeriodicJobOpts{ID: id, RunOnStart: runOnStart},
	)
	reg.periodicJobs = append(reg.periodicJobs, pj)
}

// RegisterPeriodicTicker registers a controlled periodic ticker on the scheduler queue with
// bounded Timeout, unique ID enforcement, and UniqueOpts{ByArgs: true, ByPeriod}.
func RegisterPeriodicTicker(reg *Registry, spec TickerSpec) {
	if reg == nil {
		return
	}
	id := strings.TrimSpace(spec.ID)

	reg.mu.Lock()
	defer reg.mu.Unlock()

	sched, uniquePeriod, errs := resolveTickerSchedule(id, spec)
	if len(errs) > 0 {
		reg.registrationErrs = append(reg.registrationErrs, errs...)
	}
	if spec.Run == nil {
		reg.registrationErrs = append(reg.registrationErrs, fmt.Errorf("jobs: periodic ticker %q must provide a non-nil Run", id))
	}
	if !reg.claimPeriodicIDLocked(id, QueueScheduler, spec.Timeout, "") {
		return
	}
	reg.ensureTickerDispatcherLocked()

	runFn := func(ctx context.Context) error {
		return executePeriodicTicker(ctx, id, spec)
	}
	reg.tickerRunners[id] = periodicExecEntry{timeout: spec.Timeout, run: runFn}
	reg.periodicRunners[id] = runFn

	if sched == nil {
		return
	}
	pj := river.NewPeriodicJob(
		sched,
		func() (river.JobArgs, *river.InsertOpts) {
			return periodicTickerJobArgs{TickerID: id}, &river.InsertOpts{
				Queue:       QueueScheduler,
				MaxAttempts: periodicMaxAttempts,
				UniqueOpts:  river.UniqueOpts{ByArgs: true, ByPeriod: uniquePeriod},
			}
		},
		&river.PeriodicJobOpts{ID: id, RunOnStart: spec.RunOnStart},
	)
	reg.periodicJobs = append(reg.periodicJobs, pj)
}

func (fanoutScanJobArgs) Kind() string      { return fanoutScanJobKind }
func (periodicCleanupJobArgs) Kind() string { return periodicCleanupJobKind }
func (periodicTickerJobArgs) Kind() string  { return periodicTickerJobKind }

func (fanoutScanJobArgs) InsertPolicy() InsertOpts {
	return InsertOpts{Queue: QueueScheduler, MaxAttempts: periodicMaxAttempts}
}

func (periodicCleanupJobArgs) InsertPolicy() InsertOpts {
	return InsertOpts{Queue: QueueMaintenance, MaxAttempts: periodicMaxAttempts}
}

func (periodicTickerJobArgs) InsertPolicy() InsertOpts {
	return InsertOpts{Queue: QueueScheduler, MaxAttempts: periodicMaxAttempts}
}

func (w *fanoutDispatcherWorker) Timeout(job *river.Job[fanoutScanJobArgs]) time.Duration {
	if job == nil || w.reg == nil {
		return 0
	}
	w.reg.mu.RLock()
	entry := w.reg.fanoutRunners[job.Args.ScannerID]
	w.reg.mu.RUnlock()
	return entry.timeout
}

func (w *fanoutDispatcherWorker) Work(ctx context.Context, job *river.Job[fanoutScanJobArgs]) error {
	w.reg.mu.RLock()
	entry, ok := w.reg.fanoutRunners[job.Args.ScannerID]
	w.reg.mu.RUnlock()
	if !ok {
		return Cancel(fmt.Errorf("jobs: unknown fanout scanner %q", job.Args.ScannerID))
	}
	return entry.run(ctx)
}

func (w *cleanupDispatcherWorker) Timeout(job *river.Job[periodicCleanupJobArgs]) time.Duration {
	if job == nil || w.reg == nil {
		return 0
	}
	w.reg.mu.RLock()
	entry := w.reg.cleanupRunners[job.Args.CleanupID]
	w.reg.mu.RUnlock()
	return entry.timeout
}

func (w *cleanupDispatcherWorker) Work(ctx context.Context, job *river.Job[periodicCleanupJobArgs]) error {
	w.reg.mu.RLock()
	entry, ok := w.reg.cleanupRunners[job.Args.CleanupID]
	w.reg.mu.RUnlock()
	if !ok {
		return Cancel(fmt.Errorf("jobs: unknown periodic cleanup %q", job.Args.CleanupID))
	}
	return entry.run(ctx)
}

func (w *tickerDispatcherWorker) Timeout(job *river.Job[periodicTickerJobArgs]) time.Duration {
	if job == nil || w.reg == nil {
		return 0
	}
	w.reg.mu.RLock()
	entry := w.reg.tickerRunners[job.Args.TickerID]
	w.reg.mu.RUnlock()
	return entry.timeout
}

func (w *tickerDispatcherWorker) Work(ctx context.Context, job *river.Job[periodicTickerJobArgs]) error {
	w.reg.mu.RLock()
	entry, ok := w.reg.tickerRunners[job.Args.TickerID]
	w.reg.mu.RUnlock()
	if !ok {
		return Cancel(fmt.Errorf("jobs: unknown periodic ticker %q", job.Args.TickerID))
	}
	return entry.run(ctx)
}

func (r *Registry) claimPeriodicIDLocked(id, queue string, timeout time.Duration, targetKind string) bool {
	r.periodicRecords = append(r.periodicRecords, periodicRecord{
		id:         id,
		queue:      queue,
		timeout:    timeout,
		targetKind: targetKind,
	})
	if id == "" {
		r.registrationErrs = append(r.registrationErrs, errors.New("jobs: periodic job ID must not be empty"))
		return false
	}
	if r.periodicIDSet[id] {
		r.registrationErrs = append(r.registrationErrs, fmt.Errorf("jobs: duplicate periodic job ID %q", id))
		return false
	}
	r.periodicIDSet[id] = true
	return true
}

func (r *Registry) ensureFanoutDispatcherLocked() {
	if r.fanoutWired {
		return
	}
	r.fanoutWired = true
	if !r.kindSet[fanoutScanJobKind] {
		r.kindSet[fanoutScanJobKind] = true
		r.kinds = append(r.kinds, fanoutScanJobKind)
	}
	w := &fanoutDispatcherWorker{reg: r}
	if err := river.AddWorkerSafely(r.workers, w); err != nil {
		r.registrationErrs = append(r.registrationErrs, fmt.Errorf("jobs: wire fanout dispatcher: %w", err))
		return
	}
	r.executors[fanoutScanJobKind] = func(ctx context.Context, args JobArgs, _ ExecMeta) error {
		typed, err := coerceJobArgs[fanoutScanJobArgs](args)
		if err != nil {
			return err
		}
		return r.RunPeriodic(ctx, typed.ScannerID)
	}
}

func (r *Registry) ensureCleanupDispatcherLocked() {
	if r.cleanupWired {
		return
	}
	r.cleanupWired = true
	if !r.kindSet[periodicCleanupJobKind] {
		r.kindSet[periodicCleanupJobKind] = true
		r.kinds = append(r.kinds, periodicCleanupJobKind)
	}
	w := &cleanupDispatcherWorker{reg: r}
	if err := river.AddWorkerSafely(r.workers, w); err != nil {
		r.registrationErrs = append(r.registrationErrs, fmt.Errorf("jobs: wire cleanup dispatcher: %w", err))
		return
	}
	r.executors[periodicCleanupJobKind] = func(ctx context.Context, args JobArgs, _ ExecMeta) error {
		typed, err := coerceJobArgs[periodicCleanupJobArgs](args)
		if err != nil {
			return err
		}
		return r.RunPeriodic(ctx, typed.CleanupID)
	}
}

func (r *Registry) ensureTickerDispatcherLocked() {
	if r.tickerWired {
		return
	}
	r.tickerWired = true
	if !r.kindSet[periodicTickerJobKind] {
		r.kindSet[periodicTickerJobKind] = true
		r.kinds = append(r.kinds, periodicTickerJobKind)
	}
	w := &tickerDispatcherWorker{reg: r}
	if err := river.AddWorkerSafely(r.workers, w); err != nil {
		r.registrationErrs = append(r.registrationErrs, fmt.Errorf("jobs: wire ticker dispatcher: %w", err))
		return
	}
	r.executors[periodicTickerJobKind] = func(ctx context.Context, args JobArgs, _ ExecMeta) error {
		typed, err := coerceJobArgs[periodicTickerJobArgs](args)
		if err != nil {
			return err
		}
		return r.RunPeriodic(ctx, typed.TickerID)
	}
}

func validateFanoutRegistration[Cursor, Item any, TargetArgs JobArgs](
	id, targetKind string,
	spec FanoutSpec[Cursor, Item, TargetArgs],
) []error {
	var errs []error
	if targetKind == "" {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q target Kind must not be empty", id))
	}
	if spec.Interval <= 0 {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q Interval must be > 0", id))
	}
	if spec.PageSize <= 0 {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q PageSize must be > 0", id))
	}
	if spec.MaxEmit <= 0 {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q MaxEmit must be > 0", id))
	}
	if spec.Enqueuer == nil {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q must provide a non-nil Enqueuer", id))
	}
	if spec.ScanPage == nil {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q must provide a non-nil ScanPage", id))
	}
	if spec.BuildJob == nil {
		errs = append(errs, fmt.Errorf("jobs: fanout scanner %q must provide a non-nil BuildJob", id))
	}
	return errs
}

func validateCleanupRegistration(id string, spec CleanupSpec) []error {
	var errs []error
	if spec.Interval <= 0 {
		errs = append(errs, fmt.Errorf("jobs: periodic cleanup %q Interval must be > 0", id))
	}
	if spec.BatchLimit <= 0 {
		errs = append(errs, fmt.Errorf("jobs: periodic cleanup %q BatchLimit must be > 0", id))
	}
	if spec.MaxBatches <= 0 {
		errs = append(errs, fmt.Errorf("jobs: periodic cleanup %q MaxBatches must be > 0", id))
	}
	if spec.DeleteBatch == nil {
		errs = append(errs, fmt.Errorf("jobs: periodic cleanup %q must provide a non-nil DeleteBatch", id))
	}
	return errs
}

func resolveTickerSchedule(id string, spec TickerSpec) (river.PeriodicSchedule, time.Duration, []error) {
	trimmedCron := strings.TrimSpace(spec.Schedule)
	if trimmedCron != "" && spec.Next != nil {
		return nil, 0, []error{fmt.Errorf("jobs: periodic ticker %q cannot set both Schedule and Next", id)}
	}
	if trimmedCron != "" {
		cronSched, err := parseCronSchedule(trimmedCron)
		if err != nil {
			return nil, 0, []error{fmt.Errorf("jobs: periodic ticker %q invalid Schedule %q: %w", id, trimmedCron, err)}
		}
		period := spec.Interval
		if period <= 0 {
			period = deriveScheduleUniquePeriod(cronSched)
		}
		return cronSched, period, nil
	}
	if spec.Next != nil {
		sched := funcSchedule{next: spec.Next}
		period := spec.Interval
		if period <= 0 {
			period = deriveScheduleUniquePeriod(sched)
		}
		return sched, period, nil
	}
	if spec.Interval <= 0 {
		return nil, 0, []error{fmt.Errorf("jobs: periodic ticker %q must set positive Interval, Schedule, or Next", id)}
	}
	return river.PeriodicInterval(spec.Interval), spec.Interval, nil
}

func deriveScheduleUniquePeriod(sched river.PeriodicSchedule) time.Duration {
	ref := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := sched.Next(ref)
	if first.IsZero() {
		return time.Minute
	}
	second := sched.Next(first)
	if d := second.Sub(first); d >= time.Minute {
		return d
	}
	return time.Minute
}

func executeFanoutScan[Cursor, Item any, TargetArgs JobArgs](
	ctx context.Context,
	id string,
	spec FanoutSpec[Cursor, Item, TargetArgs],
	metrics *fanoutMetricsRecorder,
	logger *slog.Logger,
) error {
	now := resolveClock(spec.Now)
	maxScanned := max(spec.MaxEmit*fanoutMaxScanMultiplier, minFanoutMaxScanned)
	var (
		cursor Cursor
		totals fanoutTotals
	)

	for {
		if err := ctx.Err(); err != nil {
			totals.budgetHit = true
			metrics.record(ctx, id, totals.scanned, totals.emitted, totals.deduplicated, totals.budgetHit)
			logFanoutBudgetHit(ctx, logger, id, spec.MaxEmit, maxScanned, totals)
			return fmt.Errorf("jobs: fanout scanner %q stopped: %w", id, err)
		}
		remainingEmit := spec.MaxEmit - int(totals.emitted)
		remainingScan := maxScanned - int(totals.scanned)
		if remainingEmit <= 0 || remainingScan <= 0 {
			totals.budgetHit = true
			break
		}
		nextCursor, cont, err := executeFanoutPage(ctx, id, now, cursor, min(remainingEmit, remainingScan), maxScanned, spec, &totals)
		if err != nil {
			metrics.record(ctx, id, totals.scanned, totals.emitted, totals.deduplicated, totals.budgetHit)
			return err
		}
		if !cont {
			break
		}
		cursor = nextCursor
	}
	metrics.record(ctx, id, totals.scanned, totals.emitted, totals.deduplicated, totals.budgetHit)
	if totals.budgetHit {
		logFanoutBudgetHit(ctx, logger, id, spec.MaxEmit, maxScanned, totals)
	}
	return nil
}

func logFanoutBudgetHit(ctx context.Context, logger *slog.Logger, id string, maxEmit, maxScanned int, totals fanoutTotals) {
	if logger == nil {
		return
	}
	logger.WarnContext(context.WithoutCancel(ctx), "jobs_fanout_budget_hit",
		slog.String("scanner_id", id),
		slog.Int64("scanned", totals.scanned),
		slog.Int64("emitted", totals.emitted),
		slog.Int64("deduplicated", totals.deduplicated),
		slog.Int("max_emit", maxEmit),
		slog.Int("max_scanned", maxScanned),
	)
}

func executeFanoutPage[Cursor, Item any, TargetArgs JobArgs](
	ctx context.Context,
	id string,
	now time.Time,
	cursor Cursor,
	remainingBudget, maxScanned int,
	spec FanoutSpec[Cursor, Item, TargetArgs],
	totals *fanoutTotals,
) (Cursor, bool, error) {
	items, nextCursor, hasMore, err := spec.ScanPage(ctx, now, cursor, min(spec.PageSize, remainingBudget))
	if err != nil {
		return cursor, false, fmt.Errorf("jobs: fanout scanner %q scan: %w", id, err)
	}
	if len(items) == 0 {
		return nextCursor, false, nil
	}
	if len(items) > remainingBudget {
		items = items[:remainingBudget]
		hasMore = true
	}
	res, err := emitFanoutBatch(ctx, id, items, spec.BuildJob, spec.Enqueuer)
	if err != nil {
		return cursor, false, err
	}
	totals.scanned += int64(len(items))
	totals.emitted += int64(res.Inserted)
	totals.deduplicated += int64(res.Deduplicated)
	if int(totals.emitted) >= spec.MaxEmit || int(totals.scanned) >= maxScanned {
		totals.budgetHit = hasMore
		return nextCursor, false, nil
	}
	return nextCursor, hasMore, nil
}

func emitFanoutBatch[Item any, TargetArgs JobArgs](
	ctx context.Context,
	id string,
	items []Item,
	buildJob func(Item) (TargetArgs, *InsertOpts),
	enqueuer Enqueuer,
) (BatchResult, error) {
	batch := make([]BatchItem, len(items))
	for i, item := range items {
		args, opts := buildJob(item)
		batch[i] = BatchItem{Args: args, Opts: opts}
	}
	res, err := enqueuer.InsertMany(ctx, batch)
	if err != nil {
		return BatchResult{}, fmt.Errorf("jobs: fanout scanner %q emit: %w", id, err)
	}
	return res, nil
}

func executePeriodicCleanup(ctx context.Context, id string, spec CleanupSpec, logger *slog.Logger) error {
	now := resolveClock(spec.Now)
	var totalDeleted int64
	for range spec.MaxBatches {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("jobs: periodic cleanup %q stopped: %w", id, err)
		}
		deleted, err := spec.DeleteBatch(ctx, now, spec.BatchLimit)
		if err != nil {
			return fmt.Errorf("jobs: periodic cleanup %q: %w", id, err)
		}
		totalDeleted += deleted
		if deleted < int64(spec.BatchLimit) {
			return nil
		}
	}
	if logger != nil {
		logger.WarnContext(ctx, "jobs_cleanup_budget_hit",
			slog.String("cleanup_id", id),
			slog.Int("max_batches", spec.MaxBatches),
			slog.Int("batch_limit", spec.BatchLimit),
			slog.Int64("deleted", totalDeleted),
		)
	}
	return nil
}

func executePeriodicTicker(ctx context.Context, id string, spec TickerSpec) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("jobs: periodic ticker %q stopped: %w", id, err)
	}
	if err := spec.Run(ctx, resolveClock(spec.Now)); err != nil {
		return fmt.Errorf("jobs: periodic ticker %q: %w", id, err)
	}
	return nil
}

func resolveClock(nowFn func() time.Time) time.Time {
	if nowFn != nil {
		return nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s funcSchedule) Next(current time.Time) time.Time {
	return s.next(current)
}

func parseCronSchedule(expr string) (*cronSchedule, error) {
	fields := strings.Fields(expr)
	if len(fields) != cronFieldCount {
		return nil, fmt.Errorf("expected %d cron fields, got %d", cronFieldCount, len(fields))
	}
	sched := &cronSchedule{
		domWild:  fields[2] == "*",
		dowWild:  fields[4] == "*",
		rawInput: expr,
	}
	if err := parseCronField(fields[0], 0, 59, sched.minutes[:], false); err != nil {
		return nil, fmt.Errorf("minute field: %w", err)
	}
	if err := parseCronField(fields[1], 0, 23, sched.hours[:], false); err != nil {
		return nil, fmt.Errorf("hour field: %w", err)
	}
	if err := parseCronField(fields[2], 1, 31, sched.dom[:], false); err != nil {
		return nil, fmt.Errorf("day-of-month field: %w", err)
	}
	if err := parseCronField(fields[3], 1, 12, sched.months[:], false); err != nil {
		return nil, fmt.Errorf("month field: %w", err)
	}
	if err := parseCronField(fields[4], 0, 6, sched.dow[:], true); err != nil {
		return nil, fmt.Errorf("day-of-week field: %w", err)
	}
	return sched, nil
}

func parseCronField(field string, minVal, maxVal int, dst []bool, allowSevenAsSunday bool) error {
	for part := range strings.SplitSeq(field, ",") {
		if err := parseCronPart(part, minVal, maxVal, dst, allowSevenAsSunday); err != nil {
			return err
		}
	}
	return nil
}

func parseCronPart(part string, minVal, maxVal int, dst []bool, allowSevenAsSunday bool) error {
	rangePart, stepPart, hasStep := strings.Cut(part, "/")
	step := 1
	if hasStep {
		parsedStep, err := strconv.Atoi(stepPart)
		if err != nil || parsedStep <= 0 {
			return fmt.Errorf("invalid step %q", stepPart)
		}
		step = parsedStep
	}
	start, end, err := parseCronRange(rangePart, minVal, maxVal, allowSevenAsSunday, hasStep)
	if err != nil {
		return err
	}
	for v := start; v <= end; v += step {
		if allowSevenAsSunday && v == 7 {
			dst[0] = true
			continue
		}
		dst[v] = true
	}
	return nil
}

func parseCronRange(rangePart string, minVal, maxVal int, allowSevenAsSunday, hasStep bool) (int, int, error) {
	if rangePart == "*" {
		return minVal, maxVal, nil
	}
	upperBound := maxVal
	if allowSevenAsSunday {
		upperBound = 7
	}
	if loStr, hiStr, isRange := strings.Cut(rangePart, "-"); isRange {
		lo, errLo := strconv.Atoi(loStr)
		hi, errHi := strconv.Atoi(hiStr)
		if errLo != nil || errHi != nil || lo < minVal || hi > upperBound || lo > hi {
			return 0, 0, fmt.Errorf("invalid range %q", rangePart)
		}
		return lo, hi, nil
	}
	val, err := strconv.Atoi(rangePart)
	if err != nil || val < minVal || val > upperBound {
		return 0, 0, fmt.Errorf("invalid value %q", rangePart)
	}
	if hasStep {
		return val, maxVal, nil
	}
	return val, val, nil
}

func (s *cronSchedule) Next(current time.Time) time.Time {
	t := current.UTC().Truncate(time.Minute).Add(time.Minute)
	limitYear := t.Year() + cronMaxYears
	for t.Year() <= limitYear {
		if !s.months[int(t.Month())] {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if !s.matchesDay(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if !s.hours[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, time.UTC)
			continue
		}
		if !s.minutes[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}

func (s *cronSchedule) matchesDay(t time.Time) bool {
	domMatch := s.dom[t.Day()]
	dowMatch := s.dow[int(t.Weekday())]
	if s.domWild && s.dowWild {
		return true
	}
	if s.domWild {
		return dowMatch
	}
	if s.dowWild {
		return domMatch
	}
	return domMatch || dowMatch
}

func newFanoutMetricsRecorder() *fanoutMetricsRecorder {
	return &fanoutMetricsRecorder{}
}

func (f *fanoutMetricsRecorder) setMeterProvider(mp metric.MeterProvider) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mp = mp
	f.initialized = false
}

func (f *fanoutMetricsRecorder) record(
	ctx context.Context,
	scannerID string,
	scanned, emitted, deduplicated int64,
	budgetHit bool,
) {
	if f == nil || ctx == nil {
		return
	}
	scannedC, emittedC, dedupC, budgetC := f.instruments()
	opt := metric.WithAttributes(attribute.String(attrScannerID, scannerID))
	if scannedC != nil && scanned > 0 {
		scannedC.Add(ctx, scanned, opt)
	}
	if emittedC != nil && emitted > 0 {
		emittedC.Add(ctx, emitted, opt)
	}
	if dedupC != nil && deduplicated > 0 {
		dedupC.Add(ctx, deduplicated, opt)
	}
	if budgetC != nil && budgetHit {
		budgetC.Add(ctx, 1, opt)
	}
}

func (f *fanoutMetricsRecorder) instruments() (
	metric.Int64Counter,
	metric.Int64Counter,
	metric.Int64Counter,
	metric.Int64Counter,
) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.initialized {
		f.initLocked()
	}
	return f.scannedCounter, f.emittedCounter, f.dedupCounter, f.budgetHitCountr
}

func (f *fanoutMetricsRecorder) initLocked() {
	mp := f.mp
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	meter := mp.Meter(jobsInstrumentationName)
	var err error
	if f.scannedCounter, err = meter.Int64Counter(
		metricFanoutScanned,
		metric.WithUnit(metricUnitItem),
		metric.WithDescription("Count of candidate items scanned by periodic fanout scanners."),
	); err != nil {
		otel.Handle(fmt.Errorf("jobs: create fanout scanned counter: %w", err))
	}
	if f.emittedCounter, err = meter.Int64Counter(
		metricFanoutEmitted,
		metric.WithUnit(metricUnitItem),
		metric.WithDescription("Count of target jobs newly emitted by periodic fanout scanners."),
	); err != nil {
		otel.Handle(fmt.Errorf("jobs: create fanout emitted counter: %w", err))
	}
	if f.dedupCounter, err = meter.Int64Counter(
		metricFanoutDeduplicated,
		metric.WithUnit(metricUnitItem),
		metric.WithDescription("Count of duplicate target jobs skipped by periodic fanout scanners."),
	); err != nil {
		otel.Handle(fmt.Errorf("jobs: create fanout deduplicated counter: %w", err))
	}
	if f.budgetHitCountr, err = meter.Int64Counter(
		metricFanoutBudgetHit,
		metric.WithUnit(metricUnitHit),
		metric.WithDescription("Count of fanout scanner runs that hit MaxEmit or execution deadline budget."),
	); err != nil {
		otel.Handle(fmt.Errorf("jobs: create fanout budget_hit counter: %w", err))
	}
	f.initialized = true
}
