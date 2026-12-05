// Package metrics owns OpenTelemetry instrument registration and periodic state gauge polling for the template domain.
package metrics

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"

	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	telemetryScope     = "memoh.domain.template"
	metricItemsCreated = "template.items.created"
	metricItemsTotal   = "template.items.total"
	pollerLockName     = "template.metrics.poller"
	pollerName         = "template.items"
)

var _ ports.MetricsRecorder = (*Recorder)(nil)

// Options configures OpenTelemetry metrics and optional state gauge polling for the template domain.
type Options struct {
	Pool          *db.Pool
	SystemReader  db.SystemReadRunner
	AdminReader   db.GlobalReader
	StateReader   ports.StateMetricsReader
	MeterProvider metric.MeterProvider
	Logger        *slog.Logger
	PollInterval  time.Duration
	QueryTimeout  time.Duration
}

// Recorder owns template domain OTel instruments, lock-free state gauge snapshots, and idempotent cleanup.
type Recorder struct {
	itemsCreated metric.Int64Counter
	poller       *telemetry.PolledSnapshot[stateSnapshot]
	reg          metric.Registration
	closeOnce    sync.Once
	closeErr     error
}

type stateSnapshot struct {
	total  int64
	active bool
}

// New constructs a Recorder and registers template OpenTelemetry counters and observable gauges.
func New(opts Options) *Recorder {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	mp := opts.MeterProvider
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	meter := mp.Meter(telemetryScope)

	createdCounter, err := meter.Int64Counter(
		metricItemsCreated,
		metric.WithDescription("Total template items created."),
	)
	if err != nil {
		logger.Warn("template_metric_init_failed", slog.String("metric", metricItemsCreated), slog.String("error", err.Error()))
	}

	r := &Recorder{
		itemsCreated: createdCounter,
	}
	var crossRead db.CrossTenantReader
	switch {
	case opts.SystemReader != nil:
		crossRead = db.SystemCrossTenantReader(opts.SystemReader)
	case opts.AdminReader != nil:
		crossRead = db.DirectCrossTenantReader(opts.AdminReader)
	}
	if crossRead != nil && opts.StateReader != nil {
		r.poller = telemetry.NewPolledSnapshot(opts.PollInterval, opts.QueryTimeout, logger, func(ctx context.Context) (stateSnapshot, error) {
			return sampleTotalItems(ctx, opts.Pool, crossRead, opts.StateReader)
		})
	}
	r.reg = registerStateGauge(meter, r.poller, logger)
	return r
}

// RecordItemCreated increments the template item creation counter.
func (r *Recorder) RecordItemCreated(ctx context.Context) {
	if r == nil || r.itemsCreated == nil {
		return
	}
	r.itemsCreated.Add(ctx, 1)
}

// SampleOnce performs one synchronous state snapshot sample for observable gauges.
func (r *Recorder) SampleOnce(ctx context.Context) error {
	if r == nil || r.poller == nil {
		return nil
	}
	return r.poller.SampleOnce(ctx)
}

// Run polls template aggregate counts periodically until ctx is canceled.
func (r *Recorder) Run(ctx context.Context) error {
	if r == nil || r.poller == nil {
		return nil
	}
	return r.poller.Run(ctx, pollerName)
}

// Close idempotently unregisters observable OpenTelemetry callbacks owned by Recorder.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		if r.reg != nil {
			r.closeErr = r.reg.Unregister()
		}
	})
	return r.closeErr
}

func registerStateGauge(meter metric.Meter, poller *telemetry.PolledSnapshot[stateSnapshot], logger *slog.Logger) metric.Registration {
	gauge, err := meter.Int64ObservableGauge(
		metricItemsTotal,
		metric.WithDescription("Current total count of template items across teams."),
	)
	if err != nil {
		logger.Warn("template_metric_init_failed", slog.String("metric", metricItemsTotal), slog.String("error", err.Error()))
		return nil
	}
	reg, err := meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if snap, ok := poller.Load(); ok && snap.active {
			o.ObserveInt64(gauge, snap.total)
		}
		return nil
	}, gauge)
	if err != nil {
		logger.Warn("template_metric_callback_failed", slog.String("metric", metricItemsTotal), slog.String("error", err.Error()))
		return nil
	}
	return reg
}

func sampleTotalItems(ctx context.Context, pool *db.Pool, reader db.CrossTenantReader, state ports.StateMetricsReader) (stateSnapshot, error) {
	readCount := func(readCtx context.Context) (int64, error) {
		var total int64
		err := reader.WithinCrossTenantRead(readCtx, func(txCtx context.Context, r db.GlobalReader) error {
			count, countErr := state.CountAllItems(txCtx, r)
			if countErr != nil {
				return countErr
			}
			total = count
			return nil
		})
		return total, err
	}
	if pool == nil {
		total, err := readCount(ctx)
		if err != nil {
			return stateSnapshot{}, err
		}
		return stateSnapshot{total: total, active: true}, nil
	}
	var total int64
	acquired, err := db.TryAdvisoryLock(ctx, pool, pollerLockName, func(lockCtx context.Context) error {
		count, countErr := readCount(lockCtx)
		if countErr != nil {
			return countErr
		}
		total = count
		return nil
	})
	if err != nil {
		return stateSnapshot{}, err
	}
	if !acquired {
		return stateSnapshot{}, nil
	}
	return stateSnapshot{total: total, active: true}, nil
}
