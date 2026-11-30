// Package quota defines domain-agnostic resource allowance and usage metering extension points.
package quota

import (
	"context"
	"uuid"
)

// AllowanceInput describes a pre-execution resource allocation check for a subject.
type AllowanceInput struct {
	SubjectID uuid.UUID
	Resource  string
	Quantity  int64
}

// Guard evaluates whether a subject is permitted to allocate or consume a resource quantity.
type Guard interface {
	CheckAllowance(ctx context.Context, in AllowanceInput) error
}

// GuardFunc adapts an ordinary function to Guard.
type GuardFunc func(ctx context.Context, in AllowanceInput) error

// CheckAllowance invokes fn(ctx, in).
func (fn GuardFunc) CheckAllowance(ctx context.Context, in AllowanceInput) error {
	return fn(ctx, in)
}

// UsageInput describes a metered consumption record emitted by a capability.
type UsageInput struct {
	SubjectID uuid.UUID
	Metric    string
	Quantity  int64
}

// Meter records metered resource usage for a subject.
type Meter interface {
	RecordUsage(ctx context.Context, in UsageInput) error
}

// MeterFunc adapts an ordinary function to Meter.
type MeterFunc func(ctx context.Context, in UsageInput) error

// RecordUsage invokes fn(ctx, in).
func (fn MeterFunc) RecordUsage(ctx context.Context, in UsageInput) error {
	return fn(ctx, in)
}

type unlimitedGuard struct{}

func (unlimitedGuard) CheckAllowance(context.Context, AllowanceInput) error {
	return nil
}

// UnlimitedGuard returns a zero-overhead Guard that permits all operations.
func UnlimitedGuard() Guard {
	return unlimitedGuard{}
}

type noopMeter struct{}

func (noopMeter) RecordUsage(context.Context, UsageInput) error {
	return nil
}

// NoopMeter returns a zero-overhead Meter that discards usage events.
func NoopMeter() Meter {
	return noopMeter{}
}
