package shared_test

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

type blockingSettingsRepo struct {
	started chan struct{}
	release chan struct{}
	row     ports.IAMSettings
	found   bool
	err     error
	seen    db.GlobalReader
}

func (b *blockingSettingsRepo) GetIAMSettings(ctx context.Context, r db.GlobalReader) (ports.IAMSettings, bool, error) {
	b.seen = r
	if b.started != nil {
		close(b.started)
	}
	if b.release != nil {
		select {
		case <-b.release:
		case <-ctx.Done():
			return ports.IAMSettings{}, false, ctx.Err()
		}
	}
	if b.err != nil {
		return ports.IAMSettings{}, false, b.err
	}
	return b.row, b.found, nil
}

func (b *blockingSettingsRepo) UpsertIAMSettingsAdmissionMode(context.Context, db.WriteTx, *public.AdmissionMode, *uuid.UUID, time.Time) (ports.IAMSettings, error) {
	return ports.IAMSettings{}, errors.New("not implemented")
}

func TestAdmissionResolverLifecycleCachingFallbackAndClear(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clk := shared.NewClock(func() time.Time { return now })
	repo := iamtest.NewSettingsRepo()

	resolver := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionInviteOnly,
		Repo:       repo,
		Reader:     dbtest.FakeGlobalReader(),
		Clock:      clk,
		CacheTTL:   10 * time.Second,
	})

	// Empty DB row falls back to configured default and caches subsequent reads within TTL.
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionInviteOnly {
		t.Fatalf("EffectiveMode(empty) = %q, want %q", got, public.AdmissionInviteOnly)
	}
	if repo.GetCalls() != 1 {
		t.Fatalf("GetCalls after cold read = %d, want 1", repo.GetCalls())
	}
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionInviteOnly {
		t.Fatalf("EffectiveMode(cached) = %q, want %q", got, public.AdmissionInviteOnly)
	}
	if repo.GetCalls() != 1 {
		t.Fatalf("expected cache hit without DB read, got %d calls", repo.GetCalls())
	}

	// ApplyCommitted reflects immediately without waiting for TTL.
	waitlist := public.AdmissionWaitlist
	resolver.ApplyCommitted(&waitlist, 1)
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionWaitlist {
		t.Fatalf("EffectiveMode(after ApplyCommitted) = %q, want %q", got, public.AdmissionWaitlist)
	}

	// DB update with higher revision becomes visible once TTL expires.
	open := public.AdmissionOpen
	staffID := uuid.NewV7()
	repo.Seed(ports.IAMSettings{
		AdmissionMode:    &open,
		Revision:         2,
		UpdatedByStaffID: &staffID,
		UpdatedAt:        now,
	})
	now = now.Add(11 * time.Second)
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionOpen {
		t.Fatalf("EffectiveMode(after TTL refresh) = %q, want %q", got, public.AdmissionOpen)
	}

	// Clearing override via ApplyCommitted(nil, nextRev) reverts immediately to configured default.
	resolver.ApplyCommitted(nil, 3)
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionInviteOnly {
		t.Fatalf("EffectiveMode(after clear) = %q, want %q", got, public.AdmissionInviteOnly)
	}

	// Lower revision ApplyCommitted or stale Refresh is strictly rejected.
	resolver.ApplyCommitted(&waitlist, 2)
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionInviteOnly {
		t.Fatalf("stale lower-revision ApplyCommitted overwrote cache: got %q, want %q", got, public.AdmissionInviteOnly)
	}

	// Transient DB error fails safe to last cached state and backs off repeated queries.
	repo.GetErr = errors.New("pg down")
	now = now.Add(11 * time.Second)
	callsBeforeErr := repo.GetCalls()
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionInviteOnly {
		t.Fatalf("EffectiveMode(db err fallback) = %q, want %q", got, public.AdmissionInviteOnly)
	}
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionInviteOnly {
		t.Fatalf("EffectiveMode(db err backoff) = %q, want %q", got, public.AdmissionInviteOnly)
	}
	if repo.GetCalls() != callsBeforeErr+1 {
		t.Fatalf("expected backoff to suppress second failing read: before=%d after=%d", callsBeforeErr, repo.GetCalls())
	}
}

func TestAdmissionResolverRunBackgroundCancelsCleanly(t *testing.T) {
	t.Parallel()

	repo := iamtest.NewSettingsRepo()
	waitlist := public.AdmissionWaitlist
	repo.Seed(ports.IAMSettings{AdmissionMode: &waitlist, Revision: 1, UpdatedAt: time.Now().UTC()})

	resolver := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionOpen,
		Repo:       repo,
		Reader:     dbtest.FakeGlobalReader(),
		CacheTTL:   5 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- resolver.RunBackground(ctx)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("RunBackground returned %v on cancel, want nil", err)
	}
	if got := resolver.EffectiveMode(t.Context()); got != public.AdmissionWaitlist {
		t.Fatalf("EffectiveMode after RunBackground = %q, want %q", got, public.AdmissionWaitlist)
	}
}

func TestAdmissionResolverWithReaderRevisionGuardAndCancelImmunity(t *testing.T) {
	t.Parallel()

	// 1. EffectiveModeWithReader reloads using callerReader even when resolver.Reader is nil (zero 2nd pool conn).
	waitlist := public.AdmissionWaitlist
	txReader := dbtest.FakeGlobalReader()
	txRepo := &blockingSettingsRepo{
		row:   ports.IAMSettings{AdmissionMode: &waitlist, Revision: 1},
		found: true,
	}
	rNoDefault := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionOpen,
		Repo:       txRepo,
	})
	got, err := rNoDefault.EffectiveModeWithReader(t.Context(), txReader)
	if err != nil || got != public.AdmissionWaitlist {
		t.Fatalf("EffectiveModeWithReader() = (%q, %v), want (%q, nil)", got, err, public.AdmissionWaitlist)
	}
	if txRepo.seen != txReader {
		t.Fatalf("expected callerReader to be used directly, got %v", txRepo.seen)
	}

	// 2. EffectiveModeWithReader propagates DB errors instead of silently ignoring aborted tx state (25P02).
	errRepo := &blockingSettingsRepo{err: errors.New("statement timeout")}
	rErr := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionOpen,
		Repo:       errRepo,
	})
	if _, txErr := rErr.EffectiveModeWithReader(t.Context(), txReader); txErr == nil {
		t.Fatal("expected EffectiveModeWithReader to propagate DB error on callerReader")
	}

	// 3. A slow Refresh reading an older DB revision never blocks ApplyCommitted and never reverts it.
	open := public.AdmissionOpen
	slowRepo := &blockingSettingsRepo{
		started: make(chan struct{}),
		release: make(chan struct{}),
		row:     ports.IAMSettings{AdmissionMode: &open, Revision: 1},
		found:   true,
	}
	r := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionInviteOnly,
		Repo:       slowRepo,
		Reader:     dbtest.FakeGlobalReader(),
	})

	refreshDone := make(chan error, 1)
	go func() {
		refreshDone <- r.Refresh(t.Context())
	}()
	<-slowRepo.started

	// ApplyCommitted with newer revision succeeds immediately without waiting for slow Refresh.
	r.ApplyCommitted(&waitlist, 2)
	close(slowRepo.release)
	if refErr := <-refreshDone; refErr != nil {
		t.Fatalf("Refresh failed: %v", refErr)
	}
	if mode := r.EffectiveMode(t.Context()); mode != public.AdmissionWaitlist {
		t.Fatalf("stale lower-revision Refresh overwrote newer ApplyCommitted: got %q, want %q", mode, public.AdmissionWaitlist)
	}

	// 4. Caller-canceled context passed to EffectiveMode never cancels or poisons shared cold reload.
	repo := iamtest.NewSettingsRepo()
	repo.Seed(ports.IAMSettings{AdmissionMode: &waitlist, Revision: 1, UpdatedAt: time.Now().UTC()})
	rCancel := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionOpen,
		Repo:       repo,
		Reader:     dbtest.FakeGlobalReader(),
	})
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if mode := rCancel.EffectiveMode(canceledCtx); mode != public.AdmissionWaitlist {
		t.Fatalf("canceled caller ctx poisoned cold reload: got %q, want %q", mode, public.AdmissionWaitlist)
	}
}
