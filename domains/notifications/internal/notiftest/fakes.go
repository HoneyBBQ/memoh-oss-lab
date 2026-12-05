package notiftest

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

const (
	errCodeIAMNotFound     = "iam.not_found"
	errCodeIAMTeamNotFound = "iam.team_not_found"
)

var (
	_ notifspi.EmailProvider = (*FakeEmailProvider)(nil)
	_ iampub.DirectoryReader = (*FakeDirectoryReader)(nil)
	_ iampub.TeamReader      = (*FakeTeamReader)(nil)
	_ iampub.WaitlistReader  = (*FakeWaitlistReader)(nil)
	_ ports.MetricsRecorder  = (*RecordingMetrics)(nil)
)

// FakeEmailProvider is a thread-safe in-memory EmailProvider recording outbound messages
// and supporting deterministic transient or permanent failure injection.
type FakeEmailProvider struct {
	mu      sync.Mutex
	sent    []notifspi.OutboundEmail
	failFor int
	failErr error
}

// FakeDirectoryReader is a thread-safe in-memory iampub.DirectoryReader for unit tests.
type FakeDirectoryReader struct {
	mu        sync.Mutex
	sysReader *dbtest.FakeSystemReadRunner
	users     map[iampub.UserID]iampub.User
}

// FakeTeamReader is a thread-safe in-memory iampub.TeamReader for unit tests.
type FakeTeamReader struct {
	mu        sync.Mutex
	summaries map[iampub.TeamID]iampub.TeamSummary
}

// FakeWaitlistReader is a thread-safe in-memory iampub.WaitlistReader for unit tests.
type FakeWaitlistReader struct {
	mu        sync.Mutex
	sysReader *dbtest.FakeSystemReadRunner
	entries   map[uuid.UUID]iampub.WaitlistEntry
}

// FakeBannerInvalidator records banner cache invalidation calls.
type FakeBannerInvalidator struct {
	mu    sync.Mutex
	count int
}

// RecordingMetrics records suppression metric emissions while no-oping other observations.
type RecordingMetrics struct {
	ports.NopMetricsRecorder
	mu                sync.Mutex
	suppressionEvents int
}

// NewFakeEmailProvider constructs an empty FakeEmailProvider.
func NewFakeEmailProvider() *FakeEmailProvider { return &FakeEmailProvider{} }

// NewFakeDirectoryReader constructs a FakeDirectoryReader preloaded with users.
func NewFakeDirectoryReader(users ...iampub.User) *FakeDirectoryReader {
	r := &FakeDirectoryReader{users: make(map[iampub.UserID]iampub.User, len(users))}
	for _, u := range users {
		r.users[u.ID] = u
	}
	return r
}

// NewFakeTeamReader constructs a FakeTeamReader preloaded with team summaries.
func NewFakeTeamReader(summaries ...iampub.TeamSummary) *FakeTeamReader {
	r := &FakeTeamReader{summaries: make(map[iampub.TeamID]iampub.TeamSummary, len(summaries))}
	for _, s := range summaries {
		r.summaries[s.Team.ID] = s
	}
	return r
}

// NewFakeWaitlistReader constructs a FakeWaitlistReader preloaded with waitlist entries.
func NewFakeWaitlistReader(entries ...iampub.WaitlistEntry) *FakeWaitlistReader {
	r := &FakeWaitlistReader{entries: make(map[uuid.UUID]iampub.WaitlistEntry, len(entries))}
	for _, e := range entries {
		r.entries[e.ID] = e
	}
	return r
}

// --- FakeEmailProvider ---

// SetFailure configures the next failFor Send calls to fail with err.
func (p *FakeEmailProvider) SetFailure(failFor int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failFor = failFor
	p.failErr = err
}

// Send records msg or returns the configured injected error.
func (p *FakeEmailProvider) Send(_ context.Context, msg notifspi.OutboundEmail) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failFor > 0 {
		p.failFor--
		return "", p.failErr
	}
	p.sent = append(p.sent, msg)
	if msg.IdempotencyKey != "" {
		return "msg_" + msg.IdempotencyKey, nil
	}
	return "msg_" + strconv.Itoa(len(p.sent)), nil
}

// Sent returns a snapshot copy of all messages accepted by Send.
func (p *FakeEmailProvider) Sent() []notifspi.OutboundEmail {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.sent)
}

// --- FakeDirectoryReader ---

// WithSystemReader attaches an optional FakeSystemReadRunner invoked on global lookups
// to verify callers never nest system reads inside open transactions.
func (r *FakeDirectoryReader) WithSystemReader(sr *dbtest.FakeSystemReadRunner) *FakeDirectoryReader {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sysReader = sr
	return r
}

func (r *FakeDirectoryReader) GetUserByIDGlobal(ctx context.Context, id iampub.UserID) (iampub.User, error) {
	r.mu.Lock()
	sr := r.sysReader
	u, ok := r.users[id]
	r.mu.Unlock()

	if err := runOptionalSystemRead(ctx, sr); err != nil {
		return iampub.User{}, err
	}
	if !ok {
		return iampub.User{}, apperr.New(apperr.KindNotFound, errCodeIAMNotFound, "user not found")
	}
	return u, nil
}

func (r *FakeDirectoryReader) ListUsersByIDsGlobal(ctx context.Context, ids []iampub.UserID) (map[iampub.UserID]iampub.User, error) {
	r.mu.Lock()
	sr := r.sysReader
	out := make(map[iampub.UserID]iampub.User, len(ids))
	for _, id := range ids {
		if u, ok := r.users[id]; ok {
			out[id] = u
		}
	}
	r.mu.Unlock()

	if err := runOptionalSystemRead(ctx, sr); err != nil {
		return nil, err
	}
	return out, nil
}

func (*FakeDirectoryReader) GetStaffUserByIDGlobal(context.Context, uuid.UUID) (iampub.StaffUser, error) {
	return iampub.StaffUser{}, apperr.New(apperr.KindNotFound, errCodeIAMNotFound, "staff user not found")
}

func (*FakeDirectoryReader) ListStaffUsersByIDsGlobal(context.Context, []uuid.UUID) (map[uuid.UUID]iampub.StaffUser, error) {
	return map[uuid.UUID]iampub.StaffUser{}, nil
}

func (*FakeDirectoryReader) SearchTeamsAdmin(context.Context, string, int32) ([]iampub.Team, error) {
	return nil, nil
}

// --- FakeTeamReader ---

func (r *FakeTeamReader) GetTeamSummary(_ context.Context, teamID iampub.TeamID) (iampub.TeamSummary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.summaries[teamID]; ok {
		return s, nil
	}
	return iampub.TeamSummary{}, apperr.New(apperr.KindNotFound, errCodeIAMTeamNotFound, "team not found")
}

func (r *FakeTeamReader) GetTeamByIDGlobal(ctx context.Context, teamID iampub.TeamID) (iampub.Team, error) {
	s, err := r.GetTeamSummary(ctx, teamID)
	return s.Team, err
}

func (r *FakeTeamReader) ListTeamsByIDsGlobal(_ context.Context, ids []iampub.TeamID) (map[iampub.TeamID]iampub.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[iampub.TeamID]iampub.Team, len(ids))
	for _, id := range ids {
		if s, ok := r.summaries[id]; ok {
			out[id] = s.Team
		}
	}
	return out, nil
}

func (r *FakeTeamReader) GetTeamPrimaryOwner(ctx context.Context, teamID iampub.TeamID) (iampub.UserID, error) {
	s, err := r.GetTeamSummary(ctx, teamID)
	return s.PrimaryOwner, err
}

func (*FakeTeamReader) ListOwnedActiveTeams(context.Context, iampub.UserID) ([]iampub.Team, error) {
	return nil, nil
}

// --- FakeWaitlistReader ---

// WithSystemReader attaches an optional FakeSystemReadRunner invoked on global lookups.
func (r *FakeWaitlistReader) WithSystemReader(sr *dbtest.FakeSystemReadRunner) *FakeWaitlistReader {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sysReader = sr
	return r
}

func (r *FakeWaitlistReader) GetWaitlistEntryByIDGlobal(ctx context.Context, id uuid.UUID) (iampub.WaitlistEntry, error) {
	r.mu.Lock()
	sr := r.sysReader
	e, ok := r.entries[id]
	r.mu.Unlock()

	if err := runOptionalSystemRead(ctx, sr); err != nil {
		return iampub.WaitlistEntry{}, err
	}
	if !ok {
		return iampub.WaitlistEntry{}, apperr.New(apperr.KindNotFound, errCodeIAMNotFound, "waitlist entry not found")
	}
	return e, nil
}

// --- FakeBannerInvalidator & RecordingMetrics ---

// InvalidateBannerCache increments the recorded invalidation count.
func (f *FakeBannerInvalidator) InvalidateBannerCache() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.count++
}

// Count returns how many times InvalidateBannerCache was called.
func (f *FakeBannerInvalidator) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

// RecordSuppression increments the recorded suppression metric count.
func (m *RecordingMetrics) RecordSuppression(_ context.Context, _, _ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.suppressionEvents++
}

// SuppressionEvents returns how many times RecordSuppression was called.
func (m *RecordingMetrics) SuppressionEvents() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.suppressionEvents
}

func runOptionalSystemRead(ctx context.Context, sr *dbtest.FakeSystemReadRunner) error {
	if sr == nil {
		return nil
	}
	return sr.WithinSystemRead(ctx, func(context.Context, db.GlobalReader) error { return nil })
}
