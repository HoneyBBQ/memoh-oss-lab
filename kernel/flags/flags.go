// Package flags provides a zero-external-service, in-memory feature flag and team_id A/B evaluator.
package flags

import (
	"context"
	"hash/fnv"
	"maps"
	"slices"
	"sync/atomic"
	"uuid"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// Rule defines the minimal, storage-agnostic flag configuration synced from Platform DB.
type Rule struct {
	Key            string      `json:"key"`
	Enabled        bool        `json:"enabled"`
	AllowTeamIDs   []uuid.UUID `json:"allow_team_ids,omitzero"`
	RolloutBasisPt uint16      `json:"rollout_basis_pt,omitzero"` // 0..10000 (100% = 10000, 10% = 1000)
}

// Evaluator evaluates feature flags and team-sticky A/B rollouts in < 500ns in-memory.
type Evaluator interface {
	Bool(ctx context.Context, key string, teamID uuid.UUID, defaultVal bool) bool
}

// Store is the in-memory atomic snapshot holder backed by Platform DB + optional Redis Pub/Sub refresh.
type Store struct {
	snapshot atomic.Pointer[map[string]Rule]
}

// NewStore creates a flag Store initialized with initial rules (may be nil).
func NewStore(initial []Rule) *Store {
	s := &Store{}
	s.Replace(initial)
	return s
}

// Replace atomically swaps the in-memory rule table.
func (s *Store) Replace(rules []Rule) {
	m := make(map[string]Rule, len(rules))
	for _, r := range rules {
		cp := r
		cp.AllowTeamIDs = slices.Clone(r.AllowTeamIDs)
		m[r.Key] = cp
	}
	s.snapshot.Store(&m)
}

// Rules returns a shallow snapshot of active rules for admin inspection.
func (s *Store) Rules() map[string]Rule {
	ptr := s.snapshot.Load()
	if ptr == nil {
		return nil
	}
	return maps.Clone(*ptr)
}

// Bool evaluates key for teamID and records the evaluation onto the request's WideEvent and active OTel span.
func (s *Store) Bool(ctx context.Context, key string, teamID uuid.UUID, defaultVal bool) bool {
	res := s.evalBool(key, teamID, defaultVal)
	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.RecordFlag(key, res)
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("feature_flag.evaluation", trace.WithAttributes(
			attribute.String("feature_flag.key", key),
			attribute.Bool("feature_flag.result.value", res),
		))
	}
	return res
}

func (s *Store) evalBool(key string, teamID uuid.UUID, defaultVal bool) bool {
	if s == nil {
		return defaultVal
	}
	ptr := s.snapshot.Load()
	if ptr == nil {
		return defaultVal
	}
	rule, ok := (*ptr)[key]
	if !ok {
		return defaultVal
	}
	if !rule.Enabled {
		return false
	}
	if teamID != uuid.Nil() && slices.Contains(rule.AllowTeamIDs, teamID) {
		return true
	}
	if rule.RolloutBasisPt >= 10000 {
		return true
	}
	if rule.RolloutBasisPt == 0 || teamID == uuid.Nil() {
		return false
	}
	return bucketBasisPoints(key, teamID) < rule.RolloutBasisPt
}

func bucketBasisPoints(flagKey string, teamID uuid.UUID) uint16 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(flagKey))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write(teamID[:])
	return uint16(h.Sum64() % 10000)
}
