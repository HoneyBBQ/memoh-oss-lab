package flags

import (
	"context"
	"hash/fnv"
	"slices"
	"sync/atomic"
	"time"
	"uuid"

	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type snapshotData struct {
	rules    map[string]Rule
	segments map[string]Segment
}

// Store is the in-memory atomic snapshot holder backed by Platform DB + optional Redis Pub/Sub refresh.
type Store struct {
	registry *Registry
	snapshot atomic.Pointer[snapshotData]
	nowFn    func() time.Time
}

// NewStore creates a flag Store initialized with initial rules (may be nil).
func NewStore(initial []Rule) *Store {
	return NewStoreWithRegistry(nil, initial, nil)
}

// NewStoreWithRegistry creates a flag Store bound to reg and initialized with rules and segments.
func NewStoreWithRegistry(reg *Registry, initial []Rule, segments []Segment) *Store {
	s := &Store{
		registry: reg,
		nowFn:    time.Now,
	}
	s.ReplaceSnapshot(initial, segments)
	return s
}

// SetNowFunc overrides the clock function used for RELEASE flag expiration checks (primarily for tests).
func (s *Store) SetNowFunc(fn func() time.Time) {
	if s == nil || fn == nil {
		return
	}
	s.nowFn = fn
}

// Registry returns the optional Definition registry attached to s.
func (s *Store) Registry() *Registry {
	if s == nil {
		return nil
	}
	return s.registry
}

// Replace atomically swaps the in-memory rule table while preserving existing segments.
func (s *Store) Replace(rules []Rule) {
	var existingSegments []Segment
	if prev := s.snapshot.Load(); prev != nil && len(prev.segments) > 0 {
		existingSegments = make([]Segment, 0, len(prev.segments))
		for _, seg := range prev.segments {
			existingSegments = append(existingSegments, seg)
		}
	}
	s.ReplaceSnapshot(rules, existingSegments)
}

// ReplaceSnapshot atomically swaps both rules and segments in memory.
func (s *Store) ReplaceSnapshot(rules []Rule, segments []Segment) {
	ruleMap := make(map[string]Rule, len(rules))
	for _, r := range rules {
		ruleMap[r.Key] = cloneRule(r)
	}
	segMap := make(map[string]Segment, len(segments))
	for _, seg := range segments {
		segMap[seg.Key] = cloneSegment(seg)
	}
	s.snapshot.Store(&snapshotData{
		rules:    ruleMap,
		segments: segMap,
	})
}

// Rules returns a deep-cloned snapshot of active rules for admin inspection.
func (s *Store) Rules() map[string]Rule {
	if s == nil {
		return nil
	}
	ptr := s.snapshot.Load()
	if ptr == nil {
		return nil
	}
	out := make(map[string]Rule, len(ptr.rules))
	for k, r := range ptr.rules {
		out[k] = cloneRule(r)
	}
	return out
}

// Segments returns a deep-cloned snapshot of active segments for admin inspection.
func (s *Store) Segments() map[string]Segment {
	if s == nil {
		return nil
	}
	ptr := s.snapshot.Load()
	if ptr == nil {
		return nil
	}
	out := make(map[string]Segment, len(ptr.segments))
	for k, seg := range ptr.segments {
		out[k] = cloneSegment(seg)
	}
	return out
}

// Bool evaluates key for teamID (supplemented by authctx user/team when present) and records telemetry.
func (s *Store) Bool(ctx context.Context, key string, teamID uuid.UUID, defaultVal bool) bool {
	evalCtx := resolveEvalContext(ctx, teamID)
	return s.EvalBool(ctx, key, evalCtx, defaultVal)
}

// EvalBool evaluates key deterministically against the 4-tier rule hierarchy and records WideEvent + span events.
func (s *Store) EvalBool(ctx context.Context, key string, evalCtx EvalContext, defaultVal bool) bool {
	res := s.evalBool(key, evalCtx, defaultVal)
	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.RecordFlag(key, res)
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent(eventFeatureFlagEvaluation, trace.WithAttributes(
			semconv.FeatureFlagKey(key),
			semconv.FeatureFlagResultValueKey.Bool(res),
		))
	}
	return res
}

// String returns the hot string value for key, or registered/caller default when absent or expired.
func (s *Store) String(ctx context.Context, key, defaultVal string) string {
	value := s.resolveStringValue(key, defaultVal)
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent(eventFeatureFlagEvaluation, trace.WithAttributes(
			semconv.FeatureFlagKey(key),
			semconv.FeatureFlagResultValueKey.String(value),
		))
	}
	return value
}

// EvaluateClientFlags returns evaluated boolean results ONLY for client_visible=true non-expired flags.
func (s *Store) EvaluateClientFlags(ctx context.Context) map[string]bool {
	out := make(map[string]bool)
	if s == nil {
		return out
	}
	evalCtx := resolveEvalContext(ctx, uuid.Nil())
	now := s.now()
	snap := s.snapshot.Load()

	candidates := s.clientVisibleCandidates(snap, now)
	for key, rule := range candidates {
		out[key] = evalRule(snap, key, rule, evalCtx, now)
	}
	return out
}

// EvaluateClientStringFlags returns hot string values ONLY for client_visible=true non-expired flags with a string value.
func (s *Store) EvaluateClientStringFlags(_ context.Context) map[string]string {
	out := make(map[string]string)
	if s == nil {
		return out
	}
	now := s.now()
	snap := s.snapshot.Load()

	candidates := s.clientVisibleCandidates(snap, now)
	for key, rule := range candidates {
		if rule.Enabled && rule.StringValue != nil {
			out[key] = *rule.StringValue
		}
	}
	return out
}

func (s *Store) resolveStringValue(key, defaultVal string) string {
	if s == nil {
		return defaultVal
	}
	now := s.now()
	if ptr := s.snapshot.Load(); ptr != nil {
		if rule, ok := ptr.rules[key]; ok && !isRuleExpired(rule, now) && rule.StringValue != nil {
			// Preserve backward compatibility for un-kinded test rules.
			if rule.Enabled || rule.Kind == "" {
				return *rule.StringValue
			}
		}
	}
	if defaultVal != "" {
		return defaultVal
	}
	if s.registry != nil {
		if def, ok := s.registry.Lookup(key); ok && def.DefaultStringValue != nil {
			return *def.DefaultStringValue
		}
	}
	return defaultVal
}

func (s *Store) clientVisibleCandidates(snap *snapshotData, now time.Time) map[string]Rule {
	out := make(map[string]Rule)
	if s.registry != nil {
		for _, def := range s.registry.Definitions() {
			if !def.ClientVisible {
				continue
			}
			out[def.Key] = ruleFromDefinition(def)
		}
	}
	if snap != nil {
		for key, rule := range snap.rules {
			if !rule.ClientVisible || isRuleExpired(rule, now) {
				delete(out, key)
				continue
			}
			out[key] = rule
		}
	}
	return out
}

func (s *Store) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) evalBool(key string, evalCtx EvalContext, defaultVal bool) bool {
	if s == nil {
		return defaultVal
	}
	now := s.now()
	snap := s.snapshot.Load()
	if snap != nil {
		if rule, ok := snap.rules[key]; ok {
			return evalRule(snap, key, rule, evalCtx, now)
		}
	}
	return defaultVal
}

func ruleFromDefinition(def Definition) Rule {
	var sv *string
	if def.DefaultStringValue != nil {
		sv = new(*def.DefaultStringValue)
	}
	return Rule{
		Key:            def.Key,
		Kind:           def.Kind,
		Scope:          def.Scope,
		Enabled:        def.DefaultEnabled,
		StringValue:    sv,
		RolloutBasisPt: def.DefaultRolloutPt,
		ClientVisible:  def.ClientVisible,
		Description:    def.Description,
	}
}

func isRuleExpired(rule Rule, now time.Time) bool {
	return rule.Kind == KindRelease && rule.ExpiresAt != nil && !now.Before(*rule.ExpiresAt)
}

func evalRule(snap *snapshotData, key string, rule Rule, evalCtx EvalContext, now time.Time) bool {
	if isRuleExpired(rule, now) || !rule.Enabled {
		return false
	}
	if isBlockedByTier2(rule, evalCtx) {
		return false
	}
	if isAllowedByTier3(snap, rule, evalCtx) {
		return true
	}
	return evalRolloutTier4(key, rule, evalCtx)
}

func isBlockedByTier2(rule Rule, evalCtx EvalContext) bool {
	if evalCtx.UserID != uuid.Nil() && slices.Contains(rule.BlockUserIDs, evalCtx.UserID) {
		return true
	}
	return evalCtx.TeamID != uuid.Nil() && slices.Contains(rule.BlockTeamIDs, evalCtx.TeamID)
}

func isAllowedByTier3(snap *snapshotData, rule Rule, evalCtx EvalContext) bool {
	if evalCtx.UserID != uuid.Nil() && slices.Contains(rule.AllowUserIDs, evalCtx.UserID) {
		return true
	}
	if evalCtx.TeamID != uuid.Nil() && slices.Contains(rule.AllowTeamIDs, evalCtx.TeamID) {
		return true
	}
	if snap == nil || len(rule.Segments) == 0 {
		return false
	}
	for _, segKey := range rule.Segments {
		seg, ok := snap.segments[segKey]
		if !ok {
			continue
		}
		if evalCtx.UserID != uuid.Nil() && slices.Contains(seg.UserIDs, evalCtx.UserID) {
			return true
		}
		if evalCtx.TeamID != uuid.Nil() && slices.Contains(seg.TeamIDs, evalCtx.TeamID) {
			return true
		}
	}
	return false
}

func evalRolloutTier4(key string, rule Rule, evalCtx EvalContext) bool {
	if rule.RolloutBasisPt >= MaxRolloutBasisPoints {
		return true
	}
	if rule.RolloutBasisPt == 0 {
		return false
	}
	var subjectID uuid.UUID
	switch rule.Scope {
	case ScopeGlobal:
		return false
	case ScopeUser:
		subjectID = evalCtx.UserID
	case ScopeTeam:
		subjectID = evalCtx.TeamID
	default:
		subjectID = evalCtx.TeamID
	}
	if subjectID == uuid.Nil() {
		return false
	}
	return bucketBasisPoints(key, subjectID) < rule.RolloutBasisPt
}

func resolveEvalContext(ctx context.Context, explicitTeamID uuid.UUID) EvalContext {
	evalCtx := EvalContext{TeamID: explicitTeamID}
	if ctx == nil {
		return evalCtx
	}
	if ac, ok := authctx.FromContext(ctx); ok {
		if evalCtx.TeamID == uuid.Nil() {
			evalCtx.TeamID = ac.TeamID
		}
		if ac.CredentialKind != authctx.CredentialTeamAPIKey &&
			(ac.Plane == authctx.PlaneCustomer || ac.Plane == authctx.PlaneMachine) {
			evalCtx.UserID = ac.ActorID
		}
	}
	return evalCtx
}

func bucketBasisPoints(flagKey string, subjectID uuid.UUID) uint16 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(flagKey))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write(subjectID[:])
	return uint16(h.Sum64() % uint64(MaxRolloutBasisPoints))
}

func cloneRule(r Rule) Rule {
	cp := r
	cp.Segments = slices.Clone(r.Segments)
	cp.AllowTeamIDs = slices.Clone(r.AllowTeamIDs)
	cp.BlockTeamIDs = slices.Clone(r.BlockTeamIDs)
	cp.AllowUserIDs = slices.Clone(r.AllowUserIDs)
	cp.BlockUserIDs = slices.Clone(r.BlockUserIDs)
	if r.StringValue != nil {
		cp.StringValue = new(*r.StringValue)
	}
	if r.ExpiresAt != nil {
		cp.ExpiresAt = new(*r.ExpiresAt)
	}
	if r.UpdatedByStaffID != nil {
		cp.UpdatedByStaffID = new(*r.UpdatedByStaffID)
	}
	return cp
}

func cloneSegment(seg Segment) Segment {
	cp := seg
	cp.TeamIDs = slices.Clone(seg.TeamIDs)
	cp.UserIDs = slices.Clone(seg.UserIDs)
	if seg.UpdatedByStaffID != nil {
		cp.UpdatedByStaffID = new(*seg.UpdatedByStaffID)
	}
	return cp
}
