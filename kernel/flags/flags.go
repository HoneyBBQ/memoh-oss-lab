// Package flags provides a zero-external-service, in-memory feature flag and A/B rollout evaluator.
package flags

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	// MaxRolloutBasisPoints represents a 100% feature flag rollout in basis points.
	MaxRolloutBasisPoints uint16 = 10_000

	eventFeatureFlagEvaluation = "feature_flag.evaluation"
)

const (
	// KindKillSwitch is a permanent operational safety switch (enabled=true activates the kill switch).
	KindKillSwitch Kind = "KILL_SWITCH"
	// KindAdmissionGate controls deployment-wide admission behavior (e.g., registration mode).
	KindAdmissionGate Kind = "ADMISSION_GATE"
	// KindRelease gates a gradual feature rollout and requires an explicit expiration timestamp.
	KindRelease Kind = "RELEASE"
)

const (
	// ScopeGlobal applies globally with binary rollout (0 or 10000 basis points).
	ScopeGlobal Scope = "GLOBAL"
	// ScopeTeam hashes TeamID deterministically across 0..9999 basis points.
	ScopeTeam Scope = "TEAM"
	// ScopeUser hashes UserID deterministically across 0..9999 basis points.
	ScopeUser Scope = "USER"
)

var (
	reFlagKey    = regexp.MustCompile(`^[a-z][a-z0-9_.]{2,127}$`)
	reSegmentKey = regexp.MustCompile(`^[a-z][a-z0-9_.-]{1,63}$`)

	// ErrUnknownFlagKey is returned when mutating or validating an unregistered flag key.
	ErrUnknownFlagKey = errors.New("flags: unknown flag key")
	// ErrInvalidFlagRule is returned when a flag rule violates kind, scope, or rollout invariants.
	ErrInvalidFlagRule = errors.New("flags: invalid flag rule")
	// ErrInvalidSegment is returned when a segment violates key or membership invariants.
	ErrInvalidSegment = errors.New("flags: invalid flag segment")
)

// Kind classifies a feature flag's operational semantics and lifecycle rules.
type Kind string

// Scope defines the subject dimension hashed for percentage rollouts.
type Scope string

// EvalContext supplies explicit team and user subjects for 4-tier flag evaluation.
type EvalContext struct {
	// TeamID is the target tenant team identifier for team-scoped flag evaluation.
	TeamID uuid.UUID
	// UserID is the target user identifier for user-scoped flag evaluation.
	UserID uuid.UUID
}

// Definition declares a strongly-typed compile-time feature flag schema and safe defaults.
type Definition struct {
	// Key is the unique dotted flag identifier.
	Key string
	// Kind classifies the operational lifecycle semantics of the flag.
	Kind Kind
	// Scope selects the subject dimension used for percentage bucketing.
	Scope Scope
	// DefaultEnabled sets the fallback enabled state when no persisted rule overrides it.
	DefaultEnabled bool
	// DefaultStringValue sets the fallback string payload for string-valued settings.
	DefaultStringValue *string
	// DefaultRolloutPt sets the default rollout percentage in basis points (0..10000).
	DefaultRolloutPt uint16
	// ClientVisible controls whether the flag may be exposed in public client bootstrap responses.
	ClientVisible bool
	// Description documents the flag's purpose and operational impact.
	Description string
	// DefaultExpiresAfter specifies the default TTL required for KindRelease flags.
	DefaultExpiresAfter time.Duration
}

// Registry stores registered flag definitions and rejects wild unregistered keys at admin boundaries.
type Registry struct {
	mu   sync.RWMutex
	defs map[string]Definition
}

// Segment defines a reusable cohort of teams and users referenced by feature flag rules.
type Segment struct {
	// Key is the unique segment identifier.
	Key string `json:"segment_key"`
	// Description documents the cohort criteria.
	Description string `json:"description,omitzero"`
	// TeamIDs lists explicit member team UUIDs in the cohort.
	TeamIDs []uuid.UUID `json:"team_ids,omitzero"`
	// UserIDs lists explicit member user UUIDs in the cohort.
	UserIDs []uuid.UUID `json:"user_ids,omitzero"`
	// UpdatedByStaffID identifies the staff actor who last updated the segment.
	UpdatedByStaffID *uuid.UUID `json:"updated_by_staff_id,omitempty"`
	// UpdatedAt records when the segment was last modified.
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// Rule defines the storage-agnostic flag configuration synced from Platform DB.
type Rule struct {
	// Key is the unique dotted flag identifier matching a registered Definition.
	Key string `json:"key"`
	// Kind classifies the operational lifecycle semantics of the rule.
	Kind Kind `json:"kind,omitzero"`
	// Scope selects the subject dimension used for percentage bucketing.
	Scope Scope `json:"scope,omitzero"`
	// Enabled is the master on/off switch for the rule.
	Enabled bool `json:"enabled"`
	// StringValue holds the optional string payload for string-valued flags.
	StringValue *string `json:"string_value,omitempty"`
	// Segments lists reusable cohort segment keys matched during allow-tier evaluation.
	Segments []string `json:"segments,omitzero"`
	// AllowTeamIDs explicitly enables the flag for the listed teams.
	AllowTeamIDs []uuid.UUID `json:"allow_team_ids,omitzero"`
	// BlockTeamIDs explicitly disables the flag for the listed teams.
	BlockTeamIDs []uuid.UUID `json:"block_team_ids,omitzero"`
	// AllowUserIDs explicitly enables the flag for the listed users.
	AllowUserIDs []uuid.UUID `json:"allow_user_ids,omitzero"`
	// BlockUserIDs explicitly disables the flag for the listed users.
	BlockUserIDs []uuid.UUID `json:"block_user_ids,omitzero"`
	// RolloutBasisPt specifies the deterministic rollout percentage in 0..10000 basis points.
	RolloutBasisPt uint16 `json:"rollout_basis_pt,omitzero"`
	// ClientVisible controls whether the rule may be exposed in client bootstrap responses.
	ClientVisible bool `json:"client_visible,omitzero"`
	// Description documents the rule's operational purpose.
	Description string `json:"description,omitzero"`
	// ExpiresAt sets the mandatory expiration timestamp for KindRelease rules.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// UpdatedByStaffID identifies the staff actor who last updated the rule.
	UpdatedByStaffID *uuid.UUID `json:"updated_by_staff_id,omitempty"`
	// UpdatedAt records when the rule was last modified.
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// Evaluator evaluates feature flags and team-sticky A/B rollouts in < 500ns in-memory.
type Evaluator interface {
	// Bool evaluates the boolean flag key for teamID with fallback defaultVal.
	Bool(ctx context.Context, key string, teamID uuid.UUID, defaultVal bool) bool
}

// StringEvaluator optionally evaluates hot, deployment-wide string settings.
type StringEvaluator interface {
	// String evaluates the string setting key with fallback defaultVal.
	String(ctx context.Context, key, defaultVal string) string
}

// ClientEvaluator exposes client-visible flag snapshots for frontend bootstrap/config queries.
type ClientEvaluator interface {
	// EvaluateClientFlags returns evaluated boolean results for client-visible non-expired flags.
	EvaluateClientFlags(ctx context.Context) map[string]bool
	// EvaluateClientStringFlags returns hot string values for client-visible non-expired flags.
	EvaluateClientStringFlags(ctx context.Context) map[string]string
}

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

// NewRegistry creates an empty flag Definition registry.
func NewRegistry() *Registry {
	return &Registry{defs: make(map[string]Definition)}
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

// ValidateSegment validates segment key and membership fields.
func ValidateSegment(seg Segment) (Segment, error) {
	if !reSegmentKey.MatchString(seg.Key) {
		return Segment{}, fmt.Errorf("%w: invalid segment_key %q", ErrInvalidSegment, seg.Key)
	}
	return cloneSegment(seg), nil
}

// SortedKeys returns snapshot keys sorted alphabetically for deterministic iteration.
func SortedKeys(rules map[string]Rule) []string {
	keys := make([]string, 0, len(rules))
	for k := range rules {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// SortedSegmentKeys returns segment keys sorted alphabetically.
func SortedSegmentKeys(segments map[string]Segment) []string {
	keys := make([]string, 0, len(segments))
	for k := range segments {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// MergeUUIDs clones and deduplicates a slice of UUIDs, dropping nil UUIDs.
func MergeUUIDs(ids []uuid.UUID) []uuid.UUID {
	if len(ids) == 0 {
		return nil
	}
	out := make([]uuid.UUID, 0, len(ids))
	seen := make(map[uuid.UUID]struct{}, len(ids))
	for _, id := range ids {
		if id == uuid.Nil() {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// MergeStrings clones and deduplicates non-empty trimmed strings.
func MergeStrings(vals []string) []string {
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, 0, len(vals))
	seen := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

// Valid reports whether k is a supported flag kind.
func (k Kind) Valid() bool {
	switch k {
	case KindKillSwitch, KindAdmissionGate, KindRelease:
		return true
	default:
		return false
	}
}

// Valid reports whether s is a supported flag rollout scope.
func (s Scope) Valid() bool {
	switch s {
	case ScopeGlobal, ScopeTeam, ScopeUser:
		return true
	default:
		return false
	}
}

// Register validates and adds one or more flag definitions to r.
func (r *Registry) Register(defs ...Definition) error {
	if r == nil {
		return errors.New("flags: registry is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range defs {
		if err := validateDefinition(d); err != nil {
			return err
		}
		if _, exists := r.defs[d.Key]; exists {
			return fmt.Errorf("%w: duplicate flag definition %q", ErrInvalidFlagRule, d.Key)
		}
		cp := d
		if d.DefaultStringValue != nil {
			cp.DefaultStringValue = new(*d.DefaultStringValue)
		}
		r.defs[d.Key] = cp
	}
	return nil
}

// MustRegister registers defs and panics on invalid or duplicate definitions.
func (r *Registry) MustRegister(defs ...Definition) {
	if err := r.Register(defs...); err != nil {
		panic(err)
	}
}

// SetDefault updates the runtime default value of an already-registered flag Definition
// (for example, applying YAML/config defaults for client flag discovery without overriding live snapshot rules).
func (r *Registry) SetDefault(key string, enabled bool, stringVal *string) error {
	if r == nil {
		return errors.New("flags: registry is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	def, ok := r.defs[key]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownFlagKey, key)
	}
	def.DefaultEnabled = enabled
	if stringVal != nil {
		def.DefaultStringValue = new(*stringVal)
	} else {
		def.DefaultStringValue = nil
	}
	r.defs[key] = def
	return nil
}

// Lookup returns the registered Definition for key if present.
func (r *Registry) Lookup(key string) (Definition, bool) {
	if r == nil {
		return Definition{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.defs[key]
	if !ok {
		return Definition{}, false
	}
	if d.DefaultStringValue != nil {
		d.DefaultStringValue = new(*d.DefaultStringValue)
	}
	return d, true
}

// Definitions returns all registered flag definitions sorted by key.
func (r *Registry) Definitions() []Definition {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Definition, 0, len(r.defs))
	for _, d := range r.defs {
		if d.DefaultStringValue != nil {
			d.DefaultStringValue = new(*d.DefaultStringValue)
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Definition) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// ValidateRule verifies rule against the registered Definition (rejecting unregistered keys) and DB invariants.
func (r *Registry) ValidateRule(rule Rule) (Rule, error) {
	if !reFlagKey.MatchString(rule.Key) {
		return Rule{}, fmt.Errorf("%w: invalid key %q", ErrInvalidFlagRule, rule.Key)
	}
	if r == nil {
		return Rule{}, fmt.Errorf("%w: registry required to validate %q", ErrUnknownFlagKey, rule.Key)
	}
	def, ok := r.Lookup(rule.Key)
	if !ok {
		return Rule{}, fmt.Errorf("%w: %q", ErrUnknownFlagKey, rule.Key)
	}
	normalized := cloneRule(rule)
	if err := normalizeRuleDefaults(&normalized, def); err != nil {
		return Rule{}, err
	}
	if err := validateNormalizedRule(normalized); err != nil {
		return Rule{}, err
	}
	return normalized, nil
}

func normalizeRuleDefaults(rule *Rule, def Definition) error {
	if rule.Kind == "" {
		rule.Kind = def.Kind
	} else if rule.Kind != def.Kind {
		return fmt.Errorf("%w: flag %q kind %q does not match registered kind %q", ErrInvalidFlagRule, rule.Key, rule.Kind, def.Kind)
	}
	if rule.Scope == "" {
		rule.Scope = def.Scope
	} else if rule.Scope != def.Scope {
		return fmt.Errorf("%w: flag %q scope %q does not match registered scope %q", ErrInvalidFlagRule, rule.Key, rule.Scope, def.Scope)
	}
	return nil
}

func validateNormalizedRule(rule Rule) error {
	if rule.RolloutBasisPt > MaxRolloutBasisPoints {
		return fmt.Errorf("%w: rollout_basis_pt %d exceeds %d", ErrInvalidFlagRule, rule.RolloutBasisPt, MaxRolloutBasisPoints)
	}
	if rule.Scope == ScopeGlobal && rule.RolloutBasisPt != 0 && rule.RolloutBasisPt != MaxRolloutBasisPoints {
		return fmt.Errorf("%w: global flag %q requires rollout_basis_pt 0 or %d", ErrInvalidFlagRule, rule.Key, MaxRolloutBasisPoints)
	}
	if rule.Kind == KindRelease && (rule.ExpiresAt == nil || rule.ExpiresAt.IsZero()) {
		return fmt.Errorf("%w: release flag %q requires expires_at", ErrInvalidFlagRule, rule.Key)
	}
	for _, seg := range rule.Segments {
		if !reSegmentKey.MatchString(seg) {
			return fmt.Errorf("%w: invalid segment reference %q", ErrInvalidFlagRule, seg)
		}
	}
	return nil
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

func validateDefinition(d Definition) error {
	if !reFlagKey.MatchString(d.Key) {
		return fmt.Errorf("%w: invalid key %q", ErrInvalidFlagRule, d.Key)
	}
	if !d.Kind.Valid() {
		return fmt.Errorf("%w: key %q has invalid kind %q", ErrInvalidFlagRule, d.Key, d.Kind)
	}
	if !d.Scope.Valid() {
		return fmt.Errorf("%w: key %q has invalid scope %q", ErrInvalidFlagRule, d.Key, d.Scope)
	}
	if d.DefaultRolloutPt > MaxRolloutBasisPoints {
		return fmt.Errorf("%w: key %q rollout_basis_pt %d exceeds %d", ErrInvalidFlagRule, d.Key, d.DefaultRolloutPt, MaxRolloutBasisPoints)
	}
	if d.Scope == ScopeGlobal && d.DefaultRolloutPt != 0 && d.DefaultRolloutPt != MaxRolloutBasisPoints {
		return fmt.Errorf("%w: global flag %q must use rollout_basis_pt 0 or %d", ErrInvalidFlagRule, d.Key, MaxRolloutBasisPoints)
	}
	if d.Kind == KindRelease && d.DefaultExpiresAfter <= 0 {
		return fmt.Errorf("%w: release flag %q requires positive DefaultExpiresAfter", ErrInvalidFlagRule, d.Key)
	}
	return nil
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
