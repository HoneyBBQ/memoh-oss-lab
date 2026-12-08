// Package flags provides a zero-external-service, in-memory feature flag and A/B rollout evaluator.
package flags

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

const (
	// MaxRolloutBasisPoints represents a 100% feature flag rollout in basis points.
	MaxRolloutBasisPoints uint16 = 10_000

	eventFeatureFlagEvaluation = "feature_flag.evaluation"
	fieldFlagKey               = "key"
	fieldRolloutBasisPt        = "rollout_basis_pt"
)

const (
	// KindKillSwitch is a permanent operational safety switch (enabled=true activates the kill switch).
	KindKillSwitch Kind = "KILL_SWITCH"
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

// ValidationError wraps a sentinel flags validation error with structured field-level violations.
type ValidationError struct {
	// Sentinel is the underlying sentinel error (ErrUnknownFlagKey, ErrInvalidFlagRule, or ErrInvalidSegment).
	Sentinel error
	// Message is the safe human-readable validation summary.
	Message string
	// Violations lists the structured field-level validation failures.
	Violations []apperr.FieldViolation
}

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

// ClientEvaluator exposes client-visible flag snapshots for frontend bootstrap/config queries.
type ClientEvaluator interface {
	// EvaluateClientFlags returns evaluated boolean results for client-visible non-expired flags.
	EvaluateClientFlags(ctx context.Context) map[string]bool
}

// NewRegistry creates an empty flag Definition registry.
func NewRegistry() *Registry {
	return &Registry{defs: make(map[string]Definition)}
}

// ValidateSegment validates segment key and membership fields.
func ValidateSegment(seg Segment) (Segment, error) {
	if !reSegmentKey.MatchString(seg.Key) {
		return Segment{}, newValidationError(
			ErrInvalidSegment,
			fmt.Sprintf("invalid segment_key %q", seg.Key),
			apperr.FieldViolation{
				Field:       "segment_key",
				Code:        apperr.ViolationInvalidFormat,
				Description: "must start with a lowercase letter and use 2 to 64 lowercase letters, digits, dots, underscores, or hyphens",
			},
		)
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
	case KindKillSwitch, KindRelease:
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

// Error implements the standard error interface.
func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Sentinel == nil {
		return e.Message
	}
	return e.Sentinel.Error() + ": " + e.Message
}

// Unwrap returns the underlying sentinel error for errors.Is checks.
func (e *ValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Sentinel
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
			return newValidationError(
				ErrInvalidFlagRule,
				fmt.Sprintf("duplicate flag definition %q", d.Key),
				apperr.FieldViolation{
					Field:       fieldFlagKey,
					Code:        apperr.ViolationDuplicate,
					Description: "flag definition key is already registered",
				},
			)
		}
		r.defs[d.Key] = d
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
func (r *Registry) SetDefault(key string, enabled bool) error {
	if r == nil {
		return errors.New("flags: registry is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	def, ok := r.defs[key]
	if !ok {
		return newValidationError(
			ErrUnknownFlagKey,
			fmt.Sprintf("%q", key),
			apperr.FieldViolation{
				Field:       fieldFlagKey,
				Code:        apperr.ViolationInvalidReference,
				Description: "feature flag key is not registered",
			},
		)
	}
	def.DefaultEnabled = enabled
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
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Definition) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// ValidateRule verifies rule against the registered Definition (rejecting unregistered keys) and DB invariants.
func (r *Registry) ValidateRule(rule Rule) (Rule, error) {
	if !reFlagKey.MatchString(rule.Key) {
		return Rule{}, newValidationError(
			ErrInvalidFlagRule,
			fmt.Sprintf("invalid key %q", rule.Key),
			apperr.FieldViolation{
				Field:       fieldFlagKey,
				Code:        apperr.ViolationInvalidFormat,
				Description: "must start with a lowercase letter and use 3 to 128 lowercase letters, digits, underscores, or dots",
			},
		)
	}
	if r == nil {
		return Rule{}, newValidationError(
			ErrUnknownFlagKey,
			fmt.Sprintf("registry required to validate %q", rule.Key),
			apperr.FieldViolation{
				Field:       fieldFlagKey,
				Code:        apperr.ViolationInvalidReference,
				Description: "feature flag registry is required to validate key",
			},
		)
	}
	def, ok := r.Lookup(rule.Key)
	if !ok {
		return Rule{}, newValidationError(
			ErrUnknownFlagKey,
			fmt.Sprintf("%q", rule.Key),
			apperr.FieldViolation{
				Field:       fieldFlagKey,
				Code:        apperr.ViolationInvalidReference,
				Description: "feature flag key is not registered",
			},
		)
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

func newValidationError(sentinel error, msg string, violations ...apperr.FieldViolation) *ValidationError {
	return &ValidationError{
		Sentinel:   sentinel,
		Message:    msg,
		Violations: violations,
	}
}

func validateDefinition(d Definition) error {
	var violations []apperr.FieldViolation
	if !reFlagKey.MatchString(d.Key) {
		violations = append(violations, apperr.FieldViolation{
			Field:       fieldFlagKey,
			Code:        apperr.ViolationInvalidFormat,
			Description: "must be a valid feature flag key",
		})
	}
	if !d.Kind.Valid() {
		violations = append(violations, apperr.FieldViolation{
			Field:       "kind",
			Code:        apperr.ViolationInvalidEnum,
			Description: "must be KILL_SWITCH or RELEASE",
		})
	}
	if !d.Scope.Valid() {
		violations = append(violations, apperr.FieldViolation{
			Field:       "scope",
			Code:        apperr.ViolationInvalidEnum,
			Description: "must be GLOBAL, TEAM, or USER",
		})
	}
	if d.DefaultRolloutPt > MaxRolloutBasisPoints {
		violations = append(violations, apperr.FieldViolation{
			Field:       fieldRolloutBasisPt,
			Code:        apperr.ViolationMaxValue,
			Description: "exceeds maximum rollout basis points",
			Params:      map[string]string{"max": strconv.Itoa(int(MaxRolloutBasisPoints))},
		})
	}
	if d.Scope == ScopeGlobal && d.DefaultRolloutPt != 0 && d.DefaultRolloutPt != MaxRolloutBasisPoints {
		violations = append(violations, apperr.FieldViolation{
			Field:       fieldRolloutBasisPt,
			Code:        apperr.ViolationNotAllowed,
			Description: "global flag rollout_basis_pt must be 0 or 10000",
			Params:      map[string]string{"allowed": "0,10000"},
		})
	}
	if d.Kind == KindRelease && d.DefaultExpiresAfter <= 0 {
		violations = append(violations, apperr.FieldViolation{
			Field:       "default_expires_after",
			Code:        apperr.ViolationRequired,
			Description: "release flag requires positive DefaultExpiresAfter",
		})
	}
	if len(violations) > 0 {
		return newValidationError(ErrInvalidFlagRule, violations[0].Description, violations...)
	}
	return nil
}

func normalizeRuleDefaults(rule *Rule, def Definition) error {
	var violations []apperr.FieldViolation
	if rule.Kind == "" {
		rule.Kind = def.Kind
	} else if rule.Kind != def.Kind {
		violations = append(violations, apperr.FieldViolation{
			Field:       "kind",
			Code:        apperr.ViolationMismatch,
			Description: "kind does not match registered flag definition",
			Params:      map[string]string{"expected": string(def.Kind)},
		})
	}
	if rule.Scope == "" {
		rule.Scope = def.Scope
	} else if rule.Scope != def.Scope {
		violations = append(violations, apperr.FieldViolation{
			Field:       "scope",
			Code:        apperr.ViolationMismatch,
			Description: "scope does not match registered flag definition",
			Params:      map[string]string{"expected": string(def.Scope)},
		})
	}
	if len(violations) > 0 {
		return newValidationError(ErrInvalidFlagRule, violations[0].Description, violations...)
	}
	return nil
}

func validateNormalizedRule(rule Rule) error {
	var violations []apperr.FieldViolation
	if rule.RolloutBasisPt > MaxRolloutBasisPoints {
		violations = append(violations, apperr.FieldViolation{
			Field:       fieldRolloutBasisPt,
			Code:        apperr.ViolationMaxValue,
			Description: "exceeds maximum rollout basis points",
			Params:      map[string]string{"max": strconv.Itoa(int(MaxRolloutBasisPoints))},
		})
	}
	if rule.Scope == ScopeGlobal && rule.RolloutBasisPt != 0 && rule.RolloutBasisPt != MaxRolloutBasisPoints {
		violations = append(violations, apperr.FieldViolation{
			Field:       fieldRolloutBasisPt,
			Code:        apperr.ViolationNotAllowed,
			Description: "global flag rollout_basis_pt must be 0 or 10000",
			Params:      map[string]string{"allowed": "0,10000"},
		})
	}
	if rule.Kind == KindRelease && (rule.ExpiresAt == nil || rule.ExpiresAt.IsZero()) {
		violations = append(violations, apperr.FieldViolation{
			Field:       "expires_at",
			Code:        apperr.ViolationRequired,
			Description: "release flag requires expires_at",
		})
	}
	for i, seg := range rule.Segments {
		if !reSegmentKey.MatchString(seg) {
			violations = append(violations, apperr.FieldViolation{
				Field:       "segments[" + strconv.Itoa(i) + "]",
				Code:        apperr.ViolationInvalidFormat,
				Description: "invalid segment reference key",
			})
		}
	}
	if len(violations) > 0 {
		return newValidationError(ErrInvalidFlagRule, violations[0].Description, violations...)
	}
	return nil
}
