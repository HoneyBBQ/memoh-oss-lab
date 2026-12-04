package domain

import (
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

// Supported credential environments and validation bounds.
const (
	CredEnvLive            = public.EnvLive
	CredEnvTest            = public.EnvTest
	maxCredentialNameBytes = 128
	wildcardScope          = "*"
	teamKeyTokenPrefix     = "mc_tk_"
	patTokenPrefix         = "mc_pat_"
)

// TeamAPIKey is the aggregate guarding team API key issuance, rotation grace, and revocation.
type TeamAPIKey struct {
	Record public.TeamAPIKey
}

// PersonalAccessToken is the aggregate guarding user-owned PAT issuance, rotation grace, and revocation.
type PersonalAccessToken struct {
	Record public.PersonalAccessToken
}

// ValidateCredentialMetadata validates credential name, open-set environment format, and optional future expiration.
func ValidateCredentialMetadata(in public.CreateCredentialInput, now time.Time) (string, string, error) {
	name, env := strings.TrimSpace(in.Name), strings.TrimSpace(in.Environment)
	if env == "" {
		env = CredEnvLive
	}
	if name == "" || len(name) > maxCredentialNameBytes {
		return "", "", Invalid("credential name must be 1–128 bytes")
	}
	if !public.ValidEnvironment(env) {
		return "", "", Invalid("invalid credential environment")
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(now.UTC()) {
		return "", "", Invalid("expires_at must be in the future")
	}
	return name, env, nil
}

// ValidateAllowedEnvironment enforces that a credential environment matches the deployment's active environment.
func ValidateAllowedEnvironment(env, allowedEnv string) error {
	if allowedEnv != "" && env != allowedEnv {
		return Invalid("credential environment is not enabled for this deployment")
	}
	return nil
}

// MachineCredentialEnvironment extracts the verified environment segment from a structured machine token.
func MachineCredentialEnvironment(token string) string {
	prefix, ok := crypto.VerifyStructuredTokenCRC32(token)
	if !ok {
		return ""
	}
	if env, cut := strings.CutPrefix(prefix, teamKeyTokenPrefix); cut && public.ValidEnvironment(env) {
		return env
	}
	if env, cut := strings.CutPrefix(prefix, patTokenPrefix); cut && public.ValidEnvironment(env) {
		return env
	}
	return ""
}

// ValidateScopes verifies explicit non-wildcard scopes are a subset of allowed permissions.
func ValidateScopes(scopes []string, allowed []authctx.Permission) ([]string, error) {
	if len(scopes) == 0 || len(scopes) > len(allowed) {
		return nil, Invalid("explicit credential scopes are required")
	}
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if strings.Contains(scope, wildcardScope) || !slices.Contains(allowed, authctx.Permission(scope)) {
			return nil, Invalid("credential scope is not grantable")
		}
		if !slices.Contains(out, scope) {
			out = append(out, scope)
		}
	}
	return out, nil
}

// ComputeRotationGrace calculates a bounded overlap window for credential rotation.
func ComputeRotationGrace(requested *time.Duration, defaultGrace, maxGrace time.Duration, now time.Time) (time.Time, error) {
	grace := defaultGrace
	if requested != nil {
		grace = *requested
	}
	if grace < 0 || grace > maxGrace {
		return time.Time{}, Invalid("rotation grace must be between 0 and max_rotation_grace")
	}
	return now.UTC().Add(grace), nil
}

// ComputePATExpiry resolves and bounds a Personal Access Token expiration timestamp.
func ComputePATExpiry(requested *time.Time, defaultTTL, maxTTL time.Duration, now time.Time) (time.Time, error) {
	if defaultTTL <= 0 || maxTTL < defaultTTL {
		return time.Time{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "PAT expiry policy is not configured")
	}
	ts := now.UTC()
	if requested == nil {
		return ts.Add(defaultTTL), nil
	}
	if requested.After(ts.Add(maxTTL)) {
		return time.Time{}, Invalid("expires_at exceeds the maximum PAT lifetime")
	}
	return requested.UTC(), nil
}

// NewTeamAPIKey validates metadata/scopes and constructs a TeamAPIKey aggregate.
func NewTeamAPIKey(
	id uuid.UUID,
	teamID public.TeamID,
	createdBy public.UserID,
	prefix string,
	in public.CreateTeamAPIKeyInput,
	grantable []authctx.Permission,
	now time.Time,
) (*TeamAPIKey, error) {
	if id == uuid.Nil() || teamID.IsZero() || createdBy.IsZero() {
		return nil, Invalid("key id, team_id, and creator are required")
	}
	name, env, err := ValidateCredentialMetadata(in.CreateCredentialInput, now)
	if err != nil {
		return nil, err
	}
	scopes, err := ValidateScopes(in.Scopes, grantable)
	if err != nil {
		return nil, err
	}
	return &TeamAPIKey{
		Record: public.TeamAPIKey{
			ID:              id,
			TeamID:          teamID,
			Name:            name,
			KeyPrefix:       prefix,
			Scopes:          scopes,
			Environment:     env,
			CreatedByUserID: createdBy,
			ExpiresAt:       in.ExpiresAt,
			CreatedAt:       now.UTC(),
		},
	}, nil
}

// RehydrateTeamAPIKey reconstructs a TeamAPIKey aggregate from persistence.
func RehydrateTeamAPIKey(record public.TeamAPIKey) *TeamAPIKey {
	return &TeamAPIKey{Record: record}
}

// CanRotate checks that the key is active, unrevoked, not already superseded, and still valid at now.
func (k *TeamAPIKey) CanRotate(now time.Time) error {
	ts := now.UTC()
	if k.Record.RevokedAt != nil || k.Record.GraceEndsAt != nil || (k.Record.ExpiresAt != nil && !k.Record.ExpiresAt.After(ts)) {
		return apperr.New(apperr.KindPrecondition, public.CodeKeyNotRotatable, "credential cannot be rotated")
	}
	return nil
}

// Rotate sets the predecessor grace deadline and produces the successor TeamAPIKey.
func (k *TeamAPIKey) Rotate(newID uuid.UUID, newPrefix string, graceEnd, now time.Time) (*TeamAPIKey, error) {
	if err := k.CanRotate(now); err != nil {
		return nil, err
	}
	k.Record.GraceEndsAt = &graceEnd
	rotatedFrom := k.Record.ID
	return &TeamAPIKey{
		Record: public.TeamAPIKey{
			ID:              newID,
			TeamID:          k.Record.TeamID,
			Name:            k.Record.Name,
			KeyPrefix:       newPrefix,
			Scopes:          slices.Clone(k.Record.Scopes),
			Environment:     k.Record.Environment,
			CreatedByUserID: k.Record.CreatedByUserID,
			ExpiresAt:       k.Record.ExpiresAt,
			RotatedFromID:   &rotatedFrom,
			CreatedAt:       now.UTC(),
		},
	}, nil
}

// NewPersonalAccessToken validates metadata, expiry, and scopes and constructs a PAT aggregate.
func NewPersonalAccessToken(
	id uuid.UUID,
	userID public.UserID,
	prefix string,
	in public.CreatePersonalAccessTokenInput,
	grantable []authctx.Permission,
	defaultTTL, maxTTL time.Duration,
	now time.Time,
) (*PersonalAccessToken, error) {
	if id == uuid.Nil() || userID.IsZero() {
		return nil, Invalid("pat id and user_id are required")
	}
	name, env, err := ValidateCredentialMetadata(in.CreateCredentialInput, now)
	if err != nil {
		return nil, err
	}
	expiry, err := ComputePATExpiry(in.ExpiresAt, defaultTTL, maxTTL, now)
	if err != nil {
		return nil, err
	}
	scopes, err := ValidateScopes(in.Scopes, grantable)
	if err != nil {
		return nil, err
	}
	return &PersonalAccessToken{
		Record: public.PersonalAccessToken{
			ID:           id,
			UserID:       userID,
			Name:         name,
			TokenPrefix:  prefix,
			Scopes:       scopes,
			ScopedTeamID: in.ScopedTeamID,
			Environment:  env,
			ExpiresAt:    expiry,
			CreatedAt:    now.UTC(),
		},
	}, nil
}

// RehydratePersonalAccessToken reconstructs a PersonalAccessToken aggregate from persistence.
func RehydratePersonalAccessToken(record public.PersonalAccessToken) *PersonalAccessToken {
	return &PersonalAccessToken{Record: record}
}

// CanRotate checks whether the PAT is active, unrevoked, and not already rotated.
func (p *PersonalAccessToken) CanRotate(now time.Time) error {
	ts := now.UTC()
	if p.Record.RevokedAt != nil || p.Record.GraceEndsAt != nil || !p.Record.ExpiresAt.After(ts) {
		return apperr.New(apperr.KindPrecondition, public.CodeKeyNotRotatable, "credential cannot be rotated")
	}
	return nil
}

// Rotate sets the predecessor grace deadline and constructs the successor PersonalAccessToken.
func (p *PersonalAccessToken) Rotate(newID uuid.UUID, newPrefix string, graceEnd, now time.Time) (*PersonalAccessToken, error) {
	if err := p.CanRotate(now); err != nil {
		return nil, err
	}
	p.Record.GraceEndsAt = &graceEnd
	rotatedFrom := p.Record.ID
	return &PersonalAccessToken{
		Record: public.PersonalAccessToken{
			ID:            newID,
			UserID:        p.Record.UserID,
			Name:          p.Record.Name,
			TokenPrefix:   newPrefix,
			Scopes:        slices.Clone(p.Record.Scopes),
			ScopedTeamID:  p.Record.ScopedTeamID,
			Environment:   p.Record.Environment,
			ExpiresAt:     p.Record.ExpiresAt,
			RotatedFromID: &rotatedFrom,
			CreatedAt:     now.UTC(),
		},
	}, nil
}
