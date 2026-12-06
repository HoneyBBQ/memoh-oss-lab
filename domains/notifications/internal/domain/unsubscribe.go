package domain

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	defaultUnsubscribeTokenTTL = 90 * 24 * time.Hour
	unsubscribeTokenDomain     = "unsubscribe:v1:" //nolint:gosec // HMAC domain separation label, not a credential.
)

// UnsubscribeClaims represents the verified payload embedded inside an RFC 8058 one-click unsubscribe token.
type UnsubscribeClaims struct {
	UserID      string          `json:"u,omitzero"`
	ScopeTeamID *uuid.UUID      `json:"t,omitzero"`
	Category    public.Category `json:"c"`
	Email       string          `json:"e"`
	ExpiresUnix int64           `json:"exp"`
}

// MintUnsubscribeToken creates an unauthenticated RFC 8058 HMAC-SHA256 one-click unsubscribe token.
func MintUnsubscribeToken(
	secret []byte,
	categories *notifspi.CategoryRegistry,
	ttl time.Duration,
	now time.Time,
	userID, scopeTeamID *uuid.UUID,
	category public.Category,
	rawEmail string,
) (string, error) {
	if len(secret) == 0 {
		return "", apperr.New(apperr.KindInternal, public.CodePreconditionFailed, "unsubscribe signing secret is required")
	}
	normEmail := NormalizeEmail(rawEmail)
	if normEmail == "" {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "recipient email is required for unsubscribe token")
	}
	if categories == nil {
		categories = MustDefaultCategoryRegistry()
	}
	spec, ok := categories.Lookup(category)
	if !ok || spec.Mandatory {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeMandatoryCategory, "mandatory or unknown notification category cannot mint unsubscribe token")
	}

	var uidStr string
	if userID != nil && *userID != uuid.Nil() {
		uidStr = userID.String()
	}
	if ttl <= 0 {
		ttl = defaultUnsubscribeTokenTTL
	}
	claims := UnsubscribeClaims{
		UserID:      uidStr,
		ScopeTeamID: NormalizeOptionalUUID(scopeTeamID),
		Category:    spec.Category,
		Email:       normEmail,
		ExpiresUnix: now.UTC().Add(ttl).Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", apperr.Wrap(err, apperr.KindInternal, public.CodeInvalidInput, "failed to encode unsubscribe token")
	}

	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := crypto.HMACSHA256(secret, unsubscribeTokenDomain+payloadB64)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return payloadB64 + "." + sigB64, nil
}

// VerifyUnsubscribeToken verifies HMAC signature, expiration, email shape, and category opt-out eligibility.
func VerifyUnsubscribeToken(
	secret []byte,
	categories *notifspi.CategoryRegistry,
	now time.Time,
	rawToken string,
) (UnsubscribeClaims, error) {
	if len(secret) == 0 {
		return UnsubscribeClaims{}, apperr.New(apperr.KindInternal, public.CodePreconditionFailed, "unsubscribe signing secret is required")
	}
	trimmed := strings.TrimSpace(rawToken)
	payloadB64, sigB64, ok := strings.Cut(trimmed, ".")
	if !ok || payloadB64 == "" || sigB64 == "" {
		return UnsubscribeClaims{}, apperr.New(apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "invalid unsubscribe token")
	}
	wantSig := crypto.HMACSHA256(secret, unsubscribeTokenDomain+payloadB64)
	wantSigB64 := base64.RawURLEncoding.EncodeToString(wantSig)
	if !crypto.ConstantTimeEqual([]byte(sigB64), []byte(wantSigB64)) {
		return UnsubscribeClaims{}, apperr.New(apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "invalid unsubscribe token signature")
	}
	return decodeAndValidateUnsubscribePayload(payloadB64, categories, now)
}

func decodeAndValidateUnsubscribePayload(
	payloadB64 string,
	categories *notifspi.CategoryRegistry,
	now time.Time,
) (UnsubscribeClaims, error) {
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return UnsubscribeClaims{}, apperr.Wrap(err, apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "invalid unsubscribe token payload")
	}
	var claims UnsubscribeClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return UnsubscribeClaims{}, apperr.Wrap(err, apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "malformed unsubscribe token claims")
	}
	if claims.ExpiresUnix <= now.UTC().Unix() {
		return UnsubscribeClaims{}, apperr.Wrap(errors.New("token expired"), apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "unsubscribe token has expired")
	}
	if categories == nil {
		categories = MustDefaultCategoryRegistry()
	}
	claims.Email = NormalizeEmail(claims.Email)
	spec, validCat := categories.Lookup(claims.Category)
	if claims.Email == "" || !validCat || spec.Mandatory {
		return UnsubscribeClaims{}, apperr.New(apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "invalid unsubscribe token target")
	}
	claims.Category = spec.Category
	if claims.UserID != "" {
		uid, parseErr := uuid.Parse(claims.UserID)
		if parseErr != nil || uid == uuid.Nil() {
			return UnsubscribeClaims{}, apperr.New(apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "invalid unsubscribe token user")
		}
	}
	return claims, nil
}
