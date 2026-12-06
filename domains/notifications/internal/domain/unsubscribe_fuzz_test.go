package domain_test

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	fuzzUnsubscribeDomainV1 = "unsubscribe:v1:"
	fuzzUnsubscribeDomainV2 = "unsubscribe:v2:"
)

func FuzzVerifyUnsubscribeToken(f *testing.F) {
	secret := []byte("fuzz-test-unsubscribe-hmac-secret-32b")
	wrongSecret := []byte("wrong-unsubscribe-hmac-secret-32bytes")
	unusedSecret := []byte("unused-never-signed-secret-32-bytes!!")
	catReg := domain.MustDefaultCategoryRegistry()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	uid := uuid.MustParse("0193a2b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b")
	teamID := uuid.MustParse("0193a2b4-c5d6-7e8f-9a0b-abcdef012345")

	type mintedCase struct {
		userID   *uuid.UUID
		teamID   *uuid.UUID
		category public.Category
		email    string
		ttl      time.Duration
	}
	mintCases := []mintedCase{
		{userID: &uid, teamID: &teamID, category: public.CategoryOperational, email: "Alice@Example.COM", ttl: 24 * time.Hour},
		{userID: &uid, teamID: nil, category: public.CategoryTeam, email: "bob@example.com", ttl: 24 * time.Hour},
		{userID: nil, teamID: nil, category: public.CategoryAccount, email: "guest@example.com", ttl: 24 * time.Hour},
		{userID: &uid, teamID: &teamID, category: public.CategorySystem, email: "ops+alerts@example.com", ttl: time.Hour},
	}

	validTokens := make(map[string]domain.UnsubscribeClaims, len(mintCases))
	validList := make([]string, 0, len(mintCases))
	for _, mc := range mintCases {
		tok, err := domain.MintUnsubscribeToken(secret, catReg, mc.ttl, now, mc.userID, mc.teamID, mc.category, mc.email)
		if err != nil {
			f.Fatalf("MintUnsubscribeToken(%s) failed: %v", mc.email, err)
		}
		claims, err := domain.VerifyUnsubscribeToken(secret, catReg, now.Add(time.Minute), tok)
		if err != nil {
			f.Fatalf("VerifyUnsubscribeToken(valid seed %s) failed: %v", mc.email, err)
		}
		validTokens[tok] = claims
		validList = append(validList, tok)
	}

	tok0, tok1 := validList[0], validList[1]
	p0, s0, _ := strings.Cut(tok0, ".")
	p1, s1, _ := strings.Cut(tok1, ".")

	wrongSecretTok, err := domain.MintUnsubscribeToken(wrongSecret, catReg, 24*time.Hour, now, &uid, &teamID, public.CategoryOperational, "alice@example.com")
	if err != nil {
		f.Fatalf("mint wrong-secret seed: %v", err)
	}
	expiredTok, err := domain.MintUnsubscribeToken(secret, catReg, time.Hour, now.Add(-2*time.Hour), &uid, &teamID, public.CategoryOperational, "alice@example.com")
	if err != nil {
		f.Fatalf("mint expired seed: %v", err)
	}

	signRaw := func(domainSep string, payload []byte) string {
		pB64 := base64.RawURLEncoding.EncodeToString(payload)
		sig := crypto.HMACSHA256(secret, domainSep+pB64)
		return pB64 + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	signClaims := func(domainSep string, c domain.UnsubscribeClaims) string {
		raw, mErr := json.Marshal(c)
		if mErr != nil {
			f.Fatalf("marshal crafted claims: %v", mErr)
		}
		return signRaw(domainSep, raw)
	}

	futureExp := now.Add(24 * time.Hour).Unix()
	seeds := []string{
		tok0,
		tok1,
		validList[2],
		validList[3],
		"  " + tok0 + "\n",
		// Truncated and missing-part variants.
		"",
		".",
		"..",
		p0,
		p0 + ".",
		"." + s0,
		tok0[:len(tok0)-1],
		p0 + "." + s0[:len(s0)/2],
		// Signature tampering: first char, middle char, final padding-bit char, and embedded CRLF.
		p0 + "." + flipBase64URLChar(s0, 0),
		p0 + "." + flipBase64URLChar(s0, len(s0)/2),
		p0 + "." + flipBase64URLChar(s0, len(s0)-1),
		p0 + "." + s0[:10] + "\n" + s0[10:],
		p0 + "." + s0[:10] + "\r\n" + s0[10:],
		// Payload tampering and cross-token swap.
		flipBase64URLChar(p0, 0) + "." + s0,
		p0 + "." + s1,
		p1 + "." + s0,
		tok0 + ".extra",
		p0 + ".." + s0,
		// Wrong secret, wrong domain version, and expired token.
		wrongSecretTok,
		expiredTok,
		p0 + "." + base64.RawURLEncoding.EncodeToString(crypto.HMACSHA256(secret, fuzzUnsubscribeDomainV2+p0)),
		// Valid HMAC over forbidden or malformed claims (must fail claim validation).
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{Category: public.CategorySecurity, Email: "alice@example.com", ExpiresUnix: futureExp}),
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{Category: public.CategoryServiceMandatory, Email: "alice@example.com", ExpiresUnix: futureExp}),
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{Category: "UNKNOWN_CATEGORY", Email: "alice@example.com", ExpiresUnix: futureExp}),
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{UserID: "not-a-uuid", Category: public.CategoryTeam, Email: "alice@example.com", ExpiresUnix: futureExp}),
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{UserID: uuid.Nil().String(), Category: public.CategoryTeam, Email: "alice@example.com", ExpiresUnix: futureExp}),
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{Category: public.CategoryTeam, Email: "", ExpiresUnix: futureExp}),
		signClaims(fuzzUnsubscribeDomainV1, domain.UnsubscribeClaims{Category: public.CategoryTeam, Email: "alice\r\n@example.com", ExpiresUnix: futureExp}),
		signRaw(fuzzUnsubscribeDomainV1, []byte("{not-valid-json")),
		// Corrupted base64url encodings and oversized noise.
		tok0 + "=",
		p0 + "." + "++++/" + s0[5:],
		"a.b",
		"\x00.\x00",
		strings.Repeat("A", 4096) + "." + strings.Repeat("B", 4096),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	verifyAt := now.Add(time.Minute)
	f.Fuzz(func(t *testing.T, rawToken string) {
		claims, verifyErr := domain.VerifyUnsubscribeToken(secret, catReg, verifyAt, rawToken)
		trimmed := strings.TrimSpace(rawToken)
		if want, isKnownValid := validTokens[trimmed]; isKnownValid {
			if verifyErr != nil {
				t.Fatalf("known valid token rejected: err=%v", verifyErr)
			}
			if claims.UserID != want.UserID ||
				claims.Category != want.Category ||
				claims.Email != want.Email ||
				claims.ExpiresUnix != want.ExpiresUnix ||
				!equalOptionalUUID(claims.ScopeTeamID, want.ScopeTeamID) {
				t.Fatalf("valid token claims mismatch: got=%+v want=%+v", claims, want)
			}
		} else {
			if verifyErr == nil {
				t.Fatalf("forged, tampered, or non-canonical token unexpectedly accepted: raw=%q claims=%+v", rawToken, claims)
			}
			ae, ok := errors.AsType[*apperr.Error](verifyErr)
			if !ok || ae.Kind != apperr.KindUnauthenticated || ae.Code != public.CodeInvalidUnsubscribeToken {
				t.Fatalf("rejected token returned unexpected error: %v", verifyErr)
			}
		}

		// A distinct never-used secret must reject every possible input unconditionally.
		if forgedClaims, altErr := domain.VerifyUnsubscribeToken(unusedSecret, catReg, verifyAt, rawToken); altErr == nil {
			t.Fatalf("unused secret unexpectedly accepted token %q as %+v", rawToken, forgedClaims)
		}
	})
}

func flipBase64URLChar(s string, idx int) string {
	if s == "" || idx < 0 || idx >= len(s) {
		return "A"
	}
	b := []byte(s)
	// Flip by +1 in the base64url alphabet (changes the lowest bit, exercising trailing padding-bit strictness on the final char).
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	pos := strings.IndexByte(alphabet, b[idx])
	if pos < 0 {
		b[idx] = 'A'
	} else {
		b[idx] = alphabet[(pos+1)%len(alphabet)]
	}
	return string(b)
}

func equalOptionalUUID(a, b *uuid.UUID) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
