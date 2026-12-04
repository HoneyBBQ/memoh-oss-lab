package domain_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

func TestTOTPCryptoHKDFAndLegacyFallback(t *testing.T) {
	t.Parallel()

	key := "0123456789abcdef0123456789abcdef-secret"
	userID := public.NewUserID()
	secret, otpauthURI, err := domain.GenerateTOTPSecret("Memoh", "alice@example.com")
	if err != nil || secret == "" || otpauthURI == "" {
		t.Fatalf("GenerateTOTPSecret failed: secret=%q uri=%q err=%v", secret, otpauthURI, err)
	}

	ciphertext, err := domain.EncryptTOTPSecret(key, userID, secret)
	if err != nil {
		t.Fatalf("EncryptTOTPSecret failed: %v", err)
	}
	decrypted, err := domain.DecryptTOTPSecret(key, userID, ciphertext)
	if err != nil {
		t.Fatalf("DecryptTOTPSecret failed: %v", err)
	}
	if secret != decrypted {
		t.Fatalf("decrypted TOTP secret mismatch: got %q want %q", decrypted, secret)
	}

	// Wrong user AAD must fail decryption.
	if _, decErr := domain.DecryptTOTPSecret(key, public.NewUserID(), ciphertext); decErr == nil {
		t.Fatal("expected wrong user AAD to fail decryption")
	}

	// Verify legacy SHA-256 AES-GCM ciphertext still decrypts cleanly during rolling upgrades.
	legacySum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(legacySum[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, randErr := rand.Read(nonce); randErr != nil {
		t.Fatal(randErr)
	}
	idBytes := userID.UUID()
	legacyCT := gcm.Seal(nonce, nonce, []byte(secret), idBytes[:])
	legacyOut, err := domain.DecryptTOTPSecret(key, userID, legacyCT)
	if err != nil || legacyOut != secret {
		t.Fatalf("legacy decrypt failed: err=%v got=%q want=%q", err, legacyOut, secret)
	}

	// TOTP step generation and matching + recovery code HMAC.
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatalf("totp.GenerateCode failed: %v", err)
	}
	step := now.Unix() / domain.TOTPPeriodSeconds
	matchedStep, ok := domain.MatchTOTPStep(secret, code, now)
	if !ok || matchedStep != step {
		t.Fatalf("MatchTOTPStep = (%d, %v), want (%d, true)", matchedStep, ok, step)
	}

	codes, err := domain.GenerateRecoveryCodes(4)
	if err != nil || len(codes) != 4 {
		t.Fatalf("GenerateRecoveryCodes failed: len=%d err=%v", len(codes), err)
	}
	norm, valid := domain.NormalizeRecoveryCode(codes[0].Formatted)
	if !valid || norm != codes[0].Normalized {
		t.Fatalf("NormalizeRecoveryCode failed: norm=%q valid=%v", norm, valid)
	}
	h1 := domain.RecoveryCodeHMAC([]byte("pepper"), userID, norm)
	h2 := domain.RecoveryCodeHMAC([]byte("pepper"), userID, norm)
	if !bytes.Equal(h1, h2) {
		t.Fatal("expected deterministic recovery code HMAC")
	}

	// IntersectPermissions preserves order and deduplicates.
	got := domain.IntersectPermissions(
		[]authctx.Permission{public.PermTeamRead, public.PermTeamWrite, public.PermTeamRead},
		[]string{string(public.PermTeamWrite), string(public.PermMemberRead)},
	)
	if len(got) != 1 || got[0] != public.PermTeamWrite {
		t.Fatalf("IntersectPermissions = %v, want [%s]", got, public.PermTeamWrite)
	}
}
