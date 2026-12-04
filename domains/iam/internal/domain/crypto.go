package domain

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"slices"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	// MinTOTPEncryptionKeyBytes is the minimum secret length accepted for TOTP secret encryption.
	MinTOTPEncryptionKeyBytes = 32
	// TOTPPeriodSeconds is the RFC 6238 TOTP time-step duration.
	TOTPPeriodSeconds = 30
	// TOTPCodeDigits is the expected length of a 6-digit TOTP code.
	TOTPCodeDigits = 6
	// DefaultRecoveryCodeCount is the number of single-use recovery codes minted per set.
	DefaultRecoveryCodeCount = 10

	totpHKDFInfo             = "memoh.iam.totp.v1"
	totpAES256KeyBytes       = 32
	recoveryCodeAlphabet     = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	recoveryCodeEntropyBytes = 10
	recoveryCodeLen          = 16
	recoveryCodeGroupLen     = 4
)

var recoveryEncoding = base32.NewEncoding(recoveryCodeAlphabet).WithPadding(base32.NoPadding)

// RecoveryCodePair holds a display-formatted recovery code and its canonical normalized form.
type RecoveryCodePair struct {
	Formatted  string
	Normalized string
}

// GenerateTOTPSecret creates a fresh RFC 6238 TOTP secret and otpauth URI.
func GenerateTOTPSecret(issuer, accountName string) (string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Period:      TOTPPeriodSeconds,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate TOTP secret")
	}
	return key.Secret(), key.URL(), nil
}

// EncryptTOTPSecret encrypts a TOTP secret using HKDF-SHA-384 derived AES-256-GCM with a random nonce,
// binding the ciphertext to userID as AAD.
func EncryptTOTPSecret(keyMaterial string, userID public.UserID, plaintextSecret string) ([]byte, error) {
	gcm, err := newTOTPHKDFGCM(keyMaterial)
	if err != nil {
		return nil, err
	}
	id := userID.UUID()
	// #nosec G407 -- cipher.NewGCMWithRandomNonce generates a fresh random nonce internally when nonce is nil.
	return gcm.Seal(nil, nil, []byte(plaintextSecret), id[:]), nil
}

// DecryptTOTPSecret decrypts a TOTP secret encrypted with EncryptTOTPSecret, falling back to legacy
// SHA-256 key derivation for seamless rotation of pre-HKDF rows.
func DecryptTOTPSecret(keyMaterial string, userID public.UserID, ciphertext []byte) (string, error) {
	gcm, err := newTOTPHKDFGCM(keyMaterial)
	if err != nil {
		return "", err
	}
	if len(ciphertext) < gcm.NonceSize()+gcm.Overhead() {
		return "", apperr.New(apperr.KindInternal, public.CodeStoreFailed, "invalid encrypted TOTP secret")
	}
	id := userID.UUID()
	if pt, openErr := gcm.Open(nil, nil, ciphertext, id[:]); openErr == nil {
		return string(pt), nil
	}
	// Fallback to legacy SHA-256 key + explicit nonce prefix for existing database rows.
	legacy, legacyErr := newLegacyTOTPGCM(keyMaterial)
	if legacyErr != nil {
		return "", apperr.New(apperr.KindInternal, public.CodeStoreFailed, "failed to decrypt TOTP secret")
	}
	n := legacy.NonceSize()
	if len(ciphertext) < n+legacy.Overhead() {
		return "", apperr.New(apperr.KindInternal, public.CodeStoreFailed, "invalid encrypted TOTP secret")
	}
	pt, openErr := legacy.Open(nil, ciphertext[:n], ciphertext[n:], id[:])
	if openErr != nil {
		return "", apperr.Wrap(openErr, apperr.KindInternal, public.CodeStoreFailed, "failed to decrypt TOTP secret")
	}
	return string(pt), nil
}

func newTOTPHKDFGCM(keyMaterial string) (cipher.AEAD, error) {
	if len(keyMaterial) < MinTOTPEncryptionKeyBytes {
		return nil, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "TOTP encryption key is not configured")
	}
	derived, err := hkdf.Key(sha512.New384, []byte(keyMaterial), nil, totpHKDFInfo, totpAES256KeyBytes)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to derive TOTP encryption key")
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to initialize TOTP cipher")
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func newLegacyTOTPGCM(keyMaterial string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte(keyMaterial))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// MatchTOTPStep validates code against secret at now (+/- 1 step window) and returns the matched step counter.
func MatchTOTPStep(secret, code string, now time.Time) (int64, bool) {
	if len(code) != TOTPCodeDigits {
		return 0, false
	}
	opts := totp.ValidateOpts{Period: TOTPPeriodSeconds, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	step := now.Unix() / TOTPPeriodSeconds
	for _, candidate := range [...]int64{step, step + 1, step - 1} {
		if ok, _ := totp.ValidateCustom(code, secret, time.Unix(candidate*TOTPPeriodSeconds, 0), opts); ok {
			return candidate, true
		}
	}
	return 0, false
}

// GenerateRecoveryCodes generates count distinct single-use recovery codes.
func GenerateRecoveryCodes(count int) ([]RecoveryCodePair, error) {
	if count <= 0 {
		count = DefaultRecoveryCodeCount
	}
	out := make([]RecoveryCodePair, 0, count)
	seen := make(map[string]bool, count)
	for len(out) < count {
		var entropy [recoveryCodeEntropyBytes]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to generate recovery code")
		}
		code := recoveryEncoding.EncodeToString(entropy[:])
		if seen[code] {
			continue
		}
		seen[code] = true
		formatted := code[:recoveryCodeGroupLen] + "-" +
			code[recoveryCodeGroupLen:2*recoveryCodeGroupLen] + "-" +
			code[2*recoveryCodeGroupLen:3*recoveryCodeGroupLen] + "-" +
			code[3*recoveryCodeGroupLen:]
		out = append(out, RecoveryCodePair{Formatted: formatted, Normalized: code})
	}
	return out, nil
}

// NormalizeRecoveryCode strips hyphens/spaces and uppercases a customer-entered recovery code.
func NormalizeRecoveryCode(raw string) (string, bool) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(raw, "-", ""), " ", ""))
	if len(normalized) != recoveryCodeLen {
		return "", false
	}
	return normalized, true
}

// RecoveryCodeHMAC binds a normalized recovery code to its owning user via HMAC-SHA256.
func RecoveryCodeHMAC(pepper []byte, user public.UserID, normalizedCode string) []byte {
	return crypto.HMACSHA256(pepper, user.UUID().String()+"\x00"+normalizedCode)
}

// IntersectPermissions returns the ordered subset of perms present in scopes, deduplicated.
func IntersectPermissions(perms []authctx.Permission, scopes []string) []authctx.Permission {
	var out []authctx.Permission
	for _, perm := range perms {
		if slices.Contains(scopes, string(perm)) && !slices.Contains(out, perm) {
			out = append(out, perm)
		}
	}
	return out
}

// CredentialLive reports whether a credential has not been revoked and has not passed expiry or rotation grace.
func CredentialLive(now time.Time, expires, grace, revoked *time.Time) bool {
	return revoked == nil && (expires == nil || expires.After(now)) && (grace == nil || grace.After(now))
}
