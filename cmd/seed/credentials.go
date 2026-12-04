package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/big"
	"strings"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const (
	base62Chars             = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	structuredRandLen       = 32
	crc32Base62Len          = 6
	displayPreviewLen       = 6
	seedDerivationNamespace = "memoh-oss-dev-seed-v1:"
)

type devStructuredSecret struct {
	plaintext     string
	displayPrefix string
	sha256Digest  [sha256.Size]byte
}

type devSessionSecret struct {
	plaintext    string
	sha256Digest [sha256.Size]byte
}

func deterministicUUIDv7(group uint16, seq uint32) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("01900000-0000-7%03x-8000-%012x", group&0x0FFF, seq))
}

func deriveDevSessionSecret(label string) devSessionSecret {
	tok := deriveDeterministicBase62(seedDerivationNamespace+"session:"+label, iampub.SessionTokenLength)
	return devSessionSecret{
		plaintext:    tok,
		sha256Digest: crypto.SHA256Sum(tok),
	}
}

func deriveDevStructuredSecret(prefix, label string) devStructuredSecret {
	randomPart := deriveDeterministicBase62(seedDerivationNamespace+"structured:"+prefix+":"+label, structuredRandLen)
	crc := crc32.ChecksumIEEE([]byte(prefix + "_" + randomPart))
	plaintext := prefix + "_" + randomPart + formatBase62CRC32(crc)
	displayPrefix := prefix + "_" + randomPart[:displayPreviewLen]
	return devStructuredSecret{
		plaintext:     plaintext,
		displayPrefix: displayPrefix,
		sha256Digest:  crypto.SHA256Sum(plaintext),
	}
}

func deriveDeterministicBase62(seed string, length int) string {
	out := make([]byte, 0, length)
	var counter uint32
	for len(out) < length {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], counter)
		counter++
		h := sha256.New()
		_, _ = h.Write([]byte(seed))
		_, _ = h.Write(buf[:])
		for _, b := range h.Sum(nil) {
			if len(out) == length {
				break
			}
			out = append(out, base62Chars[int(b)%len(base62Chars)])
		}
	}
	return string(out)
}

func formatBase62CRC32(crc uint32) string {
	s := big.NewInt(int64(crc)).Text(len(base62Chars))
	if len(s) >= crc32Base62Len {
		return s[len(s)-crc32Base62Len:]
	}
	return strings.Repeat("0", crc32Base62Len-len(s)) + s
}

func resolveCredentialEnv(raw string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	return iampub.EnvLive
}
