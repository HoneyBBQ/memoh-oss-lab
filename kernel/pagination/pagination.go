// Package pagination provides domain-neutral limit clamping, LIKE escaping,
// half-open time-range validation, and opaque base64url keyset cursor helpers.
package pagination

import (
	"encoding/base64"
	"encoding/json/v2"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

const (
	// DefaultLimit is the standard default page size for paginated list queries.
	DefaultLimit int32 = 50
	// MaxLimit is the standard upper bound for paginated list queries.
	MaxLimit int32 = 200

	// CodeInvalidLimit is the canonical apperr code returned when a requested page limit is negative.
	CodeInvalidLimit = "pagination.invalid_limit"
	// CodeInvalidPageToken is the canonical apperr code returned for malformed or mismatched page tokens.
	CodeInvalidPageToken = "pagination.invalid_page_token"
	// CodeInvalidTimeRange is the canonical apperr code returned when a half-open [from, to) time window is invalid.
	CodeInvalidTimeRange = "pagination.invalid_time_range"

	cursorVersion        = 1
	cursorKindTimeUUID   = "tu"
	cursorKindTimeKey    = "tk"
	cursorKindSortCursor = "sc"
)

var likeEscaper = strings.NewReplacer(
	`\`, `\\`,
	`%`, `\%`,
	`_`, `\_`,
)

type (
	timeUUIDCursor struct {
		V  int    `json:"v"`
		K  string `json:"k"`
		TS string `json:"t"`
		ID string `json:"i"`
	}

	timeKeyCursor struct {
		V   int    `json:"v"`
		K   string `json:"k"`
		TS  string `json:"t"`
		Key string `json:"s"`
	}

	sortCursor struct {
		V           int    `json:"v"`
		K           string `json:"k"`
		SortBy      string `json:"b"`
		PrimaryTS   string `json:"p,omitzero"`
		SecondaryTS string `json:"s"`
		ID          string `json:"i"`
	}
)

// ValidateLimit validates a caller-supplied page size, returning apperr.KindInvalidInput when limit < 0,
// defaulting to defaultLimit when limit == 0, and clamping values above maxLimit to maxLimit.
func ValidateLimit(limit, defaultLimit, maxLimit int32) (int32, error) {
	if limit < 0 {
		return 0, apperr.New(apperr.KindInvalidInput, CodeInvalidLimit, "limit must not be negative")
	}
	return ClampLimit(limit, defaultLimit, maxLimit), nil
}

// ClampLimit normalizes a requested page size to [1, maxLimit], falling back to defaultLimit when limit <= 0.
func ClampLimit(limit, defaultLimit, maxLimit int32) int32 {
	if maxLimit <= 0 {
		maxLimit = MaxLimit
	}
	if defaultLimit <= 0 {
		defaultLimit = DefaultLimit
	}
	if defaultLimit > maxLimit {
		defaultLimit = maxLimit
	}
	if limit <= 0 {
		return defaultLimit
	}
	if limit > maxLimit {
		return maxLimit
	}
	return limit
}

// EscapeLike escapes backslash, percent, and underscore metacharacters for SQL LIKE patterns using ESCAPE '\'.
func EscapeLike(raw string) string {
	return likeEscaper.Replace(raw)
}

// ValidateTimeRange enforces a valid half-open [from, to) time window when both bounds are provided.
func ValidateTimeRange(from, to *time.Time) error {
	if from != nil && to != nil && !from.Before(*to) {
		return apperr.New(apperr.KindInvalidInput, CodeInvalidTimeRange, "time range start must be before end")
	}
	return nil
}

// EncodeTimeUUID encodes a (timestamp, uuid) keyset cursor into an opaque unpadded base64url page token.
func EncodeTimeUUID(ts time.Time, id uuid.UUID) string {
	return encodeCursor(timeUUIDCursor{
		V:  cursorVersion,
		K:  cursorKindTimeUUID,
		TS: ts.UTC().Format(time.RFC3339Nano),
		ID: id.String(),
	})
}

// DecodeTimeUUID decodes an opaque (timestamp, uuid) keyset cursor token.
// An empty token returns (nil, nil, nil). Malformed tokens return apperr.KindInvalidInput.
func DecodeTimeUUID(token string) (*time.Time, *uuid.UUID, error) {
	if token == "" {
		return nil, nil, nil
	}
	var cur timeUUIDCursor
	if err := decodeCursor(token, &cur); err != nil {
		return nil, nil, invalidPageTokenError("invalid page token")
	}
	if cur.V != cursorVersion || cur.K != cursorKindTimeUUID || cur.TS == "" || cur.ID == "" {
		return nil, nil, invalidPageTokenError("invalid page token")
	}
	ts, err := time.Parse(time.RFC3339Nano, cur.TS)
	if err != nil {
		return nil, nil, invalidPageTokenError("invalid page token")
	}
	id, err := uuid.Parse(cur.ID)
	if err != nil {
		return nil, nil, invalidPageTokenError("invalid page token")
	}
	utcTS := ts.UTC()
	return &utcTS, &id, nil
}

// EncodeTimeKey encodes a (timestamp, string key) keyset cursor into an opaque unpadded base64url page token.
func EncodeTimeKey(ts time.Time, key string) string {
	return encodeCursor(timeKeyCursor{
		V:   cursorVersion,
		K:   cursorKindTimeKey,
		TS:  ts.UTC().Format(time.RFC3339Nano),
		Key: key,
	})
}

// DecodeTimeKey decodes an opaque (timestamp, string key) keyset cursor token.
// An empty token returns (nil, "", nil). Malformed tokens return apperr.KindInvalidInput.
func DecodeTimeKey(token string) (*time.Time, string, error) {
	if token == "" {
		return nil, "", nil
	}
	var cur timeKeyCursor
	if err := decodeCursor(token, &cur); err != nil {
		return nil, "", invalidPageTokenError("invalid page token")
	}
	if cur.V != cursorVersion || cur.K != cursorKindTimeKey || cur.TS == "" || cur.Key == "" {
		return nil, "", invalidPageTokenError("invalid page token")
	}
	ts, err := time.Parse(time.RFC3339Nano, cur.TS)
	if err != nil {
		return nil, "", invalidPageTokenError("invalid page token")
	}
	utcTS := ts.UTC()
	return &utcTS, cur.Key, nil
}

// EncodeSortCursor encodes a multi-sort keyset cursor bound to sortBy into an opaque unpadded base64url page token.
func EncodeSortCursor(sortBy string, primaryTS *time.Time, secondaryTS time.Time, id uuid.UUID) string {
	var primaryStr string
	if primaryTS != nil {
		primaryStr = primaryTS.UTC().Format(time.RFC3339Nano)
	}
	return encodeCursor(sortCursor{
		V:           cursorVersion,
		K:           cursorKindSortCursor,
		SortBy:      sortBy,
		PrimaryTS:   primaryStr,
		SecondaryTS: secondaryTS.UTC().Format(time.RFC3339Nano),
		ID:          id.String(),
	})
}

// DecodeSortCursor decodes a multi-sort keyset cursor and verifies its sort mode matches expectedSortBy.
// An empty token returns all zero values with a nil error. Malformed or mismatched tokens return apperr.KindInvalidInput.
func DecodeSortCursor(token, expectedSortBy string) (*time.Time, *time.Time, *uuid.UUID, error) {
	if token == "" {
		return nil, nil, nil, nil
	}
	var cur sortCursor
	if err := decodeCursor(token, &cur); err != nil {
		return nil, nil, nil, invalidPageTokenError("invalid page token")
	}
	if cur.V != cursorVersion || cur.K != cursorKindSortCursor || cur.SortBy == "" || cur.SecondaryTS == "" || cur.ID == "" {
		return nil, nil, nil, invalidPageTokenError("invalid page token")
	}
	if cur.SortBy != expectedSortBy {
		return nil, nil, nil, invalidPageTokenError("page token does not match requested sort order")
	}
	var primaryOut *time.Time
	if cur.PrimaryTS != "" {
		pts, err := time.Parse(time.RFC3339Nano, cur.PrimaryTS)
		if err != nil {
			return nil, nil, nil, invalidPageTokenError("invalid page token")
		}
		utcPTS := pts.UTC()
		primaryOut = &utcPTS
	}
	sts, err := time.Parse(time.RFC3339Nano, cur.SecondaryTS)
	if err != nil {
		return nil, nil, nil, invalidPageTokenError("invalid page token")
	}
	id, err := uuid.Parse(cur.ID)
	if err != nil {
		return nil, nil, nil, invalidPageTokenError("invalid page token")
	}
	utcSTS := sts.UTC()
	return primaryOut, &utcSTS, &id, nil
}

// TrimPage trims a limit+1 query result slice to at most limit items and reports whether additional rows exist.
func TrimPage[T any](rows []T, limit int32) ([]T, bool) {
	if limit <= 0 {
		if len(rows) == 0 {
			return rows, false
		}
		return rows[:0:0], true
	}
	if len(rows) > int(limit) {
		n := int(limit)
		return rows[:n:n], true
	}
	return rows, false
}

func encodeCursor(payload any) string {
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursor(token string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst, json.RejectUnknownMembers(true))
}

func invalidPageTokenError(msg string) error {
	return apperr.New(apperr.KindInvalidInput, CodeInvalidPageToken, msg)
}
