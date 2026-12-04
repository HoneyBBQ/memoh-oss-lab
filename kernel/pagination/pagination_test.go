package pagination_test

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

func TestClampLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		limit        int32
		defaultLimit int32
		maxLimit     int32
		want         int32
	}{
		{name: "zero_uses_default", limit: 0, defaultLimit: 50, maxLimit: 200, want: 50},
		{name: "negative_uses_default", limit: -10, defaultLimit: 25, maxLimit: 100, want: 25},
		{name: "within_bounds", limit: 40, defaultLimit: 50, maxLimit: 200, want: 40},
		{name: "exact_max", limit: 200, defaultLimit: 50, maxLimit: 200, want: 200},
		{name: "exceeds_max_clamped", limit: 500, defaultLimit: 50, maxLimit: 200, want: 200},
		{name: "non_positive_defaults_fallback", limit: 0, defaultLimit: 0, maxLimit: 0, want: pagination.DefaultLimit},
		{name: "default_above_max_clamped", limit: 0, defaultLimit: 300, maxLimit: 100, want: 100},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := pagination.ClampLimit(tc.limit, tc.defaultLimit, tc.maxLimit); got != tc.want {
				t.Fatalf("ClampLimit(%d, %d, %d) = %d, want %d", tc.limit, tc.defaultLimit, tc.maxLimit, got, tc.want)
			}
		})
	}
}

func TestValidateLimit(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		limit        int32
		defaultLimit int32
		maxLimit     int32
		want         int32
		wantErr      bool
	}{
		{name: "negative_one_rejected", limit: -1, defaultLimit: 50, maxLimit: 200, wantErr: true},
		{name: "negative_large_rejected", limit: -100, defaultLimit: 25, maxLimit: 100, wantErr: true},
		{name: "zero_uses_default", limit: 0, defaultLimit: 50, maxLimit: 200, want: 50},
		{name: "within_bounds", limit: 40, defaultLimit: 50, maxLimit: 200, want: 40},
		{name: "exact_max", limit: 200, defaultLimit: 50, maxLimit: 200, want: 200},
		{name: "exceeds_max_clamped", limit: 500, defaultLimit: 50, maxLimit: 200, want: 200},
		{name: "non_positive_defaults_fallback", limit: 0, defaultLimit: 0, maxLimit: 0, want: pagination.DefaultLimit},
		{name: "default_above_max_clamped", limit: 0, defaultLimit: 300, maxLimit: 100, want: 100},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := pagination.ValidateLimit(tc.limit, tc.defaultLimit, tc.maxLimit)
			if tc.wantErr {
				ae, ok := errors.AsType[*apperr.Error](err)
				if !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidLimit {
					t.Fatalf("ValidateLimit(%d, %d, %d) err = %v, want KindInvalidInput/%s", tc.limit, tc.defaultLimit, tc.maxLimit, err, pagination.CodeInvalidLimit)
				}
				if got != 0 {
					t.Fatalf("ValidateLimit error returned non-zero limit %d", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateLimit(%d, %d, %d) unexpected error: %v", tc.limit, tc.defaultLimit, tc.maxLimit, err)
			}
			if got != tc.want {
				t.Fatalf("ValidateLimit(%d, %d, %d) = %d, want %d", tc.limit, tc.defaultLimit, tc.maxLimit, got, tc.want)
			}
		})
	}
}

func TestEscapeLike(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{in: "plain", want: "plain"},
		{in: `100%_done\ok`, want: `100\%\_done\\ok`},
		{in: `\%_`, want: `\\\%\_`},
		{in: "", want: ""},
	}
	for _, tc := range cases {
		if got := pagination.EscapeLike(tc.in); got != tc.want {
			t.Fatalf("EscapeLike(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateTimeRange(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)

	if err := pagination.ValidateTimeRange(nil, nil); err != nil {
		t.Fatalf("nil bounds unexpected error: %v", err)
	}
	if err := pagination.ValidateTimeRange(&t1, nil); err != nil {
		t.Fatalf("from-only unexpected error: %v", err)
	}
	if err := pagination.ValidateTimeRange(nil, &t2); err != nil {
		t.Fatalf("to-only unexpected error: %v", err)
	}
	if err := pagination.ValidateTimeRange(&t1, &t2); err != nil {
		t.Fatalf("valid [from, to) unexpected error: %v", err)
	}

	for _, pair := range [][2]time.Time{{t1, t1}, {t2, t1}} {
		from, to := pair[0], pair[1]
		err := pagination.ValidateTimeRange(&from, &to)
		ae, ok := errors.AsType[*apperr.Error](err)
		if !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidTimeRange {
			t.Fatalf("ValidateTimeRange(%v, %v) = %v, want KindInvalidInput/%s", from, to, err, pagination.CodeInvalidTimeRange)
		}
	}
}

func TestTimeUUIDCursorRoundTripAndErrors(t *testing.T) {
	t.Parallel()

	ts, id, err := pagination.DecodeTimeUUID("")
	if err != nil || ts != nil || id != nil {
		t.Fatalf("empty token = (%v, %v, %v), want (nil, nil, nil)", ts, id, err)
	}

	loc := time.FixedZone("UTC+8", 8*3600)
	wantTS := time.Date(2026, 12, 3, 15, 4, 5, 123456000, loc)
	wantID := uuid.NewV7()

	tok := pagination.EncodeTimeUUID(wantTS, wantID)
	if strings.Contains(tok, "=") {
		t.Fatalf("expected unpadded base64url token, got %q", tok)
	}
	gotTS, gotID, err := pagination.DecodeTimeUUID(tok)
	if err != nil {
		t.Fatalf("DecodeTimeUUID failed: %v", err)
	}
	if gotTS == nil || !gotTS.Equal(wantTS.UTC()) || gotTS.Location() != time.UTC {
		t.Fatalf("decoded ts = %v, want %v UTC", gotTS, wantTS.UTC())
	}
	if gotID == nil || *gotID != wantID {
		t.Fatalf("decoded id = %v, want %v", gotID, wantID)
	}

	// Cross-type token, malformed base64, invalid JSON, bad version, trailing garbage, whitespace.
	wrongKindTok := pagination.EncodeTimeKey(wantTS, "key-1")
	badVersion := base64.RawURLEncoding.EncodeToString([]byte(`{"v":2,"k":"tu","t":"2026-12-03T07:04:05Z","i":"` + wantID.String() + `"}`))
	trailing := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"k":"tu","t":"2026-12-03T07:04:05Z","i":"` + wantID.String() + `"}extra`))
	unknownField := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"k":"tu","t":"2026-12-03T07:04:05Z","i":"` + wantID.String() + `","x":1}`))
	badUUID := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"k":"tu","t":"2026-12-03T07:04:05Z","i":"not-a-uuid"}`))
	badTS := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"k":"tu","t":"yesterday","i":"` + wantID.String() + `"}`))

	for _, bad := range []string{" ", "!!!not-base64!!!", wrongKindTok, badVersion, trailing, unknownField, badUUID, badTS} {
		_, _, decErr := pagination.DecodeTimeUUID(bad)
		assertInvalidPageToken(t, decErr)
	}
}

func TestTimeKeyCursorRoundTripAndErrors(t *testing.T) {
	t.Parallel()

	ts, key, err := pagination.DecodeTimeKey("")
	if err != nil || ts != nil || key != "" {
		t.Fatalf("empty token = (%v, %q, %v), want (nil, \"\", nil)", ts, key, err)
	}

	wantTS := time.Date(2026, 12, 3, 15, 4, 5, 987654321, time.UTC)
	wantKey := "hmac_deadbeef_0123456789"
	tok := pagination.EncodeTimeKey(wantTS, wantKey)
	gotTS, gotKey, err := pagination.DecodeTimeKey(tok)
	if err != nil {
		t.Fatalf("DecodeTimeKey failed: %v", err)
	}
	if gotTS == nil || !gotTS.Equal(wantTS) || gotKey != wantKey {
		t.Fatalf("DecodeTimeKey = (%v, %q), want (%v, %q)", gotTS, gotKey, wantTS, wantKey)
	}

	wrongKind := pagination.EncodeTimeUUID(wantTS, uuid.NewV7())
	emptyKey := pagination.EncodeTimeKey(wantTS, "")
	for _, bad := range []string{"not-valid", wrongKind, emptyKey} {
		_, _, decErr := pagination.DecodeTimeKey(bad)
		assertInvalidPageToken(t, decErr)
	}
}

func TestSortCursorRoundTripAndSortMismatch(t *testing.T) {
	t.Parallel()

	p, s, id, err := pagination.DecodeSortCursor("", "updated_at")
	if err != nil || p != nil || s != nil || id != nil {
		t.Fatalf("empty sort cursor = (%v, %v, %v, %v), want all nil", p, s, id, err)
	}

	primary := time.Date(2026, 12, 1, 9, 30, 0, 111000, time.UTC)
	secondary := time.Date(2026, 12, 3, 12, 0, 0, 222000, time.UTC)
	wantID := uuid.NewV7()

	// With non-nil primaryTS.
	tok := pagination.EncodeSortCursor("awaiting_since", &primary, secondary, wantID)
	gotP, gotS, gotID, err := pagination.DecodeSortCursor(tok, "awaiting_since")
	if err != nil {
		t.Fatalf("DecodeSortCursor(with primary) failed: %v", err)
	}
	if gotP == nil || !gotP.Equal(primary) || gotS == nil || !gotS.Equal(secondary) || gotID == nil || *gotID != wantID {
		t.Fatalf("decoded = (%v, %v, %v), want (%v, %v, %v)", gotP, gotS, gotID, primary, secondary, wantID)
	}

	// Mismatched sort order must fail with KindInvalidInput.
	gotP, gotS, gotID, err = pagination.DecodeSortCursor(tok, "updated_at")
	if gotP != nil || gotS != nil || gotID != nil {
		t.Fatalf("expected nil cursor outputs on sort mismatch, got (%v, %v, %v)", gotP, gotS, gotID)
	}
	assertInvalidPageToken(t, err)

	// With nil primaryTS.
	tokNilPrimary := pagination.EncodeSortCursor("updated_at", nil, secondary, wantID)
	gotP, gotS, gotID, err = pagination.DecodeSortCursor(tokNilPrimary, "updated_at")
	if err != nil {
		t.Fatalf("DecodeSortCursor(nil primary) failed: %v", err)
	}
	if gotP != nil || gotS == nil || !gotS.Equal(secondary) || gotID == nil || *gotID != wantID {
		t.Fatalf("decoded(nil primary) = (%v, %v, %v), want (nil, %v, %v)", gotP, gotS, gotID, secondary, wantID)
	}

	// Wrong cursor kind and malformed payloads.
	wrongKind := pagination.EncodeTimeUUID(secondary, wantID)
	badPrimary := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"k":"sc","b":"updated_at","p":"bad-ts","s":"2026-12-03T12:00:00Z","i":"` + wantID.String() + `"}`))
	for _, bad := range []string{"bad-b64", wrongKind, badPrimary} {
		_, _, _, decErr := pagination.DecodeSortCursor(bad, "updated_at")
		assertInvalidPageToken(t, decErr)
	}
}

func TestTrimPage(t *testing.T) {
	t.Parallel()

	items, hasMore := pagination.TrimPage([]int{1, 2, 3, 4}, 3)
	if !hasMore || !slices.Equal(items, []int{1, 2, 3}) {
		t.Fatalf("TrimPage([1,2,3,4], 3) = (%v, %v), want ([1 2 3], true)", items, hasMore)
	}
	// Ensure cap is clipped so appending does not mutate the caller's trailing element.
	if cap(items) != 3 {
		t.Fatalf("cap(items) = %d, want 3", cap(items))
	}

	exact, hasMore := pagination.TrimPage([]int{1, 2, 3}, 3)
	if hasMore || !slices.Equal(exact, []int{1, 2, 3}) {
		t.Fatalf("TrimPage([1,2,3], 3) = (%v, %v), want ([1 2 3], false)", exact, hasMore)
	}

	short, hasMore := pagination.TrimPage([]int{1}, 3)
	if hasMore || !slices.Equal(short, []int{1}) {
		t.Fatalf("TrimPage([1], 3) = (%v, %v), want ([1], false)", short, hasMore)
	}

	empty, hasMore := pagination.TrimPage([]int(nil), 3)
	if hasMore || len(empty) != 0 {
		t.Fatalf("TrimPage(nil, 3) = (%v, %v), want (nil, false)", empty, hasMore)
	}
}

func assertInvalidPageToken(t *testing.T, err error) {
	t.Helper()
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidPageToken {
		t.Fatalf("got error %v, want *apperr.Error{Kind: KindInvalidInput, Code: %q}", err, pagination.CodeInvalidPageToken)
	}
}
