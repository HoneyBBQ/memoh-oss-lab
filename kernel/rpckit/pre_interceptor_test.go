package rpckit

import (
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

func TestClassifyPreInterceptorRejectionExtractsSanitizedFieldViolations(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		status         int
		body           string
		wantStatus     int
		wantCode       string
		wantField      string
		wantVCode      string
		wantParamKey   string
		wantParamVal   string
		forbidInOutput string
	}{
		{
			name:           "protojson_invalid_int64_strips_raw_user_value",
			status:         http.StatusBadRequest,
			body:           `{"code":"invalid_argument","message":"unmarshal message: proto: (line 1:20): invalid value for int64 field unitAmountMinor: \"secret_raw_123\""}`,
			wantStatus:     http.StatusBadRequest,
			wantCode:       codeInvalidArgument,
			wantField:      "unit_amount_minor",
			wantVCode:      apperr.ViolationInvalidType,
			wantParamKey:   "expected_type",
			wantParamVal:   "int64",
			forbidInOutput: "secret_raw_123",
		},
		{
			name:           "protojson_invalid_enum_strips_raw_user_value",
			status:         http.StatusBadRequest,
			body:           `{"code":"invalid_argument","message":"unmarshal message: proto: invalid value for enum field severityLevel: \"SECRET_ENUM_VALUE\""}`,
			wantStatus:     http.StatusBadRequest,
			wantCode:       codeInvalidArgument,
			wantField:      "severity_level",
			wantVCode:      apperr.ViolationInvalidEnum,
			wantParamKey:   "expected_type",
			wantParamVal:   "enum",
			forbidInOutput: "SECRET_ENUM_VALUE",
		},
		{
			name:       "protojson_duplicate_field",
			status:     http.StatusBadRequest,
			body:       `{"code":"invalid_argument","message":"unmarshal message: proto: (line 1:12): duplicate field \"displayName\""}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   codeInvalidArgument,
			wantField:  "display_name",
			wantVCode:  apperr.ViolationDuplicate,
		},
		{
			name:       "protojson_unknown_field",
			status:     http.StatusBadRequest,
			body:       `{"code":"invalid_argument","message":"unmarshal message: proto: (line 1:2): unknown field \"extraToken\""}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   codeInvalidArgument,
			wantField:  "extra_token",
			wantVCode:  apperr.ViolationUnknownField,
		},
		{
			name:           "protojson_oversized_unknown_field_falls_back_to_body",
			status:         http.StatusBadRequest,
			body:           `{"code":"invalid_argument","message":"unmarshal message: proto: (line 1:2): unknown field \"` + strings.Repeat("x", 128) + `\""}`,
			wantStatus:     http.StatusBadRequest,
			wantCode:       codeInvalidArgument,
			wantField:      "body",
			wantVCode:      apperr.ViolationUnknownField,
			forbidInOutput: strings.Repeat("x", 65),
		},
		{
			name:       "protojson_oneof_conflict",
			status:     http.StatusBadRequest,
			body:       `{"code":"invalid_argument","message":"unmarshal message: proto: error parsing \"emailAddress\", oneof memoh.iam.v1.Req.target is already set"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   codeInvalidArgument,
			wantField:  "email_address",
			wantVCode:  apperr.ViolationConflict,
		},
		{
			name:           "protojson_invalid_timestamp",
			status:         http.StatusBadRequest,
			body:           `{"code":"invalid_argument","message":"unmarshal message: proto: invalid google.protobuf.Timestamp value \"sensitive-date-raw\""}`,
			wantStatus:     http.StatusBadRequest,
			wantCode:       codeInvalidArgument,
			wantField:      "body",
			wantVCode:      apperr.ViolationInvalidFormat,
			forbidInOutput: "sensitive-date-raw",
		},
		{
			name:           "protojson_duration_out_of_range",
			status:         http.StatusBadRequest,
			body:           `{"code":"invalid_argument","message":"unmarshal message: proto: google.protobuf.Duration value out of range: \"99999999999999s\""}`,
			wantStatus:     http.StatusBadRequest,
			wantCode:       codeInvalidArgument,
			wantField:      "body",
			wantVCode:      apperr.ViolationOutOfRange,
			forbidInOutput: "99999999999999s",
		},
		{
			name:           "protojson_syntax_error",
			status:         http.StatusBadRequest,
			body:           `{"code":"invalid_argument","message":"unmarshal message: proto: syntax error (line 1:2): unexpected token secret_tok"}`,
			wantStatus:     http.StatusBadRequest,
			wantCode:       codeInvalidArgument,
			wantField:      "body",
			wantVCode:      apperr.ViolationInvalidSyntax,
			forbidInOutput: "secret_tok",
		},
		{
			name:       "method_not_allowed",
			status:     http.StatusMethodNotAllowed,
			body:       ``,
			wantStatus: http.StatusMethodNotAllowed,
			wantCode:   httpkit.CodeMethodNotAllowed,
			wantField:  "http.method",
			wantVCode:  apperr.ViolationNotAllowed,
		},
		{
			name:       "unsupported_media_type",
			status:     http.StatusUnsupportedMediaType,
			body:       ``,
			wantStatus: http.StatusUnsupportedMediaType,
			wantCode:   codeUnsupportedMediaType,
			wantField:  "http.content_type",
			wantVCode:  apperr.ViolationNotAllowed,
		},
		{
			name:       "http_version_not_supported",
			status:     http.StatusHTTPVersionNotSupported,
			body:       ``,
			wantStatus: http.StatusHTTPVersionNotSupported,
			wantCode:   codeVersionNotSupported,
			wantField:  "http.version",
			wantVCode:  apperr.ViolationNotAllowed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotStatus, err := classifyPreInterceptorRejection(tc.status, []byte(tc.body))
			if gotStatus != tc.wantStatus {
				t.Fatalf("status = %d, want %d", gotStatus, tc.wantStatus)
			}
			ae := apperrtest.RequireError(t, err, apperr.KindInvalidInput, tc.wantCode)
			v := apperrtest.RequireViolation(t, ae, tc.wantField, tc.wantVCode)
			if tc.wantParamKey != "" {
				_ = apperrtest.RequireViolationWithParam(t, ae, tc.wantField, tc.wantVCode, tc.wantParamKey, tc.wantParamVal)
			}
			if tc.forbidInOutput != "" {
				if strings.Contains(ae.Message, tc.forbidInOutput) || strings.Contains(v.Description, tc.forbidInOutput) {
					t.Fatalf("raw user input %q leaked into error output: msg=%q desc=%q", tc.forbidInOutput, ae.Message, v.Description)
				}
			}
		})
	}
}

func TestCamelToSnake(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"unitAmountMinor": "unit_amount_minor",
		"teamID":          "team_id",
		"userURLPath":     "user_url_path",
		"already_snake":   "already_snake",
		"email":           "email",
		"":                "body",
	}
	for in, want := range cases {
		if got := camelToSnake(in); got != want {
			t.Errorf("camelToSnake(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyReceiveTransportErrorSanitizesNonConnectAndStreamingPaths(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	// Non-Connect unary (e.g. application/grpc-web+json or application/grpc+json) and streaming RPCs do not defer
	// to the Connect unary pre-interceptor and must still sanitize protojson decode & max_bytes errors.
	specs := []connect.Spec{
		{StreamType: connect.StreamTypeUnary},
		{StreamType: connect.StreamTypeBidi},
	}

	for _, spec := range specs {
		rawDecode := connect.NewError(
			connect.CodeInvalidArgument,
			`unmarshal message: proto: (line 1:20): invalid value for int64 field unitAmountMinor: "secret_raw_123"`,
		)
		gotDecode := classifyReceiveTransportError(ctx, spec, rawDecode)
		ae := apperrtest.RequireError(t, gotDecode, apperr.KindInvalidInput, codeInvalidArgument)
		v := apperrtest.RequireViolationWithParam(t, ae, "unit_amount_minor", apperr.ViolationInvalidType, "expected_type", "int64")
		if strings.Contains(ae.Message, "secret_raw_123") || strings.Contains(v.Description, "secret_raw_123") {
			t.Fatalf("raw user input leaked on streamType=%v: msg=%q desc=%q", spec.StreamType, ae.Message, v.Description)
		}

		oversizedKey := strings.Repeat("k", 96)
		rawUnknown := connect.NewError(
			connect.CodeInvalidArgument,
			`unmarshal message: proto: unknown field "`+oversizedKey+`"`,
		)
		gotUnknown := classifyReceiveTransportError(ctx, spec, rawUnknown)
		aeUnknown := apperrtest.RequireError(t, gotUnknown, apperr.KindInvalidInput, codeInvalidArgument)
		_ = apperrtest.RequireViolation(t, aeUnknown, defaultBodyField, apperr.ViolationUnknownField)
		if strings.Contains(aeUnknown.Message, oversizedKey) {
			t.Fatalf("oversized unknown key reflected in message: %q", aeUnknown.Message)
		}

		rawTooLarge := connect.NewError(
			connect.CodeResourceExhausted,
			"message size 1048577 exceeds max_bytes 1048576",
		)
		gotTooLarge := classifyReceiveTransportError(ctx, spec, rawTooLarge)
		aeLarge := apperrtest.RequireError(t, gotTooLarge, apperr.KindResourceExhausted, apperr.CodePayloadTooLarge)
		env := apperr.Resolve(aeLarge, "", "")
		if env.HTTPStatus != http.StatusRequestEntityTooLarge {
			t.Fatalf("HTTPStatus = %d, want 413 for streamType=%v", env.HTTPStatus, spec.StreamType)
		}
		if strings.Contains(env.Message, "1048577") || strings.Contains(env.Message, "1048576") {
			t.Fatalf("internal max_bytes leaked: %q", env.Message)
		}
	}
}
