package httpkit_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type spanCollector struct {
	mu    sync.Mutex
	spans []sdktrace.ReadOnlySpan
}

func (c *spanCollector) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.spans = append(c.spans, spans...)
	return nil
}

func (c *spanCollector) Shutdown(context.Context) error { return nil }

func (c *spanCollector) Snapshot() []sdktrace.ReadOnlySpan {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.spans)
}

type stubAuthenticator struct {
	byToken map[string]authctx.AuthContext
}

func (s *stubAuthenticator) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
	}
	ac, ok := s.byToken[tok]
	if !ok {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_token", "invalid token")
	}
	return ac, nil
}

type hmacVerifier struct {
	secret []byte
}

func (v hmacVerifier) Verify(r *http.Request, rawBody []byte) error {
	gotHex := strings.TrimSpace(r.Header.Get("X-Webhook-Signature"))
	if gotHex == "" {
		return errors.New("missing X-Webhook-Signature header")
	}
	gotSig, err := hex.DecodeString(gotHex)
	if err != nil {
		return errors.New("malformed hex signature")
	}
	mac := hmac.New(sha256.New, v.secret)
	_, _ = mac.Write(rawBody)
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return errors.New("hmac digest mismatch for secret key")
	}
	return nil
}

func signBody(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestRegisterProbesLivenessReadinessAndDraining(t *testing.T) {
	t.Parallel()

	var depHealthy bool
	rt := httpkit.NewRouter()
	rt.RegisterProbes(
		httpkit.ReadinessCheck{
			Name: "postgres",
			Check: func(context.Context) error {
				if !depHealthy {
					return errors.New("connection refused")
				}
				return nil
			},
		},
		httpkit.ReadinessCheck{
			Name: "redis",
			Check: func(context.Context) error {
				return nil
			},
		},
	)

	callProbe := func(path string) (int, string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		return rec.Code, strings.TrimSpace(rec.Body.String())
	}

	// 1. Dependency unhealthy -> /readyz 503 listing postgres, while /healthz stays 200 ok.
	code, body := callProbe("/healthz")
	if code != http.StatusOK || !strings.Contains(body, `"status":"ok"`) {
		t.Fatalf("/healthz = (%d, %s), want 200 ok", code, body)
	}
	code, body = callProbe("/readyz")
	if code != http.StatusServiceUnavailable || !strings.Contains(body, `"postgres"`) {
		t.Fatalf("/readyz unhealthy = (%d, %s), want 503 with postgres", code, body)
	}

	// 2. Dependency healthy -> /readyz 200 ready.
	depHealthy = true
	code, body = callProbe("/readyz")
	if code != http.StatusOK || !strings.Contains(body, `"status":"ready"`) {
		t.Fatalf("/readyz healthy = (%d, %s), want 200 ready", code, body)
	}

	// 3. SetDraining(true) -> /readyz 503 draining, while /healthz still returns 200 ok!
	rt.SetDraining(true)
	if !rt.Draining() {
		t.Fatal("expected Draining() == true")
	}
	code, body = callProbe("/readyz")
	if code != http.StatusServiceUnavailable || !strings.Contains(body, `"draining"`) {
		t.Fatalf("/readyz draining = (%d, %s), want 503 draining", code, body)
	}
	code, _ = callProbe("/healthz")
	if code != http.StatusOK {
		t.Fatalf("/healthz during drain = %d, want 200", code)
	}

	rt.SetDraining(false)
	code, _ = callProbe("/readyz")
	if code != http.StatusOK {
		t.Fatalf("/readyz after undrain = %d, want 200", code)
	}
}

func TestRegisterWebhookMandatoryVerifierBodyLimitAndAttribution(t *testing.T) {
	t.Parallel()

	// Nil SignatureVerifier MUST panic at registration time so unverified webhooks cannot exist.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected RegisterWebhook with nil verifier to panic")
			}
		}()
		badRouter := httpkit.NewRouter()
		badRouter.RegisterWebhook(httpkit.WebhookSpec{
			Provider: "stripe",
			Path:     "/webhooks/stripe",
		}, nil, func(context.Context, http.Header, []byte) error { return nil })
	}()

	secret := []byte("whsec_test_secret_key")
	var receivedBody []byte

	rt := httpkit.NewRouter()
	rt.RegisterWebhook(
		httpkit.WebhookSpec{
			OperationID:  "handleStripeWebhook",
			Provider:     "stripe",
			Path:         "/webhooks/stripe",
			MaxBodyBytes: 64,
		},
		hmacVerifier{secret: secret},
		func(_ context.Context, _ http.Header, rawBody []byte) error {
			receivedBody = slices.Clone(rawBody)
			if bytes.Contains(rawBody, []byte("trigger_conflict")) {
				return apperr.Wrap(errors.New("pgx: unique violation 23505"), apperr.KindConflict, "webhook.duplicate_event", "event already processed")
			}
			return nil
		},
	)

	collector := &spanCollector{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(collector))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	handler := httpkit.EdgeMiddleware(
		rt,
		httpkit.DefaultEdgeConfig(),
		nil,
		logger,
		otelhttp.WithTracerProvider(tp),
	)

	// 1. Oversized body (> 64 bytes) rejected with 413.
	largePayload := []byte(strings.Repeat("x", 128))
	reqOversize := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/stripe", bytes.NewReader(largePayload))
	reqOversize.Header.Set("X-Webhook-Signature", signBody(secret, largePayload))
	recOversize := httptest.NewRecorder()
	handler.ServeHTTP(recOversize, reqOversize)
	if recOversize.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized webhook status = %d, want 413; body=%s", recOversize.Code, recOversize.Body.String())
	}

	// 2. Bad HMAC signature rejected with 401 without leaking internal secret error details.
	validPayload := []byte(`{"id":"evt_123","type":"payment_intent.succeeded"}`)
	reqBadSig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/stripe", bytes.NewReader(validPayload))
	reqBadSig.Header.Set("X-Webhook-Signature", "deadbeef")
	recBadSig := httptest.NewRecorder()
	handler.ServeHTTP(recBadSig, reqBadSig)
	if recBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401; body=%s", recBadSig.Code, recBadSig.Body.String())
	}
	if strings.Contains(recBadSig.Body.String(), "malformed") || strings.Contains(recBadSig.Body.String(), "secret") {
		t.Fatalf("verifier internal error leaked in response: %s", recBadSig.Body.String())
	}

	// 3. Valid HMAC signature invokes handler with exact raw bytes and records webhook.provider on WideEvent & OTel Span.
	reqOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/stripe", bytes.NewReader(validPayload))
	reqOK.Header.Set("X-Webhook-Signature", signBody(secret, validPayload))
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid webhook status = %d, want 200; body=%s", recOK.Code, recOK.Body.String())
	}
	if !bytes.Equal(receivedBody, validPayload) {
		t.Fatalf("receivedBody = %q, want %q", receivedBody, validPayload)
	}
	if !strings.Contains(logBuf.String(), `"webhook.provider":"stripe"`) {
		t.Fatalf("expected webhook.provider in WideEvent logs, got: %s", logBuf.String())
	}

	spans := collector.Snapshot()
	var sawProviderAttr bool
	for _, sp := range spans {
		for _, attr := range sp.Attributes() {
			if string(attr.Key) == "webhook.provider" && attr.Value.AsString() == "stripe" {
				sawProviderAttr = true
			}
		}
	}
	if !sawProviderAttr {
		t.Fatalf("expected webhook.provider=stripe attribute on OTel span, got %d spans", len(spans))
	}

	// 4. Domain error from webhook handler maps to RFC 9457 Problem JSON without leaking pgx SQL cause.
	dupPayload := []byte(`{"id":"trigger_conflict"}`)
	reqDup := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/stripe", bytes.NewReader(dupPayload))
	reqDup.Header.Set("X-Webhook-Signature", signBody(secret, dupPayload))
	recDup := httptest.NewRecorder()
	handler.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("duplicate webhook status = %d, want 409", recDup.Code)
	}
	if strings.Contains(recDup.Body.String(), "23505") {
		t.Fatalf("SQL error leaked in Problem JSON: %s", recDup.Body.String())
	}
}

func TestRegisterRedirectOpenRedirectProtectionAndCookieHardening(t *testing.T) {
	t.Parallel()

	rt := httpkit.NewRouter()
	rt.RegisterRedirect(
		httpkit.RedirectSpec{
			OperationID:            "oidcCallback",
			Method:                 http.MethodGet,
			Path:                   "/auth/oidc/callback",
			AllowedRedirectOrigins: []string{"https://console.example.com"},
		},
		authctx.Public,
		func(_ context.Context, r *http.Request) (httpkit.RedirectResult, error) {
			return httpkit.RedirectResult{
				Location: r.URL.Query().Get("next"),
				Status:   http.StatusFound,
				Cookies: []*http.Cookie{
					{
						Name:  "session_id",
						Value: "opaque_sid_value",
					},
				},
			}, nil
		},
	)

	blockedTargets := []string{
		"",
		"//evil.com/phish",
		"///evil.com",
		`/\evil.com`,
		`\/evil.com`,
		`/app\evil.com`,
		"https://evil.com/callback",
		"http://console.example.com/downgrade",
		"https://attacker@console.example.com/callback",
		"javascript:alert(1)",
	}
	for _, bad := range blockedTargets {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/auth/oidc/callback", nil)
		q := req.URL.Query()
		q.Set("next", bad)
		req.URL.RawQuery = q.Encode()

		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("target %q returned status %d, want 400", bad, rec.Code)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("target %q must not set cookies when redirect is rejected", bad)
		}
	}

	allowedTargets := []string{
		"/app/overview?welcome=1",
		"https://console.example.com/teams/select",
	}
	for _, good := range allowedTargets {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/auth/oidc/callback", nil)
		q := req.URL.Query()
		q.Set("next", good)
		req.URL.RawQuery = q.Encode()

		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusFound {
			t.Fatalf("allowed target %q status = %d, want 302", good, resp.StatusCode)
		}
		if gotLoc := resp.Header.Get("Location"); gotLoc != good {
			t.Fatalf("Location = %q, want %q", gotLoc, good)
		}
		cookies := resp.Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie on allowed redirect, got %d", len(cookies))
		}
		ck := cookies[0]
		if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" {
			t.Fatalf("cookie security defaults not enforced: %+v", ck)
		}
	}
}

func TestRegisterRawHTTPMountConnectAndEdgeMiddlewareTelemetry(t *testing.T) {
	t.Parallel()

	const permStream authctx.Permission = "llm:stream"

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	authn := &stubAuthenticator{
		byToken: map[string]authctx.AuthContext{
			"tok_stream": {
				Plane:       authctx.PlaneCustomer,
				ActorID:     actorID,
				TeamID:      teamID,
				Permissions: []authctx.Permission{permStream},
			},
			"tok_other": {
				Plane:       authctx.PlaneCustomer,
				ActorID:     actorID,
				TeamID:      teamID,
				Permissions: []authctx.Permission{"other:perm"},
			},
			"tok_staff": {
				Plane:     authctx.PlaneStaff,
				ActorID:   uuid.NewV7(),
				StaffRole: "SUPPORT",
			},
		},
	}

	rt := httpkit.NewRouter()
	rt.MountConnect("/iam.v1.IAMService/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpkit.WriteJSON(w, http.StatusOK, map[string]string{
			"mounted":            r.URL.Path,
			"seen_cookie":        r.Header.Get("Cookie"),
			"seen_authorization": r.Header.Get("Authorization"),
		})
	}))

	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{
			OperationID: "streamCompletions",
			Method:      http.MethodPost,
			Path:        "/v1/chat/completions",
		},
		permStream,
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: chunk-1\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Ensure credentials were scrubbed prior to raw handler execution.
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				t.Errorf("raw handler observed unscrubbed credentials")
			}
		},
	)

	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{
			OperationID: "failUnexpected",
			Method:      http.MethodGet,
			Path:        "/v1/internal-fail",
		},
		authctx.Public,
		func(w http.ResponseWriter, r *http.Request) {
			httpkit.WriteError(r.Context(), w, errors.New("pgx: dial tcp 10.24.0.19:5432: connection refused"))
		},
	)

	if gotPrefixes := rt.ConnectPrefixes(); len(gotPrefixes) != 1 || gotPrefixes[0] != "/iam.v1.IAMService/" {
		t.Fatalf("ConnectPrefixes = %v, want [/iam.v1.IAMService/]", gotPrefixes)
	}
	if gotRoutes := rt.Routes(); len(gotRoutes) != 2 {
		t.Fatalf("Routes len = %d, want 2", len(gotRoutes))
	}

	collector := &spanCollector{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(collector))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	edgeCfg := httpkit.EdgeConfig{TrustedOrigins: []string{"https://console.example.com"}}
	if err := edgeCfg.Validate(); err != nil {
		t.Fatalf("edgeCfg.Validate: %v", err)
	}

	handler := httpkit.EdgeMiddleware(
		rt,
		edgeCfg,
		authn,
		logger,
		otelhttp.WithTracerProvider(tp),
		otelhttp.WithPropagators(propagation.TraceContext{}),
	)

	// 1. Permission gate on RegisterRawHTTP: 401 anonymous, 403 missing perm, 403 staff plane, 200 authorized.
	for _, tc := range []struct {
		name   string
		token  string
		expect int
	}{
		{name: "anonymous", token: "", expect: http.StatusUnauthorized},
		{name: "missing_perm", token: "tok_other", expect: http.StatusForbidden},
		{name: "wrong_plane", token: "tok_staff", expect: http.StatusForbidden},
		{name: "authorized", token: "tok_stream", expect: http.StatusOK},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		req.Header.Set("Cookie", "__Host-sid=super_secret_cookie")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.expect {
			t.Fatalf("%s status = %d, want %d; body=%s", tc.name, rec.Code, tc.expect, rec.Body.String())
		}
	}

	// 2. Spoofed external traceparent creates a Span Link rather than hijacking internal TraceID,
	// sets X-Trace-Id header, scrubs headers, and populates trace_id & span_id on WideEvent.
	const spoofedTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const spoofedSpanID = "00f067aa0ba902b7"
	reqMount := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/iam.v1.IAMService/GetCurrentTeam", strings.NewReader(`{}`))
	reqMount.Header.Set("traceparent", "00-"+spoofedTraceID+"-"+spoofedSpanID+"-01")
	reqMount.Header.Set("Authorization", "Bearer tok_stream")
	reqMount.Header.Set("Cookie", "__Host-sid=secret_val")

	recMount := httptest.NewRecorder()
	handler.ServeHTTP(recMount, reqMount)
	if recMount.Code != http.StatusOK {
		t.Fatalf("mounted Connect status = %d, want 200", recMount.Code)
	}
	gotTraceHeader := recMount.Header().Get("X-Trace-Id")
	if gotTraceHeader == "" || gotTraceHeader == spoofedTraceID {
		t.Fatalf("X-Trace-Id = %q, want fresh non-spoofed trace ID (!= %s)", gotTraceHeader, spoofedTraceID)
	}
	if strings.Contains(recMount.Body.String(), "secret_val") || strings.Contains(recMount.Body.String(), "tok_stream") {
		t.Fatalf("credentials leaked past EdgeMiddleware: %s", recMount.Body.String())
	}
	if !strings.Contains(logBuf.String(), `"trace_id":"`+gotTraceHeader+`"`) || !strings.Contains(logBuf.String(), `"span_id":"`) {
		t.Fatalf("expected trace_id and span_id in WideEvent log, got: %s", logBuf.String())
	}

	var linkedExternalTrace bool
	for _, sp := range collector.Snapshot() {
		if sp.SpanContext().TraceID().String() == gotTraceHeader {
			for _, lnk := range sp.Links() {
				if lnk.SpanContext.TraceID().String() == spoofedTraceID {
					linkedExternalTrace = true
				}
			}
		}
	}
	if !linkedExternalTrace {
		t.Fatal("expected external spoofed traceparent to be recorded as a Span Link on new root span")
	}

	// 3. Unexpected internal error sanitizes SQL/IP details while including trace_id in ProblemDetail.
	reqFail := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/internal-fail", nil)
	recFail := httptest.NewRecorder()
	handler.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("internal-fail status = %d, want 500", recFail.Code)
	}
	if strings.Contains(recFail.Body.String(), "10.24.0.19") {
		t.Fatalf("internal host IP leaked in error response: %s", recFail.Body.String())
	}
	var problem httpkit.ProblemDetail
	if err := json.Unmarshal(recFail.Body.Bytes(), &problem); err != nil {
		t.Fatalf("unmarshal ProblemDetail: %v", err)
	}
	if problem.Code != "internal_error" || problem.TraceID == "" {
		t.Fatalf("unexpected ProblemDetail: %+v", problem)
	}

	// 4. CrossOriginProtection + TrustedOrigins CORS preflight.
	preflight := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/iam.v1.IAMService/GetCurrentTeam", nil)
	preflight.Header.Set("Origin", "https://console.example.com")
	preflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	recPre := httptest.NewRecorder()
	handler.ServeHTTP(recPre, preflight)
	if recPre.Code != http.StatusNoContent {
		t.Fatalf("CORS preflight status = %d, want 204", recPre.Code)
	}
	if !strings.Contains(recPre.Header().Get("Access-Control-Allow-Headers"), "Connect-Protocol-Version") {
		t.Fatalf("expected Connect-Protocol-Version in CORS Allow-Headers: %q", recPre.Header().Get("Access-Control-Allow-Headers"))
	}

	csrfReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/internal-fail", nil)
	csrfReq.Header.Set("Origin", "https://evil.example.org")
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	recCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recCSRF, csrfReq)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF rejection, got %d", recCSRF.Code)
	}
}

func TestNewHTTPServerWiringAndMaxBodyBytes(t *testing.T) {
	t.Parallel()

	srvCfg := httpkit.DefaultServerConfig("127.0.0.1:0")
	srvCfg.MaxBodyBytes = 8
	srvCfg.MaxHeaderCount = 42
	srvCfg.DrainDelay = 5 * time.Millisecond
	srvCfg.ShutdownTimeout = time.Second
	if err := srvCfg.Validate(); err != nil {
		t.Fatalf("srvCfg.Validate() failed: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /upload", func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			httpkit.WriteError(r.Context(), w, err)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	srv := httpkit.NewHTTPServer(srvCfg, mux, true)
	if srv.MaxHeaderValueCount != 42 {
		t.Fatalf("MaxHeaderValueCount = %d, want 42", srv.MaxHeaderValueCount)
	}
	if srv.Protocols == nil || !srv.Protocols.UnencryptedHTTP2() {
		t.Fatal("expected H2C enabled on server Protocols")
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/upload", strings.NewReader("0123456789abcdef"))
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 from MaxBytesHandler + WriteError, got %d", rec.Code)
	}

	badEdge := httpkit.EdgeConfig{TrustedOrigins: []string{"*"}}
	if err := badEdge.Validate(); err == nil {
		t.Fatal("expected wildcard origin '*' to fail EdgeConfig.Validate")
	}
}

func TestEdgeMiddlewareSuppressesProbesAndWebSocketsWhileLoggingFailingReadyz(t *testing.T) {
	t.Parallel()

	collector := &spanCollector{}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(collector),
		sdktrace.WithSampler(telemetry.NewSuppressionSampler(sdktrace.AlwaysSample())),
	)
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	var readyHealthy bool
	readyHealthy = true

	rt := httpkit.NewRouter()
	rt.RegisterProbes(httpkit.ReadinessCheck{
		Name: "postgres",
		Check: func(ctx context.Context) error {
			// Child tracer call simulating otelpgx / redisotel inside /readyz!
			_, childSpan := tp.Tracer("otelpgx").Start(ctx, "db.ping")
			defer childSpan.End()
			if !readyHealthy {
				return errors.New("db unavailable")
			}
			return nil
		},
	})
	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{
			OperationID: "customStatus",
			Method:      http.MethodGet,
			Path:        "/v1/status",
		},
		authctx.Public,
		func(w http.ResponseWriter, _ *http.Request) {
			httpkit.WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
		},
	)
	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{
			OperationID: "tunnelStream",
			Method:      http.MethodGet,
			Path:        "/v1/tunnel/connect",
		},
		authctx.Public,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusSwitchingProtocols)
		},
	)

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	handler := httpkit.EdgeMiddleware(
		rt,
		httpkit.DefaultEdgeConfig(),
		nil,
		logger,
		otelhttp.WithTracerProvider(tp),
		otelhttp.WithMeterProvider(mp),
	)

	// 1. Passing 200 probes (/healthz, /livez, /readyz with child tracer call, and User-Agent: kube-probe/1.32)
	// plus WebSocket upgrade must produce 0 spans and 0 metric points; probes produce 0 log lines.
	for _, tc := range []struct {
		name      string
		path      string
		userAgent string
		upgrade   string
		wantCode  int
	}{
		{name: "healthz", path: "/healthz", wantCode: http.StatusOK},
		{name: "livez", path: "/livez", wantCode: http.StatusOK},
		{name: "readyz_ok", path: "/readyz", wantCode: http.StatusOK},
		{name: "kube_probe_ua", path: "/v1/status", userAgent: "kube-probe/1.32", wantCode: http.StatusOK},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
		if tc.userAgent != "" {
			req.Header.Set("User-Agent", tc.userAgent)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("%s status = %d, want %d", tc.name, rec.Code, tc.wantCode)
		}
	}

	if gotSpans := len(collector.Snapshot()); gotSpans != 0 {
		t.Fatalf("expected 0 spans for healthy probes (including child DB tracer in /readyz), got %d", gotSpans)
	}
	if strings.TrimSpace(logBuf.String()) != "" {
		t.Fatalf("expected 0 log lines on passing 200 probes, got: %s", logBuf.String())
	}

	// WebSocket upgrade produces 0 HTTP server spans and 0 HTTP duration metric points.
	wsReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/tunnel/connect", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsRec := httptest.NewRecorder()
	handler.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusSwitchingProtocols {
		t.Fatalf("websocket upgrade status = %d, want 101", wsRec.Code)
	}
	if gotSpans := len(collector.Snapshot()); gotSpans != 0 {
		t.Fatalf("expected 0 HTTP spans on WebSocket upgrade, got %d", gotSpans)
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "http.server.request.duration" {
				if hist, ok := m.Data.(metricdata.Histogram[float64]); ok && len(hist.DataPoints) > 0 {
					t.Fatalf("expected 0 http.server.request.duration data points for probes/WS, got %d", len(hist.DataPoints))
				}
			}
		}
	}

	// 2. Failing 503 /readyz still produces 0 spans, AND DOES emit an ERROR log line!
	logBuf.Reset()
	readyHealthy = false
	failReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
	failRec := httptest.NewRecorder()
	handler.ServeHTTP(failRec, failReq)
	if failRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("failing /readyz status = %d, want 503", failRec.Code)
	}
	if gotSpans := len(collector.Snapshot()); gotSpans != 0 {
		t.Fatalf("expected 0 spans even on failing /readyz, got %d", gotSpans)
	}
	errLog := strings.TrimSpace(logBuf.String())
	if !strings.Contains(errLog, `"level":"ERROR"`) ||
		!strings.Contains(errLog, `"http_status":503`) ||
		!strings.Contains(errLog, `"http_route":"/readyz"`) {
		t.Fatalf("expected ERROR WideEvent log on 503 /readyz, got: %s", errLog)
	}
}

func TestLowCardinalityRouteNamingLabelerAndQueryScrubbing(t *testing.T) {
	t.Parallel()

	secret := []byte("whsec_low_card")
	rt := httpkit.NewRouter()
	rt.RegisterWebhook(
		httpkit.WebhookSpec{
			OperationID: "handleGithubWebhook",
			Provider:    "github",
			Path:        "/webhooks/v1/github",
		},
		hmacVerifier{secret: secret},
		func(context.Context, http.Header, []byte) error { return nil },
	)
	rt.MountConnectProcedures(
		"/iam.v1.IAMService/",
		[]string{"/iam.v1.IAMService/GetCurrentTeam"},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/iam.v1.IAMService/GetCurrentTeam" {
				http.NotFound(w, r)
				return
			}
			httpkit.WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
		}),
	)

	collector := &spanCollector{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(collector))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	handler := httpkit.EdgeMiddleware(
		rt,
		httpkit.DefaultEdgeConfig(),
		nil,
		logger,
		otelhttp.WithTracerProvider(tp),
		otelhttp.WithMeterProvider(mp),
	)

	// 1. Unmatched 404 scanner requests (including under Connect prefix!) must keep low-cardinality "HTTP <METHOD>" span names.
	req404Get := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/wp-admin/random-12345?secret_token=query_leak_1", nil)
	rec404Get := httptest.NewRecorder()
	handler.ServeHTTP(rec404Get, req404Get)
	if rec404Get.Code != http.StatusNotFound {
		t.Fatalf("scanner GET status = %d, want 404", rec404Get.Code)
	}

	req404Connect := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/iam.v1.IAMService/FuzzUnknownMethod999?api_key=query_leak_2", strings.NewReader(`{}`))
	rec404Connect := httptest.NewRecorder()
	handler.ServeHTTP(rec404Connect, req404Connect)
	if rec404Connect.Code != http.StatusNotFound {
		t.Fatalf("scanner Connect POST status = %d, want 404", rec404Connect.Code)
	}

	// 2. Matched Webhook and ConnectRPC routes get "POST <route>" span names and http.route labels.
	body := []byte(`{"event":"push"}`)
	reqWebhook := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/v1/github?token=query_leak_3", bytes.NewReader(body))
	reqWebhook.Header.Set("X-Webhook-Signature", signBody(secret, body))
	recWebhook := httptest.NewRecorder()
	handler.ServeHTTP(recWebhook, reqWebhook)
	if recWebhook.Code != http.StatusOK {
		t.Fatalf("webhook status = %d, want 200", recWebhook.Code)
	}

	reqRPC := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/iam.v1.IAMService/GetCurrentTeam?code=query_leak_4", strings.NewReader(`{}`))
	recRPC := httptest.NewRecorder()
	handler.ServeHTTP(recRPC, reqRPC)
	if recRPC.Code != http.StatusOK {
		t.Fatalf("RPC status = %d, want 200", recRPC.Code)
	}

	// Verify query string secrets NEVER appear in WideEvent logs.
	logs := logBuf.String()
	for _, secretQuery := range []string{"query_leak_1", "query_leak_2", "query_leak_3", "query_leak_4"} {
		if strings.Contains(logs, secretQuery) {
			t.Fatalf("raw query string %q leaked into WideEvent logs: %s", secretQuery, logs)
		}
	}
	if !strings.Contains(logs, `"http_route":"/webhooks/v1/github"`) ||
		!strings.Contains(logs, `"http_route":"/iam.v1.IAMService/GetCurrentTeam"`) {
		t.Fatalf("expected http_route on matched WideEvents, got: %s", logs)
	}

	spans := collector.Snapshot()
	if len(spans) != 4 {
		t.Fatalf("exported spans = %d, want 4", len(spans))
	}

	spanRouteByName := make(map[string]string, len(spans))
	for _, sp := range spans {
		var routeVal string
		for _, kv := range sp.Attributes() {
			if string(kv.Key) == "http.route" {
				routeVal = kv.Value.AsString()
			}
		}
		spanRouteByName[sp.Name()] = routeVal
	}

	if route, ok := spanRouteByName["HTTP GET"]; !ok || route != "" {
		t.Fatalf("expected unmatched GET 404 span 'HTTP GET' with empty http.route, got spans=%v", spanRouteByName)
	}
	if route, ok := spanRouteByName["HTTP POST"]; !ok || route != "" {
		t.Fatalf("expected unmatched Connect 404 span 'HTTP POST' with empty http.route, got spans=%v", spanRouteByName)
	}
	if spanRouteByName["POST /webhooks/v1/github"] != "/webhooks/v1/github" {
		t.Fatalf("expected matched webhook span 'POST /webhooks/v1/github' with http.route, got %v", spanRouteByName)
	}
	if spanRouteByName["POST /iam.v1.IAMService/GetCurrentTeam"] != "/iam.v1.IAMService/GetCurrentTeam" {
		t.Fatalf("expected matched Connect span 'POST /iam.v1.IAMService/GetCurrentTeam' with http.route, got %v", spanRouteByName)
	}

	// Verify http.server.request.duration metric attributes carry http.route ONLY for matched routes, never scanner paths.
	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	var metricRoutes []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "http.server.request.duration" {
				continue
			}
			hist, ok := m.Data.(metricdata.Histogram[float64])
			if !ok {
				continue
			}
			for _, dp := range hist.DataPoints {
				if val, exists := dp.Attributes.Value(attribute.Key("http.route")); exists {
					metricRoutes = append(metricRoutes, val.AsString())
				}
			}
		}
	}
	slices.Sort(metricRoutes)
	wantRoutes := []string{"/iam.v1.IAMService/GetCurrentTeam", "/webhooks/v1/github"}
	if !slices.Equal(metricRoutes, wantRoutes) {
		t.Fatalf("http.server.request.duration http.route values = %v, want %v", metricRoutes, wantRoutes)
	}
}
