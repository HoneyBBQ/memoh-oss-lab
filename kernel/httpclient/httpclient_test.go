package httpclient_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/httpclient"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestConfigValidateAndWiring(t *testing.T) {
	t.Parallel()

	trustedCfg := httpclient.DefaultTrustedConfig()
	if err := trustedCfg.Validate(); err != nil {
		t.Fatalf("DefaultTrustedConfig().Validate() failed: %v", err)
	}
	trustedClient := httpclient.NewTrusted(trustedCfg)
	if _, ok := trustedClient.Transport.(*otelhttp.Transport); !ok {
		t.Fatalf("expected *otelhttp.Transport on NewTrusted, got %T", trustedClient.Transport)
	}
	tr := httpclient.NewTrustedBaseTransportForTest(trustedCfg)
	if trustedClient.Timeout != trustedCfg.Timeout ||
		tr.MaxIdleConns != trustedCfg.MaxIdleConns ||
		tr.MaxIdleConnsPerHost != trustedCfg.MaxIdleConnsPerHost ||
		tr.IdleConnTimeout != trustedCfg.IdleConnTimeout ||
		tr.TLSHandshakeTimeout != trustedCfg.TLSHandshakeTimeout ||
		tr.ResponseHeaderTimeout != trustedCfg.ResponseHeaderTimeout {
		t.Fatalf("NewTrusted did not wire all Config fields: %+v", tr)
	}

	untrustedCfg := httpclient.DefaultUntrustedConfig()
	if err := untrustedCfg.Validate(); err != nil {
		t.Fatalf("DefaultUntrustedConfig().Validate() failed: %v", err)
	}
	untrustedClient := httpclient.NewUntrusted(untrustedCfg)
	if _, ok := untrustedClient.Transport.(*otelhttp.Transport); !ok {
		t.Fatalf("expected *otelhttp.Transport on NewUntrusted, got %T", untrustedClient.Transport)
	}

	badCfg := trustedCfg
	badCfg.MaxIdleConnsPerHost = badCfg.MaxIdleConns + 1
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected Validate error when max_idle_conns_per_host > max_idle_conns")
	}
}

func TestTrustedInjectsTraceparentWhileUntrustedCreatesSpanWithoutLeakingTraceparent(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
		_ = tp.Shutdown(context.Background())
	})

	// 1. Trusted client MUST inject W3C traceparent header onto outbound requests.
	var trustedGotTraceparent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trustedGotTraceparent = r.Header.Get("traceparent")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	trustedClient := httpclient.NewTrusted(httpclient.DefaultTrustedConfig())
	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "trusted_caller")
	reqTrusted, err := http.NewRequestWithContext(parentCtx, http.MethodGet, srv.URL+"/v1/internal", nil)
	if err != nil {
		t.Fatalf("new trusted request: %v", err)
	}
	respTrusted, err := trustedClient.Do(reqTrusted)
	if err != nil {
		t.Fatalf("trustedClient.Do failed: %v", err)
	}
	_ = respTrusted.Body.Close()
	parentSpan.End()

	if trustedGotTraceparent == "" {
		t.Fatal("expected NewTrusted to send W3C traceparent header under active span")
	}
	if !strings.Contains(trustedGotTraceparent, parentSpan.SpanContext().TraceID().String()) {
		t.Fatalf("trusted traceparent %q did not carry active TraceID %s", trustedGotTraceparent, parentSpan.SpanContext().TraceID())
	}

	memExp.Reset()

	// 2. Untrusted client MUST record a local client span while NEVER sending traceparent on the wire.
	var untrustedWireTraceparent string
	var untrustedWireTracestate string
	untrustedClient := httpclient.NewUntrusted(httpclient.DefaultUntrustedConfig())
	// Swap the inner base RoundTripper under WrapUntrustedTransportForTest so we can inspect wire headers
	// to an external public host without hitting real external DNS/network or loopback SSRF rejection.
	untrustedClient.Transport = httpclient.WrapUntrustedTransportForTest(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		untrustedWireTraceparent = req.Header.Get("traceparent")
		untrustedWireTracestate = req.Header.Get("tracestate")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    req,
		}, nil
	}))

	untrustedCtx, untrustedParent := tp.Tracer("test").Start(t.Context(), "webhook_dispatch")
	reqUntrusted, err := http.NewRequestWithContext(untrustedCtx, http.MethodPost, "https://hooks.customer.example/endpoint", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("new untrusted request: %v", err)
	}
	respUntrusted, err := untrustedClient.Do(reqUntrusted)
	if err != nil {
		t.Fatalf("untrustedClient.Do failed: %v", err)
	}
	_ = respUntrusted.Body.Close()
	untrustedParent.End()

	if untrustedWireTraceparent != "" || untrustedWireTracestate != "" {
		t.Fatalf("SECURITY LEAK: untrusted client sent trace headers traceparent=%q tracestate=%q", untrustedWireTraceparent, untrustedWireTracestate)
	}

	var foundClientSpan bool
	for _, sp := range memExp.GetSpans() {
		if sp.SpanKind == trace.SpanKindClient {
			foundClientSpan = true
			if sp.Parent.SpanID() != untrustedParent.SpanContext().SpanID() {
				t.Fatalf("client span parent = %s, want %s", sp.Parent.SpanID(), untrustedParent.SpanContext().SpanID())
			}
		}
	}
	if !foundClientSpan {
		t.Fatalf("expected NewUntrusted to record local OTel SpanKindClient span, got: %+v", memExp.GetSpans())
	}
}

func TestNewUntrustedBlocksSSRFAddresses(t *testing.T) {
	t.Parallel()

	cfg := httpclient.DefaultUntrustedConfig()
	cfg.Timeout = 2 * time.Second
	cfg.DialTimeout = time.Second
	client := httpclient.NewUntrusted(cfg)

	targets := []struct {
		name string
		url  string
	}{
		{name: "IPv4 loopback", url: "http://127.0.0.1:8080/internal"},
		{name: "Cloud IMDS", url: "http://169.254.169.254/latest/meta-data/"},
		{name: "RFC1918 10/8", url: "http://10.0.0.1:8080/private"},
		{name: "CGNAT / Tailscale / Pod CIDR", url: "http://100.64.0.1:8080/mesh"},
		{name: "IPv6 loopback", url: "http://[::1]:8080/internal"},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatalf("construct request for %s: %v", tc.url, err)
			}

			resp, err := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("expected SSRF blocker to reject %s, but request succeeded", tc.url)
			}
			if !strings.Contains(err.Error(), "blocked private/link-local/metadata range") {
				t.Fatalf("expected SSRF blocked range error for %s, got: %v", tc.url, err)
			}
		})
	}
}

func TestNewUntrustedDisablesRedirects(t *testing.T) {
	t.Parallel()

	cfg := httpclient.DefaultUntrustedConfig()
	cfg.Timeout = 2 * time.Second
	client := httpclient.NewUntrusted(cfg)
	// Swap Transport to simulate a public server returning a 302 redirect to internal metadata,
	// exercising NewUntrusted's CheckRedirect policy without external network calls.
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header: http.Header{
				"Location": []string{"http://169.254.169.254/latest/meta-data/"},
			},
			Body:    io.NopCloser(strings.NewReader("")),
			Request: req,
		}, nil
	})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://webhook.example.com/hook", nil)
	if err != nil {
		t.Fatalf("construct request: %v", err)
	}

	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatalf("expected untrusted HTTP client to reject redirect")
	}
	if !strings.Contains(err.Error(), "redirects are disabled on untrusted client") {
		t.Fatalf("unexpected redirect error: %v", err)
	}
}
