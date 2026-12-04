package httpclient_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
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
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
	})

	var trustedGotTraceparent string
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trustedGotTraceparent = r.Header.Get("Traceparent")
		w.WriteHeader(http.StatusOK)
	}))
	srv.Start()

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

	var untrustedWireTraceparent string
	var untrustedWireTracestate string
	untrustedClient := httpclient.NewUntrusted(httpclient.DefaultUntrustedConfig())
	// Swap the inner base RoundTripper under WrapUntrustedTransportForTest so we can inspect wire headers
	// to an external public host without hitting real external DNS/network or loopback SSRF rejection.
	untrustedClient.Transport = httpclient.WrapUntrustedTransportForTest(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		untrustedWireTraceparent = req.Header.Get("Traceparent")
		untrustedWireTracestate = req.Header.Get("Tracestate")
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

func TestNewExternalRecordsLocalSpanAndMetricWithoutLeakingTraceparent(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))

	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	prevProp := otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		otel.SetTextMapPropagator(prevProp)
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	var wireTraceparent, wireTracestate string
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wireTraceparent = r.Header.Get("Traceparent")
		wireTracestate = r.Header.Get("Tracestate")
		w.WriteHeader(http.StatusOK)
	}))
	srv.Start()

	extClient := httpclient.NewExternal(httpclient.DefaultTrustedConfig())
	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "oauth_exchange")
	req, err := http.NewRequestWithContext(parentCtx, http.MethodPost, srv.URL+"/oauth/token", strings.NewReader("code=abc"))
	if err != nil {
		t.Fatalf("new external request: %v", err)
	}
	resp, err := extClient.Do(req)
	if err != nil {
		t.Fatalf("extClient.Do failed: %v", err)
	}
	_ = resp.Body.Close()
	parentSpan.End()

	if wireTraceparent != "" || wireTracestate != "" {
		t.Fatalf("SECURITY LEAK: NewExternal sent trace headers traceparent=%q tracestate=%q", wireTraceparent, wireTracestate)
	}

	var foundClientSpan bool
	for _, sp := range memExp.GetSpans() {
		if sp.SpanKind == trace.SpanKindClient {
			foundClientSpan = true
			if sp.Parent.SpanID() != parentSpan.SpanContext().SpanID() {
				t.Fatalf("external client span parent = %s, want %s", sp.Parent.SpanID(), parentSpan.SpanContext().SpanID())
			}
		}
	}
	if !foundClientSpan {
		t.Fatalf("expected NewExternal to record local SpanKindClient span, got: %+v", memExp.GetSpans())
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var sawDuration bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "http.client.request.duration" {
				sawDuration = true
			}
		}
	}
	if !sawDuration {
		t.Fatal("expected NewExternal to record http.client.request.duration metric")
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
		{name: "IETF reserved 192.0.0.0/24", url: "http://192.0.0.1:8080/test"},
		{name: "Benchmarking 198.18.0.0/15", url: "http://198.18.0.1:8080/bench"},
		{name: "IPv6 loopback", url: "http://[::1]:8080/internal"},
		{name: "NAT64 64:ff9b::/96", url: "http://[64:ff9b::10.0.0.1]:8080/nat64"},
		{name: "NAT64 local 64:ff9b:1::/48", url: "http://[64:ff9b:1::1]:8080/nat64"},
		{name: "IPv6 discard 100::/64", url: "http://[100::1]:8080/discard"},
		{name: "IPv6 docs 2001:db8::/32", url: "http://[2001:db8::1]:8080/docs"},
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
			opErr, ok := errors.AsType[*net.OpError](err)
			if !ok || opErr.Op != "dial" || !errors.Is(err, httpclient.ErrBlockedIPForTest) {
				t.Fatalf("expected SSRF blocked dial for %s, got: %v", tc.url, err)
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
	urlErr, ok := errors.AsType[*url.Error](err)
	if !ok || urlErr.URL != "http://169.254.169.254/latest/meta-data/" || !errors.Is(err, httpclient.ErrRedirectBlockedForTest) {
		t.Fatalf("unexpected redirect error: %v", err)
	}
}

func TestOutboundPQCTLSDefaultsAndCurveObservability(t *testing.T) {
	// Verify default trusted and untrusted transports enforce TLS 1.3 + PQC KEM policy.
	defaultCfg := httpclient.DefaultTrustedConfig()
	for name, tr := range map[string]*http.Transport{
		"trusted":   httpclient.NewTrustedBaseTransportForTest(defaultCfg),
		"untrusted": httpclient.NewUntrustedBaseTransportForTest(httpclient.DefaultUntrustedConfig()),
	} {
		if tr.TLSClientConfig == nil {
			t.Fatalf("%s transport missing TLSClientConfig", name)
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("%s MinVersion = %#x, want TLS 1.3", name, tr.TLSClientConfig.MinVersion)
		}
		wantCurves := kcrypto.OutboundTLSConfig(kcrypto.TLSOptions{}).CurvePreferences
		if !slices.Equal(tr.TLSClientConfig.CurvePreferences, wantCurves) {
			t.Fatalf("%s CurvePreferences = %v, want %v", name, tr.TLSClientConfig.CurvePreferences, wantCurves)
		}
	}

	compatCfg := defaultCfg
	compatCfg.AllowTLS12 = true
	compatTr := httpclient.NewTrustedBaseTransportForTest(compatCfg)
	if compatTr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("compat MinVersion = %#x, want TLS 1.2", compatTr.TLSClientConfig.MinVersion)
	}
	if compatTr.TLSClientConfig.CurvePreferences != nil {
		t.Fatalf("compat CurvePreferences = %v, want nil (Go defaults)", compatTr.TLSClientConfig.CurvePreferences)
	}

	// Verify live TLS handshake negotiates PQC KEM and observes resp.TLS.CurveID on OTel span & metric.
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	tlsSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = kcrypto.InternalTLSConfig(kcrypto.TLSOptions{})
	tlsSrv.StartTLS()

	roots := x509.NewCertPool()
	roots.AddCert(tlsSrv.Certificate())

	baseTr := httpclient.NewTrustedBaseTransportForTest(defaultCfg)
	baseTr.TLSClientConfig.RootCAs = roots

	client := &http.Client{
		Timeout:   defaultCfg.Timeout,
		Transport: otelhttp.NewTransport(httpclient.WrapTLSObservabilityForTest(baseTr)),
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tlsSrv.URL+"/pqc", nil)
	if err != nil {
		t.Fatalf("construct request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	_ = resp.Body.Close()

	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection state, got %+v", resp.TLS)
	}
	pqcCurves := []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.MLKEM1024, tls.SecP256r1MLKEM768}
	if !slices.Contains(pqcCurves, resp.TLS.CurveID) {
		t.Fatalf("negotiated CurveID = %v, want one of PQC KEMs %v", resp.TLS.CurveID, pqcCurves)
	}
	wantCurve := resp.TLS.CurveID.String()

	var sawSpanCurve bool
	for _, sp := range memExp.GetSpans() {
		for _, kv := range sp.Attributes {
			if kv.Key == "tls.curve_id" && kv.Value.AsString() == wantCurve {
				sawSpanCurve = true
			}
		}
	}
	if !sawSpanCurve {
		t.Fatalf("expected tls.curve_id=%q on client span, got spans: %+v", wantCurve, memExp.GetSpans())
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var sawMetricCurve bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "http.client.tls.handshakes" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				continue
			}
			for _, dp := range sum.DataPoints {
				if val, exists := dp.Attributes.Value("tls.curve_id"); exists && val.AsString() == wantCurve && dp.Value == 1 {
					sawMetricCurve = true
				}
			}
		}
	}
	if !sawMetricCurve {
		t.Fatalf("expected http.client.tls.handshakes counter with tls.curve_id=%q", wantCurve)
	}
}
