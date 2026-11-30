// Package httpclient provides timeout-enforced outbound HTTP clients and SSRF-safe dialers for untrusted URLs.
package httpclient

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

var (
	errRedirectBlocked = errors.New("httpclient: redirects are disabled on untrusted client")
	errBlockedIP       = errors.New("httpclient: target IP falls within blocked private/link-local/metadata range")
)

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT / Tailscale / Pod CIDR
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // Cloud IMDS (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Config defines timeout and connection pool bounds for outbound HTTP clients.
type Config struct {
	Timeout               time.Duration `json:"timeout"`
	DialTimeout           time.Duration `json:"dial_timeout"`
	KeepAlive             time.Duration `json:"keep_alive"`
	TLSHandshakeTimeout   time.Duration `json:"tls_handshake_timeout"`
	ResponseHeaderTimeout time.Duration `json:"response_header_timeout"`
	IdleConnTimeout       time.Duration `json:"idle_conn_timeout"`
	MaxIdleConns          int           `json:"max_idle_conns"`
	MaxIdleConnsPerHost   int           `json:"max_idle_conns_per_host"`
}

// DefaultTrustedConfig returns production-safe defaults for trusted internal or first-party SaaS endpoints.
func DefaultTrustedConfig() Config {
	return Config{
		Timeout:               10 * time.Second,
		DialTimeout:           3 * time.Second,
		KeepAlive:             30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
	}
}

// DefaultUntrustedConfig returns SSRF-hardened timeout and pool defaults for user-supplied URLs.
func DefaultUntrustedConfig() Config {
	return Config{
		Timeout:               15 * time.Second,
		DialTimeout:           5 * time.Second,
		KeepAlive:             30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
	}
}

// Validate enforces positive outbound HTTP timeouts and sane idle connection pool bounds.
func (c Config) Validate() error {
	var errs []error
	if c.Timeout <= 0 {
		errs = append(errs, errors.New("httpclient: timeout must be positive"))
	}
	if c.DialTimeout <= 0 {
		errs = append(errs, errors.New("httpclient: dial_timeout must be positive"))
	}
	if c.KeepAlive <= 0 {
		errs = append(errs, errors.New("httpclient: keep_alive must be positive"))
	}
	if c.TLSHandshakeTimeout <= 0 {
		errs = append(errs, errors.New("httpclient: tls_handshake_timeout must be positive"))
	}
	if c.ResponseHeaderTimeout <= 0 {
		errs = append(errs, errors.New("httpclient: response_header_timeout must be positive"))
	}
	if c.IdleConnTimeout <= 0 {
		errs = append(errs, errors.New("httpclient: idle_conn_timeout must be positive"))
	}
	if c.MaxIdleConns < 1 {
		errs = append(errs, errors.New("httpclient: max_idle_conns must be >= 1"))
	}
	if c.MaxIdleConnsPerHost < 1 || c.MaxIdleConnsPerHost > c.MaxIdleConns {
		errs = append(errs, errors.New("httpclient: max_idle_conns_per_host must be between 1 and max_idle_conns"))
	}
	return errors.Join(errs...)
}

func newTrustedBaseTransport(cfg Config) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: cfg.KeepAlive,
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
	}
}

func newUntrustedBaseTransport(cfg Config) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: cfg.KeepAlive,
		Control:   ssrfDialControl,
	}
	return &http.Transport{
		Proxy:                 nil, // Never honor HTTP_PROXY for untrusted egress.
		DialContext:           dialer.DialContext,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
	}
}

func wrapUntrustedTransport(base http.RoundTripper) *otelhttp.Transport {
	// Empty composite propagator records local client spans & metrics without leaking internal traceparent headers.
	return otelhttp.NewTransport(
		base,
		otelhttp.WithPropagators(propagation.NewCompositeTextMapPropagator()),
	)
}

// NewTrusted constructs an OTel-instrumented HTTP client for trusted internal or first-party SaaS endpoints.
func NewTrusted(cfg Config, extraOpts ...otelhttp.Option) *http.Client {
	baseTransport := newTrustedBaseTransport(cfg)
	opts := make([]otelhttp.Option, 0, len(extraOpts)+1)
	if len(otel.GetTextMapPropagator().Fields()) == 0 {
		opts = append(opts, otelhttp.WithPropagators(propagation.TraceContext{}))
	}
	opts = append(opts, extraOpts...)
	return &http.Client{
		Timeout:   cfg.Timeout,
		Transport: otelhttp.NewTransport(baseTransport, opts...),
	}
}

// NewUntrusted constructs an SSRF-hardened, OTel-instrumented HTTP client for user-supplied URLs (BYOK, customer webhooks).
// It blocks RFC1918/loopback/CGNAT/IMDS addresses at socket connect time (defeating DNS rebinding), disables redirects,
// and suppresses outbound traceparent propagation so internal trace IDs never leak to untrusted external servers.
func NewUntrusted(cfg Config) *http.Client {
	return &http.Client{
		Timeout: cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirectBlocked
		},
		Transport: wrapUntrustedTransport(newUntrustedBaseTransport(cfg)),
	}
}

func ssrfDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("httpclient: invalid dial address %q: %w", address, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("httpclient: non-IP dial address %q: %w", host, err)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%w: %s", errBlockedIP, addr)
	}
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("%w: %s in %s", errBlockedIP, addr, pfx)
		}
	}
	return nil
}
