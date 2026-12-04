package rpckit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"

	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpclient"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const defaultClientCallTimeout = 5 * time.Second

// ClientConfig configures outbound ConnectRPC clients dialing internal control-plane or gateway services.
type ClientConfig struct {
	// BaseURL is the target internal ConnectRPC server URL.
	BaseURL string `json:"base_url"`
	// SharedSecret supplies the internal workload authentication token sent on outbound RPCs.
	SharedSecret config.Secret `json:"shared_secret,omitzero"`
	// DefaultCallTimeout applies a bounded deadline when callers invoke RPCs without one.
	DefaultCallTimeout time.Duration `json:"default_call_timeout"`
	// HTTP configures timeouts and connection pooling for the underlying HTTP client.
	HTTP httpclient.Config `json:"http"`
}

type clientInterceptor struct {
	token          string
	defaultTimeout time.Duration
	otel           connect.Interceptor
}

type clientStreamConn struct {
	connect.StreamingClientConn
	cancel context.CancelFunc
}

// DefaultClientConfig returns production-safe outbound ConnectRPC client defaults for baseURL.
func DefaultClientConfig(baseURL string) ClientConfig {
	return ClientConfig{
		BaseURL:            baseURL,
		DefaultCallTimeout: defaultClientCallTimeout,
		HTTP:               httpclient.DefaultTrustedConfig(),
	}
}

// NewHTTPClient constructs a timeout-bounded outbound *http.Client from cfg.HTTP.
func NewHTTPClient(cfg ClientConfig) *http.Client {
	return httpclient.NewTrusted(cfg.HTTP)
}

// NewClientInterceptor constructs an outbound ConnectRPC Interceptor that applies DefaultCallTimeout when absent,
// injects the internal workload token header, and instruments Unary & Streaming calls via otelconnect.
func NewClientInterceptor(cfg ClientConfig, otelOpts ...otelconnect.Option) connect.Interceptor {
	otelInt, err := otelconnect.NewInterceptor(otelOpts...)
	if err != nil {
		panic(fmt.Sprintf("rpckit: create client OTel interceptor: %v", err))
	}
	return &clientInterceptor{
		token:          cfg.SharedSecret.ExposeSecret(),
		defaultTimeout: cfg.DefaultCallTimeout,
		otel:           otelInt,
	}
}

// Validate enforces target URL, default call deadline, and outbound HTTP transport bounds.
func (c ClientConfig) Validate() error {
	var errs []error
	trimmedURL := strings.TrimSpace(c.BaseURL)
	if trimmedURL == "" {
		errs = append(errs, errors.New("rpckit: base_url is required"))
	} else {
		u, err := url.Parse(trimmedURL)
		if err != nil || u.Host == "" || (u.Scheme != httpkit.SchemeHTTP && u.Scheme != httpkit.SchemeHTTPS) {
			errs = append(errs, fmt.Errorf("rpckit: base_url %q must be a valid http:// or https:// URL", c.BaseURL))
		}
	}
	if c.DefaultCallTimeout <= 0 {
		errs = append(errs, errors.New("rpckit: default_call_timeout must be positive"))
	}
	errs = append(errs, c.HTTP.Validate())
	return errors.Join(errs...)
}

func (c *clientInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	if c.otel != nil {
		next = c.otel.WrapUnary(next)
	}
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.defaultTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
			defer cancel()
		}
		if c.token != "" {
			req.Header().Set(internalTokenHeader, c.token)
		}
		return next(ctx, req)
	}
}

func (c *clientInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	if c.otel != nil {
		next = c.otel.WrapStreamingClient(next)
	}
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.defaultTimeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
		}
		conn := next(ctx, spec)
		if c.token != "" {
			conn.RequestHeader().Set(internalTokenHeader, c.token)
		}
		return &clientStreamConn{
			StreamingClientConn: conn,
			cancel:              cancel,
		}
	}
}

func (c *clientInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

func (c *clientStreamConn) Send(msg any) error {
	err := c.StreamingClientConn.Send(msg)
	if err != nil && c.cancel != nil {
		c.cancel()
	}
	return err
}

func (c *clientStreamConn) CloseRequest() error {
	err := c.StreamingClientConn.CloseRequest()
	if err != nil && c.cancel != nil {
		c.cancel()
	}
	return err
}

func (c *clientStreamConn) Receive(msg any) error {
	err := c.StreamingClientConn.Receive(msg)
	if err != nil && c.cancel != nil {
		c.cancel()
	}
	return err
}

func (c *clientStreamConn) CloseResponse() error {
	err := c.StreamingClientConn.CloseResponse()
	if c.cancel != nil {
		c.cancel()
	}
	return err
}
