// Package storage provides a pure-stdlib S3 / Cloudflare R2 / MinIO object storage
// AWS Signature Version 4 presigner and client with OpenTelemetry tracing and metrics.
package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpclient"
)

const (
	sigV4Algorithm   = "AWS4-HMAC-SHA256"
	sigV4Service     = "s3"
	sigV4Terminator  = "aws4_request"
	unsignedPayload  = "UNSIGNED-PAYLOAD"
	emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	maxSigV4TTL      = 7 * 24 * time.Hour
	maxObjectKeyLen  = 1024
)

// Error codes returned by kernel/storage operations via *apperr.Error.
const (
	CodeInvalidKey             = "storage.invalid_key"
	CodeInvalidContentLength   = "storage.invalid_content_length"
	CodeUploadTooLarge         = "storage.upload_too_large"
	CodeUnsupportedContentType = "storage.unsupported_content_type"
	CodeInvalidPresignTTL      = "storage.invalid_presign_ttl"
	CodeObjectNotFound         = "storage.object_not_found"
	CodeAccessDenied           = "storage.access_denied"
	CodeUpstreamFailed         = "storage.upstream_failed"
)

// Config configures S3 / R2 / MinIO endpoints, credentials, presign guardrails, and outbound HTTP transport.
type Config struct {
	Endpoint            string            `json:"endpoint"`
	PublicEndpoint      string            `json:"public_endpoint,omitzero"`
	Region              string            `json:"region"`
	Bucket              string            `json:"bucket"`
	AccessKeyID         string            `json:"access_key_id"`
	SecretAccessKey     config.Secret     `json:"secret_access_key"`
	UsePathStyle        bool              `json:"use_path_style,omitzero"`
	DefaultPresignTTL   time.Duration     `json:"default_presign_ttl"`
	MaxPresignTTL       time.Duration     `json:"max_presign_ttl"`
	MaxUploadBytes      int64             `json:"max_upload_bytes"`
	AllowedContentTypes []string          `json:"allowed_content_types,omitzero"`
	HTTP                httpclient.Config `json:"http"`
}

// DefaultConfig returns production-safe S3/R2 object storage defaults (15m default TTL, 1h max TTL, 100 MiB max upload).
func DefaultConfig() Config {
	return Config{
		Region:            "auto",
		DefaultPresignTTL: 15 * time.Minute,
		MaxPresignTTL:     time.Hour,
		MaxUploadBytes:    100 << 20, // 104857600 bytes (100 MiB)
		HTTP:              httpclient.DefaultTrustedConfig(),
	}
}

// Validate enforces endpoint syntax, credential presence, presign TTL bounds, upload size caps, and HTTP transport rules.
func (c Config) Validate() error {
	var errs []error

	if _, err := parseBaseEndpoint("endpoint", c.Endpoint); err != nil {
		errs = append(errs, err)
	}
	if strings.TrimSpace(c.PublicEndpoint) != "" {
		if _, err := parseBaseEndpoint("public_endpoint", c.PublicEndpoint); err != nil {
			errs = append(errs, err)
		}
	}

	region := strings.TrimSpace(c.Region)
	if region == "" {
		errs = append(errs, errors.New("storage: region is required"))
	} else if !isSafeScopeToken(region) {
		errs = append(errs, fmt.Errorf("storage: invalid region %q", c.Region))
	}

	bucket := strings.TrimSpace(c.Bucket)
	if bucket == "" {
		errs = append(errs, errors.New("storage: bucket is required"))
	} else if !isValidBucketName(bucket) {
		errs = append(errs, fmt.Errorf("storage: invalid bucket %q", c.Bucket))
	}

	accessKey := strings.TrimSpace(c.AccessKeyID)
	if accessKey == "" {
		errs = append(errs, errors.New("storage: access_key_id is required"))
	} else if strings.ContainsAny(accessKey, " /\t\r\n") {
		errs = append(errs, errors.New("storage: access_key_id must not contain whitespace or '/'"))
	}

	if c.SecretAccessKey.IsEmpty() {
		errs = append(errs, errors.New("storage: secret_access_key is required"))
	}

	if c.DefaultPresignTTL < time.Second || c.DefaultPresignTTL > maxSigV4TTL {
		errs = append(errs, errors.New("storage: default_presign_ttl must be between 1s and 168h"))
	}
	if c.MaxPresignTTL < time.Second || c.MaxPresignTTL > maxSigV4TTL {
		errs = append(errs, errors.New("storage: max_presign_ttl must be between 1s and 168h"))
	} else if c.DefaultPresignTTL > c.MaxPresignTTL {
		errs = append(errs, errors.New("storage: default_presign_ttl must not exceed max_presign_ttl"))
	}

	if c.MaxUploadBytes <= 0 {
		errs = append(errs, errors.New("storage: max_upload_bytes must be positive"))
	}

	for _, ct := range c.AllowedContentTypes {
		norm := normalizeMediaType(ct)
		if norm == "" || !strings.ContainsRune(norm, '/') || strings.ContainsAny(norm, " \t\r\n") {
			errs = append(errs, fmt.Errorf("storage: invalid allowed_content_types entry %q", ct))
		}
	}

	errs = append(errs, c.HTTP.Validate())
	return errors.Join(errs...)
}

// PresignPutInput specifies the object key, exact content type, exact byte length, and optional TTL for a presigned PUT upload.
type PresignPutInput struct {
	Key           string
	ContentType   string
	ContentLength int64
	TTL           time.Duration
}

// PresignedRequest holds a browser- or client-ready SigV4 presigned HTTP URL, required request headers, and expiration timestamp.
type PresignedRequest struct {
	Method    string
	URL       string
	Headers   http.Header
	ExpiresAt time.Time
}

// ObjectInfo summarizes object metadata returned by HeadObject.
type ObjectInfo struct {
	Key           string
	ContentLength int64
	ContentType   string
	ETag          string
	LastModified  time.Time
}

type clientOptions struct {
	httpClient     *http.Client
	now            func() time.Time
	tracerProvider trace.TracerProvider
	meterProvider  metric.MeterProvider
}

// Option customizes Client construction for deterministic clock testing or custom OTel/HTTP wiring.
type Option func(*clientOptions)

// WithHTTPClient overrides the default httpclient.NewTrusted client used by HeadObject and DeleteObject.
func WithHTTPClient(hc *http.Client) Option {
	return func(o *clientOptions) {
		if hc != nil {
			o.httpClient = hc
		}
	}
}

// WithClock overrides time.Now for deterministic SigV4 signature generation in tests.
func WithClock(now func() time.Time) Option {
	return func(o *clientOptions) {
		if now != nil {
			o.now = now
		}
	}
}

// WithTracerProvider overrides the TracerProvider used for blob.* spans.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(o *clientOptions) {
		if tp != nil {
			o.tracerProvider = tp
		}
	}
}

// WithMeterProvider overrides the MeterProvider used for blob.operation.* metrics.
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(o *clientOptions) {
		if mp != nil {
			o.meterProvider = mp
		}
	}
}

// Client signs presigned S3/R2/MinIO URLs and executes authenticated server-side HeadObject/DeleteObject calls.
type Client struct {
	cfg                 Config
	region              string
	bucket              string
	accessKeyID         string
	secretAccessKey     string
	internalBase        *url.URL
	publicBase          *url.URL
	allowedContentTypes []string
	httpClient          *http.Client
	now                 func() time.Time
	tracer              trace.Tracer
	durationHist        metric.Float64Histogram
	opCounter           metric.Int64Counter
}

// New validates cfg and constructs an OTel-instrumented object storage Client.
func New(cfg Config, opts ...Option) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	internalBase, err := parseBaseEndpoint("endpoint", cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	publicBase := internalBase
	if strings.TrimSpace(cfg.PublicEndpoint) != "" {
		publicBase, err = parseBaseEndpoint("public_endpoint", cfg.PublicEndpoint)
		if err != nil {
			return nil, err
		}
	}

	cOpts := clientOptions{
		now: time.Now,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&cOpts)
		}
	}
	if cOpts.httpClient == nil {
		// Suppress otelhttp's raw url.full child span so object keys/tokens never leak in exported traces;
		// Client emits canonical "blob.head" / "blob.delete" SpanKindClient spans directly.
		cOpts.httpClient = httpclient.NewTrusted(
			cfg.HTTP,
			otelhttp.WithTracerProvider(noop.NewTracerProvider()),
		)
	}
	if cOpts.tracerProvider == nil {
		cOpts.tracerProvider = otel.GetTracerProvider()
	}
	if cOpts.meterProvider == nil {
		cOpts.meterProvider = otel.GetMeterProvider()
	}

	allowed := make([]string, 0, len(cfg.AllowedContentTypes))
	for _, ct := range cfg.AllowedContentTypes {
		allowed = append(allowed, normalizeMediaType(ct))
	}

	meter := cOpts.meterProvider.Meter("kernel/storage")
	durHist, _ := meter.Float64Histogram(
		"blob.operation.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Duration of object storage operations in seconds."),
	)
	opCnt, _ := meter.Int64Counter(
		"blob.operation.total",
		metric.WithDescription("Total count of object storage operations."),
	)

	return &Client{
		cfg:                 cfg,
		region:              strings.TrimSpace(cfg.Region),
		bucket:              strings.TrimSpace(cfg.Bucket),
		accessKeyID:         strings.TrimSpace(cfg.AccessKeyID),
		secretAccessKey:     cfg.SecretAccessKey.ExposeSecret(),
		internalBase:        internalBase,
		publicBase:          publicBase,
		allowedContentTypes: allowed,
		httpClient:          cOpts.httpClient,
		now:                 cOpts.now,
		tracer:              cOpts.tracerProvider.Tracer("kernel/storage"),
		durationHist:        durHist,
		opCounter:           opCnt,
	}, nil
}

// PresignPut generates an AWS SigV4 query-authenticated PUT URL bound to Content-Type and Content-Length.
func (c *Client) PresignPut(ctx context.Context, in PresignPutInput) (req PresignedRequest, err error) {
	ctx, span, finish := c.startOperation(ctx, "blob.presign_put", "presign_put", trace.SpanKindInternal)
	defer func() { finish(ctx, span, err) }()

	if err = validateObjectKey(in.Key); err != nil {
		return PresignedRequest{}, err
	}
	if in.ContentLength <= 0 {
		return PresignedRequest{}, apperr.New(apperr.KindInvalidInput, CodeInvalidContentLength, "content_length must be positive")
	}
	if in.ContentLength > c.cfg.MaxUploadBytes {
		return PresignedRequest{}, apperr.New(
			apperr.KindInvalidInput,
			CodeUploadTooLarge,
			fmt.Sprintf("content_length exceeds maximum allowed upload size (%d bytes)", c.cfg.MaxUploadBytes),
		)
	}

	rawCT := strings.TrimSpace(in.ContentType)
	normCT := normalizeMediaType(rawCT)
	if rawCT == "" || normCT == "" || !strings.ContainsRune(normCT, '/') || strings.ContainsAny(rawCT, "\r\n") {
		return PresignedRequest{}, apperr.New(apperr.KindInvalidInput, CodeUnsupportedContentType, "content_type is required")
	}
	if !c.isContentTypeAllowed(normCT) {
		return PresignedRequest{}, apperr.New(apperr.KindInvalidInput, CodeUnsupportedContentType, "content_type is not permitted")
	}

	ttl, err := c.resolvePresignTTL(in.TTL)
	if err != nil {
		return PresignedRequest{}, err
	}

	nowUTC := c.now().UTC()
	lenStr := strconv.FormatInt(in.ContentLength, 10)
	signedURL := c.presignURL(http.MethodPut, in.Key, nowUTC, ttl, map[string]string{
		"content-length": lenStr,
		"content-type":   rawCT,
	})

	hdrs := make(http.Header, 2)
	hdrs.Set("Content-Type", rawCT)
	hdrs.Set("Content-Length", lenStr)

	return PresignedRequest{
		Method:    http.MethodPut,
		URL:       signedURL,
		Headers:   hdrs,
		ExpiresAt: nowUTC.Add(ttl),
	}, nil
}

// PresignGet generates an AWS SigV4 query-authenticated GET URL for downloading key within ttl.
func (c *Client) PresignGet(ctx context.Context, key string, ttl time.Duration) (req PresignedRequest, err error) {
	ctx, span, finish := c.startOperation(ctx, "blob.presign_get", "presign_get", trace.SpanKindInternal)
	defer func() { finish(ctx, span, err) }()

	if err = validateObjectKey(key); err != nil {
		return PresignedRequest{}, err
	}
	resolvedTTL, err := c.resolvePresignTTL(ttl)
	if err != nil {
		return PresignedRequest{}, err
	}

	nowUTC := c.now().UTC()
	signedURL := c.presignURL(http.MethodGet, key, nowUTC, resolvedTTL, nil)

	return PresignedRequest{
		Method:    http.MethodGet,
		URL:       signedURL,
		Headers:   make(http.Header),
		ExpiresAt: nowUTC.Add(resolvedTTL),
	}, nil
}

// HeadObject fetches object metadata from the internal endpoint using SigV4 header authentication.
func (c *Client) HeadObject(ctx context.Context, key string) (info ObjectInfo, err error) {
	ctx, span, finish := c.startOperation(ctx, "blob.head", "head", trace.SpanKindClient)
	defer func() { finish(ctx, span, err) }()

	if err = validateObjectKey(key); err != nil {
		return ObjectInfo{}, err
	}

	httpReq, err := c.newSignedRequest(ctx, http.MethodHead, key, c.now().UTC())
	if err != nil {
		return ObjectInfo{}, apperr.Wrap(err, apperr.KindInternal, CodeUpstreamFailed, "failed to construct head object request")
	}

	resp, doErr := c.httpClient.Do(httpReq) // #nosec G704 -- target endpoint is validated startup configuration, never user-supplied URL
	if doErr != nil {
		return ObjectInfo{}, apperr.Wrap(doErr, apperr.KindDependency, CodeUpstreamFailed, "object storage head request failed").WithRetryable(true)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
		contentLen := max(resp.ContentLength, 0)
		if rawLen := strings.TrimSpace(resp.Header.Get("Content-Length")); rawLen != "" {
			if parsed, pErr := strconv.ParseInt(rawLen, 10, 64); pErr == nil && parsed >= 0 {
				contentLen = parsed
			}
		}
		var lastMod time.Time
		if rawMod := strings.TrimSpace(resp.Header.Get("Last-Modified")); rawMod != "" {
			if parsedMod, mErr := http.ParseTime(rawMod); mErr == nil {
				lastMod = parsedMod.UTC()
			}
		}
		return ObjectInfo{
			Key:           key,
			ContentLength: contentLen,
			ContentType:   strings.TrimSpace(resp.Header.Get("Content-Type")),
			ETag:          strings.Trim(strings.TrimSpace(resp.Header.Get("ETag")), `"`),
			LastModified:  lastMod,
		}, nil
	case http.StatusNotFound:
		return ObjectInfo{}, apperr.New(apperr.KindNotFound, CodeObjectNotFound, "object not found")
	case http.StatusUnauthorized, http.StatusForbidden:
		return ObjectInfo{}, apperr.New(apperr.KindPermissionDenied, CodeAccessDenied, "object storage access denied")
	default:
		cause := fmt.Errorf("unexpected status %d", resp.StatusCode)
		return ObjectInfo{}, apperr.Wrap(cause, apperr.KindDependency, CodeUpstreamFailed, "object storage head returned unexpected status").WithRetryable(true)
	}
}

// DeleteObject deletes key from the internal endpoint using SigV4 header authentication.
func (c *Client) DeleteObject(ctx context.Context, key string) (err error) {
	ctx, span, finish := c.startOperation(ctx, "blob.delete", "delete", trace.SpanKindClient)
	defer func() { finish(ctx, span, err) }()

	if err = validateObjectKey(key); err != nil {
		return err
	}

	httpReq, err := c.newSignedRequest(ctx, http.MethodDelete, key, c.now().UTC())
	if err != nil {
		return apperr.Wrap(err, apperr.KindInternal, CodeUpstreamFailed, "failed to construct delete object request")
	}

	resp, doErr := c.httpClient.Do(httpReq) // #nosec G704 -- target endpoint is validated startup configuration, never user-supplied URL
	if doErr != nil {
		return apperr.Wrap(doErr, apperr.KindDependency, CodeUpstreamFailed, "object storage delete request failed").WithRetryable(true)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return apperr.New(apperr.KindNotFound, CodeObjectNotFound, "object not found")
	case http.StatusUnauthorized, http.StatusForbidden:
		return apperr.New(apperr.KindPermissionDenied, CodeAccessDenied, "object storage access denied")
	default:
		cause := fmt.Errorf("unexpected status %d", resp.StatusCode)
		return apperr.Wrap(cause, apperr.KindDependency, CodeUpstreamFailed, "object storage delete returned unexpected status").WithRetryable(true)
	}
}

func (c *Client) startOperation(
	ctx context.Context,
	spanName string,
	opName string,
	kind trace.SpanKind,
) (context.Context, trace.Span, func(context.Context, trace.Span, error)) {
	if ctx == nil {
		ctx = context.Background()
	}
	baseAttrs := []attribute.KeyValue{
		attribute.String("blob.operation", opName),
		attribute.String("blob.bucket", c.bucket),
	}
	start := time.Now()
	spanCtx, span := c.tracer.Start(
		ctx,
		spanName,
		trace.WithSpanKind(kind),
		trace.WithAttributes(baseAttrs...),
	)

	finish := func(endCtx context.Context, sp trace.Span, opErr error) {
		durSeconds := time.Since(start).Seconds()
		statusVal := "ok"
		if opErr != nil {
			statusVal = "error"
			sp.RecordError(opErr)
			sp.SetStatus(codes.Error, "blob_operation_failed")
		}
		sp.End()

		metricOpt := metric.WithAttributes(
			attribute.String("blob.operation", opName),
			attribute.String("blob.bucket", c.bucket),
			attribute.String("blob.status", statusVal),
		)
		if c.durationHist != nil {
			c.durationHist.Record(endCtx, durSeconds, metricOpt)
		}
		if c.opCounter != nil {
			c.opCounter.Add(endCtx, 1, metricOpt)
		}
	}
	return spanCtx, span, finish
}

func (c *Client) resolvePresignTTL(ttl time.Duration) (time.Duration, error) {
	if ttl == 0 {
		ttl = c.cfg.DefaultPresignTTL
	}
	if ttl < time.Second || ttl > c.cfg.MaxPresignTTL || ttl > maxSigV4TTL {
		return 0, apperr.New(apperr.KindInvalidInput, CodeInvalidPresignTTL, "presign ttl is outside allowed bounds")
	}
	return ttl.Truncate(time.Second), nil
}

func (c *Client) isContentTypeAllowed(normCT string) bool {
	if len(c.allowedContentTypes) == 0 {
		return true
	}
	for _, allowed := range c.allowedContentTypes {
		if allowed == "*/*" || allowed == normCT {
			return true
		}
		if prefix, ok := strings.CutSuffix(allowed, "/*"); ok {
			if strings.HasPrefix(normCT, prefix+"/") {
				return true
			}
		}
	}
	return false
}

type targetObjectURL struct {
	scheme        string
	authorityHost string // Host[:port] for URL
	canonicalHost string // Host[:nonDefaultPort] for Host header & SigV4
	rawPath       string // Unencoded leading-slash path
	canonicalURI  string // RFC 3986 path-encoded URI
}

func (c *Client) buildTargetURL(base *url.URL, key string) targetObjectURL {
	var authorityHost, rawPath string
	if c.cfg.UsePathStyle {
		authorityHost = base.Host
		rawPath = joinCleanObjectPath(base.Path, c.bucket, key)
	} else {
		authorityHost = c.bucket + "." + base.Host
		rawPath = joinCleanObjectPath(base.Path, key)
	}
	return targetObjectURL{
		scheme:        base.Scheme,
		authorityHost: authorityHost,
		canonicalHost: canonicalHostHeader(base.Scheme, authorityHost),
		rawPath:       rawPath,
		canonicalURI:  uriEncodePath(rawPath),
	}
}

func (c *Client) presignURL(
	method string,
	key string,
	nowUTC time.Time,
	ttl time.Duration,
	extraSignedHeaders map[string]string,
) string {
	target := c.buildTargetURL(c.publicBase, key)
	amzDate := nowUTC.Format("20060102T150405Z")
	dateShort := nowUTC.Format("20060102")
	scope := dateShort + "/" + c.region + "/" + sigV4Service + "/" + sigV4Terminator
	expiresSec := strconv.FormatInt(int64(ttl/time.Second), 10)

	headers := make(map[string]string, len(extraSignedHeaders)+1)
	for k, v := range extraSignedHeaders {
		headers[strings.ToLower(strings.TrimSpace(k))] = trimHeaderWhitespace(v)
	}
	headers["host"] = target.canonicalHost

	canonicalHdrs, signedHdrs := formatCanonicalHeaders(headers)

	queryPairs := [][2]string{
		{"X-Amz-Algorithm", sigV4Algorithm},
		{"X-Amz-Credential", c.accessKeyID + "/" + scope},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", expiresSec},
		{"X-Amz-SignedHeaders", signedHdrs},
	}
	canonicalQuery := encodeCanonicalQuery(queryPairs)

	canonicalReq := strings.Join([]string{
		method,
		target.canonicalURI,
		canonicalQuery,
		canonicalHdrs,
		signedHdrs,
		unsignedPayload,
	}, "\n")

	sig := computeSigV4(c.secretAccessKey, dateShort, c.region, sigV4Service, amzDate, scope, canonicalReq)
	finalQuery := canonicalQuery + "&X-Amz-Signature=" + sig
	return target.scheme + "://" + target.authorityHost + target.canonicalURI + "?" + finalQuery
}

func (c *Client) newSignedRequest(ctx context.Context, method, key string, nowUTC time.Time) (*http.Request, error) {
	target := c.buildTargetURL(c.internalBase, key)
	amzDate := nowUTC.Format("20060102T150405Z")
	dateShort := nowUTC.Format("20060102")
	scope := dateShort + "/" + c.region + "/" + sigV4Service + "/" + sigV4Terminator

	headers := map[string]string{
		"host":                 target.canonicalHost,
		"x-amz-content-sha256": emptyPayloadHash,
		"x-amz-date":           amzDate,
	}
	canonicalHdrs, signedHdrs := formatCanonicalHeaders(headers)

	canonicalReq := strings.Join([]string{
		method,
		target.canonicalURI,
		"",
		canonicalHdrs,
		signedHdrs,
		emptyPayloadHash,
	}, "\n")

	sig := computeSigV4(c.secretAccessKey, dateShort, c.region, sigV4Service, amzDate, scope, canonicalReq)
	authHeader := fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm,
		c.accessKeyID,
		scope,
		signedHdrs,
		sig,
	)

	fullURL := target.scheme + "://" + target.authorityHost + target.canonicalURI
	req, err := http.NewRequestWithContext(ctx, method, fullURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.URL.Path = target.rawPath
	req.URL.RawPath = target.canonicalURI
	req.Host = target.canonicalHost
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", emptyPayloadHash)
	req.Header.Set("Authorization", authHeader)
	return req, nil
}

func computeSigV4(secret, dateShort, region, service, amzDate, scope, canonicalRequest string) string {
	reqDigest := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(reqDigest[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secret), dateShort)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, sigV4Terminator)
	sig := hmacSHA256(kSigning, stringToSign)
	return hex.EncodeToString(sig)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func formatCanonicalHeaders(headers map[string]string) (canonicalHeaders, signedHeaders string) {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var ch strings.Builder
	for _, k := range keys {
		ch.WriteString(k)
		ch.WriteByte(':')
		ch.WriteString(headers[k])
		ch.WriteByte('\n')
	}
	return ch.String(), strings.Join(keys, ";")
}

func encodeCanonicalQuery(pairs [][2]string) string {
	encoded := make([][2]string, len(pairs))
	for i, kv := range pairs {
		encoded[i] = [2]string{uriEncode(kv[0], true), uriEncode(kv[1], true)}
	}
	slices.SortFunc(encoded, func(a, b [2]string) int {
		if c := strings.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return strings.Compare(a[1], b[1])
	})

	var sb strings.Builder
	for i, kv := range encoded {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(kv[0])
		sb.WriteByte('=')
		sb.WriteString(kv[1])
	}
	return sb.String()
}

const upperHex = "0123456789ABCDEF"

func uriEncodePath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	return uriEncode(rawPath, false)
}

// uriEncode implements AWS SigV4 RFC 3986 percent-encoding (uppercase hex, %20 for space).
func uriEncode(input string, encodeSlash bool) string {
	var sb strings.Builder
	sb.Grow(len(input))
	for i := range len(input) {
		b := input[i]
		isUnreserved := (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || b == '~'
		if isUnreserved || (b == '/' && !encodeSlash) {
			sb.WriteByte(b)
			continue
		}
		sb.WriteByte('%')
		sb.WriteByte(upperHex[b>>4])
		sb.WriteByte(upperHex[b&0x0f])
	}
	return sb.String()
}

func trimHeaderWhitespace(val string) string {
	fields := strings.Fields(strings.TrimSpace(val))
	return strings.Join(fields, " ")
}

func joinCleanObjectPath(parts ...string) string {
	var segs []string
	for _, p := range parts {
		trimmed := strings.Trim(p, "/")
		if trimmed != "" {
			segs = append(segs, trimmed)
		}
	}
	if len(segs) == 0 {
		return "/"
	}
	return "/" + strings.Join(segs, "/")
}

func canonicalHostHeader(scheme, hostPort string) string {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return strings.ToLower(hostPort)
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		if strings.ContainsRune(host, ':') {
			return "[" + strings.ToLower(host) + "]"
		}
		return strings.ToLower(host)
	}
	if strings.ContainsRune(host, ':') {
		return "[" + strings.ToLower(host) + "]:" + port
	}
	return strings.ToLower(host) + ":" + port
}

func parseBaseEndpoint(field, raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("storage: %s is required", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("storage: invalid %s %q", field, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("storage: %s must use http:// or https:// scheme, got %q", field, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("storage: %s must not contain credentials, query, or fragment", field)
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

func validateObjectKey(key string) error {
	if key == "" || len(key) > maxObjectKeyLen || !utf8.ValidString(key) {
		return apperr.New(apperr.KindInvalidInput, CodeInvalidKey, "object key must be valid non-empty UTF-8 <= 1024 bytes")
	}
	if strings.HasPrefix(key, "/") || strings.HasPrefix(key, `\`) || strings.HasSuffix(key, "/") {
		return apperr.New(apperr.KindInvalidInput, CodeInvalidKey, "object key must not start or end with a slash")
	}
	for i := range len(key) {
		b := key[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return apperr.New(apperr.KindInvalidInput, CodeInvalidKey, "object key contains forbidden control or backslash characters")
		}
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return apperr.New(apperr.KindInvalidInput, CodeInvalidKey, "object key must not contain empty or traversal path segments")
		}
	}
	return nil
}

func normalizeMediaType(raw string) string {
	base, _, _ := strings.Cut(raw, ";")
	return strings.ToLower(strings.TrimSpace(base))
}

func isSafeScopeToken(s string) bool {
	for i := range len(s) {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
		if !ok {
			return false
		}
	}
	return len(s) > 0
}

func isValidBucketName(bucket string) bool {
	if len(bucket) < 1 || len(bucket) > 63 || bucket == "." || bucket == ".." || strings.Contains(bucket, "..") {
		return false
	}
	for i := range len(bucket) {
		b := bucket[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
		if !ok {
			return false
		}
	}
	return true
}
