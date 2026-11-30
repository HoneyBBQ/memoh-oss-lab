package storage_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/storage"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestAWSSigV4CanonicalPresignVector(t *testing.T) {
	t.Parallel()

	// Official AWS S3 Signature Version 4 documentation vector:
	// GET https://examplebucket.s3.amazonaws.com/test.txt at 2013-05-24T00:00:00Z, Expires=86400.
	fixedTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	cfg := storage.DefaultConfig()
	cfg.Endpoint = "https://s3.amazonaws.com"
	cfg.Region = "us-east-1"
	cfg.Bucket = "examplebucket"
	cfg.AccessKeyID = "AKIAIOSFODNN7EXAMPLE"
	cfg.SecretAccessKey = config.NewSecret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	cfg.UsePathStyle = false
	cfg.DefaultPresignTTL = 15 * time.Minute
	cfg.MaxPresignTTL = 48 * time.Hour

	client, err := storage.New(cfg, storage.WithClock(func() time.Time { return fixedTime }))
	if err != nil {
		t.Fatalf("storage.New failed: %v", err)
	}

	presigned, err := client.PresignGet(t.Context(), "test.txt", 24*time.Hour)
	if err != nil {
		t.Fatalf("PresignGet failed: %v", err)
	}

	const wantURL = "https://examplebucket.s3.amazonaws.com/test.txt?" +
		"X-Amz-Algorithm=AWS4-HMAC-SHA256&" +
		"X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&" +
		"X-Amz-Date=20130524T000000Z&" +
		"X-Amz-Expires=86400&" +
		"X-Amz-SignedHeaders=host&" +
		"X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"

	if presigned.URL != wantURL {
		t.Fatalf("PresignGet URL mismatch:\n got: %s\nwant: %s", presigned.URL, wantURL)
	}
	if presigned.Method != http.MethodGet {
		t.Fatalf("Method = %q, want GET", presigned.Method)
	}
	if !presigned.ExpiresAt.Equal(fixedTime.Add(24 * time.Hour)) {
		t.Fatalf("ExpiresAt = %v, want %v", presigned.ExpiresAt, fixedTime.Add(24*time.Hour))
	}
}

func TestConfigValidatePresignGuardrailsAndPublicEndpointOverride(t *testing.T) {
	t.Parallel()

	badCfg := storage.DefaultConfig()
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected Validate to fail when endpoint/bucket/credentials are missing")
	}

	cfg := storage.DefaultConfig()
	cfg.Endpoint = "http://minio.internal:9000"
	cfg.PublicEndpoint = "https://files.example.com"
	cfg.Region = "auto"
	cfg.Bucket = "team-assets"
	cfg.AccessKeyID = "minioadmin"
	cfg.SecretAccessKey = config.NewSecret("super-secret-storage-key")
	cfg.UsePathStyle = true
	cfg.MaxUploadBytes = 1024
	cfg.MaxPresignTTL = 30 * time.Minute
	cfg.DefaultPresignTTL = 10 * time.Minute
	cfg.AllowedContentTypes = []string{"image/png", "application/pdf", "audio/*"}

	if formatted := fmt.Sprintf("%+v", cfg); strings.Contains(formatted, "super-secret-storage-key") {
		t.Fatalf("SecretAccessKey leaked in fmt output: %s", formatted)
	}

	fixedNow := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	client, err := storage.New(cfg, storage.WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("storage.New failed: %v", err)
	}

	// 1. Reject traversal and malformed object keys.
	badKeys := []string{
		"",
		"/leading/slash.png",
		"trailing/slash/",
		"double//slash.png",
		"teams/../etc/passwd",
		"teams/./file.png",
		`teams\backslash.png`,
		"teams/null\x00byte.png",
	}
	for _, badKey := range badKeys {
		_, putErr := client.PresignPut(t.Context(), storage.PresignPutInput{
			Key:           badKey,
			ContentType:   "image/png",
			ContentLength: 128,
		})
		assertAppErrCode(t, putErr, apperr.KindInvalidInput, storage.CodeInvalidKey)
	}

	// 2. Reject ContentLength <= 0 and ContentLength > MaxUploadBytes (1024).
	_, zeroLenErr := client.PresignPut(t.Context(), storage.PresignPutInput{
		Key:           "teams/t1/avatar.png",
		ContentType:   "image/png",
		ContentLength: 0,
	})
	assertAppErrCode(t, zeroLenErr, apperr.KindInvalidInput, storage.CodeInvalidContentLength)

	_, oversizeErr := client.PresignPut(t.Context(), storage.PresignPutInput{
		Key:           "teams/t1/avatar.png",
		ContentType:   "image/png",
		ContentLength: 1025,
	})
	assertAppErrCode(t, oversizeErr, apperr.KindInvalidInput, storage.CodeUploadTooLarge)

	// 3. Reject disallowed Content-Type (e.g. text/html XSS payload).
	_, badCTErr := client.PresignPut(t.Context(), storage.PresignPutInput{
		Key:           "teams/t1/xss.html",
		ContentType:   "text/html; charset=utf-8",
		ContentLength: 256,
	})
	assertAppErrCode(t, badCTErr, apperr.KindInvalidInput, storage.CodeUnsupportedContentType)

	// 4. Reject TTL > MaxPresignTTL.
	_, badTTLErr := client.PresignPut(t.Context(), storage.PresignPutInput{
		Key:           "teams/t1/avatar.png",
		ContentType:   "image/png",
		ContentLength: 256,
		TTL:           time.Hour,
	})
	assertAppErrCode(t, badTTLErr, apperr.KindInvalidInput, storage.CodeInvalidPresignTTL)

	// 5. Valid PresignPut uses PublicEndpoint, path-style bucket, RFC 3986 space encoding (%20, not +),
	// and signs content-length;content-type;host.
	putReq, err := client.PresignPut(t.Context(), storage.PresignPutInput{
		Key:           "teams/t1/voice note (1).ogg",
		ContentType:   "audio/ogg",
		ContentLength: 512,
	})
	if err != nil {
		t.Fatalf("valid PresignPut failed: %v", err)
	}
	if !strings.HasPrefix(putReq.URL, "https://files.example.com/team-assets/teams/t1/voice%20note%20%281%29.ogg?") {
		t.Fatalf("unexpected PresignPut URL prefix: %s", putReq.URL)
	}
	parsedPut, err := url.Parse(putReq.URL)
	if err != nil {
		t.Fatalf("url.Parse(putReq.URL): %v", err)
	}
	if gotSH := parsedPut.Query().Get("X-Amz-SignedHeaders"); gotSH != "content-length;content-type;host" {
		t.Fatalf("X-Amz-SignedHeaders = %q, want content-length;content-type;host", gotSH)
	}
	if gotExp := parsedPut.Query().Get("X-Amz-Expires"); gotExp != "600" {
		t.Fatalf("default X-Amz-Expires = %q, want 600", gotExp)
	}
	if putReq.Headers.Get("Content-Type") != "audio/ogg" || putReq.Headers.Get("Content-Length") != "512" {
		t.Fatalf("unexpected required upload headers: %v", putReq.Headers)
	}
}

func TestHeadObjectDeleteObjectSigV4ServerVerificationAndOTel(t *testing.T) {
	t.Parallel()

	const (
		accessKey = "AKIA_LOCAL_TEST"
		secretKey = "s3_secret_signing_key_test_only"
		region    = "ap-northeast-1"
		bucket    = "blobs"
	)
	fixedNow := time.Date(2026, 11, 30, 12, 30, 45, 0, time.UTC)
	lastMod := time.Date(2026, 11, 29, 8, 15, 0, 0, time.UTC)

	objects := map[string]struct {
		contentType string
		size        int64
		etag        string
	}{
		"teams/tm_01/secret-object-key-999.pdf": {
			contentType: "application/pdf",
			size:        4096,
			etag:        `"9b2cf535f27731c974343645a3985328"`,
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifyIncomingSigV4Header(r, accessKey, secretKey, region) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/blobs/teams/tm_01/trigger-503" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		prefix := "/" + bucket + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, prefix)

		switch r.Method {
		case http.MethodHead:
			obj, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", obj.contentType)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", obj.size))
			w.Header().Set("ETag", obj.etag)
			w.Header().Set("Last-Modified", lastMod.Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			if _, ok := objects[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(telemetry.NewAllowlistExporter(memExp)))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	cfg := storage.DefaultConfig()
	cfg.Endpoint = srv.URL
	cfg.Region = region
	cfg.Bucket = bucket
	cfg.AccessKeyID = accessKey
	cfg.SecretAccessKey = config.NewSecret(secretKey)
	cfg.UsePathStyle = true

	client, err := storage.New(
		cfg,
		storage.WithClock(func() time.Time { return fixedNow }),
		storage.WithTracerProvider(tp),
		storage.WithMeterProvider(mp),
	)
	if err != nil {
		t.Fatalf("storage.New failed: %v", err)
	}

	const sensitiveKey = "teams/tm_01/secret-object-key-999.pdf"

	// 1. PresignPut & PresignGet
	if _, err := client.PresignPut(t.Context(), storage.PresignPutInput{
		Key:           sensitiveKey,
		ContentType:   "application/pdf",
		ContentLength: 4096,
	}); err != nil {
		t.Fatalf("PresignPut failed: %v", err)
	}
	if _, err := client.PresignGet(t.Context(), sensitiveKey, 5*time.Minute); err != nil {
		t.Fatalf("PresignGet failed: %v", err)
	}

	// 2. HeadObject (200 OK)
	info, err := client.HeadObject(t.Context(), sensitiveKey)
	if err != nil {
		t.Fatalf("HeadObject failed: %v", err)
	}
	if info.ContentLength != 4096 ||
		info.ContentType != "application/pdf" ||
		info.ETag != "9b2cf535f27731c974343645a3985328" ||
		!info.LastModified.Equal(lastMod) {
		t.Fatalf("unexpected ObjectInfo: %+v", info)
	}

	// 3. DeleteObject (204 No Content), followed by HeadObject -> 404 NotFound
	if err := client.DeleteObject(t.Context(), sensitiveKey); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}
	_, notFoundErr := client.HeadObject(t.Context(), sensitiveKey)
	assertAppErrCode(t, notFoundErr, apperr.KindNotFound, storage.CodeObjectNotFound)

	// 4. Upstream 503 maps to retryable KindDependency
	_, depErr := client.HeadObject(t.Context(), "teams/tm_01/trigger-503")
	assertAppErrCode(t, depErr, apperr.KindDependency, storage.CodeUpstreamFailed)
	if ae, ok := errors.AsType[*apperr.Error](depErr); !ok || !ae.Retryable {
		t.Fatalf("expected retryable apperr on 503, got %+v", depErr)
	}

	// 5. Verify OTel spans and privacy: blob.operation & blob.bucket preserved, object keys & signatures NEVER leaked!
	spans := memExp.GetSpans()
	seenSpanNames := make(map[string]bool)
	var sawErrorSpan bool
	for _, sp := range spans {
		seenSpanNames[sp.Name] = true
		if sp.Status.Code == codes.Error {
			sawErrorSpan = true
		}
		for _, kv := range sp.Attributes {
			valStr := kv.Value.String()
			if strings.Contains(valStr, "secret-object-key-999") || strings.Contains(valStr, "X-Amz-Signature") || strings.Contains(valStr, secretKey) {
				t.Fatalf("span %q attribute %s leaked sensitive key/signature: %s", sp.Name, kv.Key, valStr)
			}
		}
	}
	for _, wantSpan := range []string{"blob.presign_put", "blob.presign_get", "blob.head", "blob.delete"} {
		if !seenSpanNames[wantSpan] {
			t.Errorf("missing expected OTel span %q in %v", wantSpan, seenSpanNames)
		}
	}
	if !sawErrorSpan {
		t.Fatal("expected error status on failed HeadObject spans")
	}

	// 6. Verify blob.operation.duration and blob.operation.total metrics!
	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	var sawDuration, sawTotal bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "blob.operation.duration":
				sawDuration = true
			case "blob.operation.total":
				sawTotal = true
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok || len(sum.DataPoints) == 0 {
					t.Fatalf("expected non-empty Sum[int64] on blob.operation.total, got %T", m.Data)
				}
				for _, dp := range sum.DataPoints {
					if bkt, exists := dp.Attributes.Value(attribute.Key("blob.bucket")); !exists || bkt.AsString() != bucket {
						t.Fatalf("expected blob.bucket=%s on metric, got %v", bucket, dp.Attributes)
					}
				}
			}
		}
	}
	if !sawDuration || !sawTotal {
		t.Fatalf("expected blob.operation.duration (%v) and blob.operation.total (%v) metrics", sawDuration, sawTotal)
	}
}

func assertAppErrCode(t *testing.T, err error, wantKind apperr.Kind, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s (%v), got nil", wantCode, wantKind)
	}
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok {
		t.Fatalf("expected *apperr.Error, got %T: %v", err, err)
	}
	if ae.Kind != wantKind || ae.Code != wantCode {
		t.Fatalf("apperr = (%v, %q), want (%v, %q)", ae.Kind, ae.Code, wantKind, wantCode)
	}
}

func verifyIncomingSigV4Header(r *http.Request, wantAccessKey, secretKey, wantRegion string) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}

	parts := make(map[string]string)
	for field := range strings.SplitSeq(strings.TrimPrefix(auth, prefix), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
		if ok {
			parts[k] = v
		}
	}

	amzDate := r.Header.Get("X-Amz-Date")
	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if len(amzDate) < 8 || payloadHash == "" {
		return false
	}
	dateShort := amzDate[:8]
	wantScope := dateShort + "/" + wantRegion + "/s3/aws4_request"
	if parts["Credential"] != wantAccessKey+"/"+wantScope {
		return false
	}

	signedHeaderNames := strings.Split(parts["SignedHeaders"], ";")
	if !slices.Contains(signedHeaderNames, "host") ||
		!slices.Contains(signedHeaderNames, "x-amz-date") ||
		!slices.Contains(signedHeaderNames, "x-amz-content-sha256") {
		return false
	}

	var canonicalHdrs strings.Builder
	for _, h := range signedHeaderNames {
		val := strings.TrimSpace(r.Header.Get(h))
		if h == "host" {
			val = r.Host
		}
		canonicalHdrs.WriteString(h)
		canonicalHdrs.WriteByte(':')
		canonicalHdrs.WriteString(val)
		canonicalHdrs.WriteByte('\n')
	}

	uriPath := r.URL.EscapedPath()
	if uriPath == "" {
		uriPath = "/"
	}
	canonicalReq := strings.Join([]string{
		r.Method,
		uriPath,
		"",
		canonicalHdrs.String(),
		parts["SignedHeaders"],
		payloadHash,
	}, "\n")

	reqSum := sha256.Sum256([]byte(canonicalReq))
	strToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		wantScope,
		hex.EncodeToString(reqSum[:]),
	}, "\n")

	macStep := func(key []byte, msg string) []byte {
		m := hmac.New(sha256.New, key)
		_, _ = m.Write([]byte(msg))
		return m.Sum(nil)
	}
	kDate := macStep([]byte("AWS4"+secretKey), dateShort)
	kRegion := macStep(kDate, wantRegion)
	kService := macStep(kRegion, "s3")
	kSigning := macStep(kService, "aws4_request")
	wantSig := hex.EncodeToString(macStep(kSigning, strToSign))
	return hmac.Equal([]byte(parts["Signature"]), []byte(wantSig))
}
