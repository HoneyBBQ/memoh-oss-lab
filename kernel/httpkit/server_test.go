package httpkit_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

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

func TestRunServersEmitsLifecycleStructuredLogs(t *testing.T) {
	t.Parallel()

	srvCfg := httpkit.DefaultServerConfig("127.0.0.1:0")
	srvCfg.DrainDelay = time.Millisecond
	srvCfg.ShutdownTimeout = time.Second

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)

	ctx, cancel := context.WithCancel(t.Context())
	var drained bool
	errCh := make(chan error, 1)
	go func() {
		errCh <- httpkit.RunServers(ctx, logger, func() { drained = true }, httpkit.ManagedServer{
			Name:   "public",
			Config: srvCfg,
			Server: httpkit.NewHTTPServer(srvCfg, http.NewServeMux(), false),
		})
	}()

	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("RunServers returned error: %v", err)
	}
	if !drained {
		t.Fatal("expected onDrain callback to be invoked")
	}

	dec := jsontext.NewDecoder(strings.NewReader(logBuf.String()))
	var msgs []string
	for {
		var rec struct {
			Msg string `json:"msg"`
		}
		if err := json.UnmarshalDecode(dec, &rec); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode lifecycle log: %v", err)
		}
		msgs = append(msgs, rec.Msg)
	}
	for _, want := range []string{"http_server_listening", "http_server_draining", "http_server_stopped"} {
		if !slices.Contains(msgs, want) {
			t.Fatalf("expected lifecycle log %q in %v (raw: %s)", want, msgs, logBuf.String())
		}
	}
}
