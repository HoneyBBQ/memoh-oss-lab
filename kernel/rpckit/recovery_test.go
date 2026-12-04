package rpckit_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/protobuf/types/known/wrapperspb"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type rpcErrorSink struct {
	mu     sync.Mutex
	events []telemetry.ErrorEventSummary
}

func (s *rpcErrorSink) SendErrorEvent(ev telemetry.ErrorEventSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *rpcErrorSink) snapshot() []telemetry.ErrorEventSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.ErrorEventSummary, len(s.events))
	copy(out, s.events)
	return out
}

func TestInternalRPCDoubleInterceptor500ReportsExactlyOnce(t *testing.T) {
	sink := &rpcErrorSink{}
	rtTel, err := telemetry.SetupWithWriter(t.Context(), t.Output(), telemetry.DefaultConfig("internal-rpc"), telemetry.WithErrorSink(sink))
	if err != nil {
		t.Fatalf("SetupWithWriter failed: %v", err)
	}
	t.Cleanup(func() { _ = rtTel.Shutdown(context.WithoutCancel(t.Context())) })

	recorder := &spanRecorder{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorder))
	mp := sdkmetric.NewMeterProvider()
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	sd := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"InternalDedupeService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL},
		[]methodSpec{
			{
				name: "Fail500",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
			},
		},
	)
	const prefix = "/testrpc.v1.InternalDedupeService/"

	otelIC, err := rpckit.NewOTelInterceptor(true, otelconnect.WithTracerProvider(tp), otelconnect.WithMeterProvider(mp))
	if err != nil {
		t.Fatalf("NewOTelInterceptor failed: %v", err)
	}
	secret := config.NewSecret("internal-test-secret-1234")
	reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL, otelIC, rpckit.NewInternalServerInterceptor(secret))
	reg.Use(rpckit.NewAuthInterceptor(reg))

	router := httpkit.NewRouter()
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		mux := http.NewServeMux()
		mux.Handle(prefix+"Fail500", connect.NewUnaryHandler(
			prefix+"Fail500",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				return nil, apperr.Wrap(errors.New("pg primary down"), apperr.KindInternal, "iam.db_down", "database unavailable")
			},
			opts...,
		))
		return prefix, mux
	})

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, 0)
	srv := httptest.NewTestServer(t, httpkit.InternalEdgeMiddleware(router, logger))
	srv.Start()

	cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"Fail500")
	req := connect.NewRequest(wrapperspb.String("ping"))
	req.Header().Set("X-Memoh-Internal-Token", secret.ExposeSecret())
	callCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	_, callErr := cli.CallUnary(callCtx, req)
	if connect.CodeOf(callErr) != connect.CodeInternal {
		t.Fatalf("code = %v, want internal (%v)", connect.CodeOf(callErr), callErr)
	}
	for _, wantField := range []string{
		`"rpc_procedure":"` + prefix + `Fail500"`,
		`"rpc_plane":"PLANE_INTERNAL"`,
		`"plane":"internal"`,
		`"credential_kind":"internal_token"`,
	} {
		if !strings.Contains(logBuf.String(), wantField) {
			t.Fatalf("expected %s in internal WideEvent log, got: %s", wantField, logBuf.String())
		}
	}

	events := sink.snapshot()
	if len(events) != 1 {
		t.Fatalf("captured Sentry events on :19090 500 = %d, want EXACTLY 1 (got %+v)", len(events), events)
	}
	if events[0].Mechanism != "memoh.apperr" || !strings.Contains(events[0].Message, "pg primary down") {
		t.Fatalf("unexpected event payload: %+v", events[0])
	}
	if events[0].TraceID == "" {
		t.Fatal("expected trace_id correlation on :19090 500 Sentry event")
	}
}

func TestRecoveryInterceptorUnaryStreamingAndAbortPassthrough(t *testing.T) {
	sink := &rpcErrorSink{}
	rtTel, err := telemetry.SetupWithWriter(t.Context(), t.Output(), telemetry.DefaultConfig("rpc-panic"), telemetry.WithErrorSink(sink))
	if err != nil {
		t.Fatalf("SetupWithWriter failed: %v", err)
	}
	t.Cleanup(func() { _ = rtTel.Shutdown(context.WithoutCancel(t.Context())) })

	sd := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"PanicService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
		[]methodSpec{
			{
				name: "UnaryPanic",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
			{
				name:            "StreamMidPanic",
				rule:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
				serverStreaming: true,
			},
			{
				name: "UnaryAbort",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
		},
	)
	const prefix = "/testrpc.v1.PanicService/"

	reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	router := httpkit.NewRouter()
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		mux := http.NewServeMux()
		mux.Handle(prefix+"UnaryPanic", connect.NewUnaryHandler(
			prefix+"UnaryPanic",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				panic("unary kaboom")
			},
			opts...,
		))
		mux.Handle(prefix+"StreamMidPanic", connect.NewServerStreamHandler(
			prefix+"StreamMidPanic",
			func(_ context.Context, _ *connect.Request[wrapperspb.StringValue], stream *connect.ServerStream[wrapperspb.StringValue]) error {
				if sendErr := stream.Send(wrapperspb.String("first-frame")); sendErr != nil {
					return sendErr
				}
				panic("stream mid kaboom")
			},
			opts...,
		))
		mux.Handle(prefix+"UnaryAbort", connect.NewUnaryHandler(
			prefix+"UnaryAbort",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				panic(http.ErrAbortHandler)
			},
			opts...,
		))
		return prefix, mux
	})

	srv := httptest.NewTestServer(t, httpkit.InternalEdgeMiddleware(router, nil))
	srv.Start()

	// 1. Unary panic returns sanitized internal *connect.Error + 1 Sentry panic event.
	unaryCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"UnaryPanic")
	_, uErr := unaryCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("go")))
	if connect.CodeOf(uErr) != connect.CodeInternal {
		t.Fatalf("UnaryPanic code = %v, want internal", connect.CodeOf(uErr))
	}
	if strings.Contains(uErr.Error(), "unary kaboom") {
		t.Fatalf("UnaryPanic leaked panic string to client: %v", uErr)
	}
	ed, ok := rpckit.ExtractErrorDetail(uErr)
	if !ok || ed.GetCode() != apperr.CodeInternalError {
		t.Fatalf("expected ErrorDetail on recovered unary panic, got ok=%v ed=%+v", ok, ed)
	}

	// 2. Streaming mid-stream panic receives first frame, then sanitized EndStreamResponse internal error + 1 Sentry panic event.
	streamCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"StreamMidPanic")
	st, sErr := streamCli.CallServerStream(t.Context(), connect.NewRequest(wrapperspb.String("go")))
	if sErr != nil {
		t.Fatalf("CallServerStream failed early: %v", sErr)
	}
	var gotFirst string
	if st.Receive() {
		gotFirst = st.Msg().GetValue()
	}
	for st.Receive() {
	}
	streamEndErr := st.Err()
	_ = st.Close()
	if gotFirst != "first-frame" {
		t.Fatalf("expected first-frame before panic, got %q", gotFirst)
	}
	if connect.CodeOf(streamEndErr) != connect.CodeInternal {
		t.Fatalf("StreamMidPanic end error code = %v, want internal (%v)", connect.CodeOf(streamEndErr), streamEndErr)
	}

	// 3. Verify http.ErrAbortHandler re-panics cleanly through NewRecoveryInterceptor.
	var abortRec any
	func() {
		defer func() { abortRec = recover() }()
		ic := rpckit.NewRecoveryInterceptor()
		wrapped := ic.WrapUnary(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) {
			panic(http.ErrAbortHandler)
		})
		_, _ = wrapped(t.Context(), connect.NewRequest(wrapperspb.String("abort")))
	}()
	if !httpkit.IsAbortHandlerPanic(abortRec) {
		t.Fatalf("expected http.ErrAbortHandler passthrough, got %v", abortRec)
	}

	events := sink.snapshot()
	if len(events) != 2 {
		t.Fatalf("captured Sentry events = %d, want 2 (1 unary panic + 1 stream panic)", len(events))
	}
	for i, ev := range events {
		if ev.Level != "fatal" || ev.Mechanism != "memoh.panic" || ev.Handled {
			t.Fatalf("event[%d] unexpected: %+v", i, ev)
		}
	}

	// 4. Verify enrichConnectError passes ce.Unwrap() to RecordErrorTelemetry.
	wrappedCause := errors.New("raw connect inner cause")
	_ = rpckit.ToConnectError(t.Context(), connect.NewError(connect.CodeInternal, wrappedCause))
	eventsAfter := sink.snapshot()
	if len(eventsAfter) != 3 || !strings.Contains(eventsAfter[2].Message, "raw connect inner cause") {
		t.Fatalf("expected enrichConnectError to preserve ce.Unwrap(), got %+v", eventsAfter)
	}
}
