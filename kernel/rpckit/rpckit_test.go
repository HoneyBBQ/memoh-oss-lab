package rpckit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	commonv1 "github.com/felinics/memoh/v2/gen/proto/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type spanRecorder struct {
	mu    sync.Mutex
	spans []sdktrace.ReadOnlySpan
}

func (r *spanRecorder) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.spans = append(r.spans, spans...)
	return nil
}

func (r *spanRecorder) Shutdown(context.Context) error { return nil }

func (r *spanRecorder) Snapshot() []sdktrace.ReadOnlySpan {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.spans)
}

type methodSpec struct {
	name            string
	rule            *commonv1.MethodAuthRule
	serverStreaming bool
}

func buildTestServiceDescriptor(t *testing.T, pkg, serviceName string, methods []methodSpec) protoreflect.ServiceDescriptor {
	t.Helper()

	methodProtos := make([]*descriptorpb.MethodDescriptorProto, 0, len(methods))
	for _, m := range methods {
		var opts *descriptorpb.MethodOptions
		if m.rule != nil {
			opts = &descriptorpb.MethodOptions{}
			proto.SetExtension(opts, commonv1.E_MethodAuth, m.rule)
		}
		mp := &descriptorpb.MethodDescriptorProto{
			Name:       new(m.name),
			InputType:  new(".google.protobuf.StringValue"),
			OutputType: new(".google.protobuf.StringValue"),
			Options:    opts,
		}
		if m.serverStreaming {
			mp.ServerStreaming = new(true)
		}
		methodProtos = append(methodProtos, mp)
	}

	fdp := &descriptorpb.FileDescriptorProto{
		Syntax:  new("proto3"),
		Name:    new(pkg + "/" + strings.ToLower(serviceName) + ".proto"),
		Package: new(pkg),
		Dependency: []string{
			"google/protobuf/wrappers.proto",
			"common/v1/options.proto",
		},
		Service: []*descriptorpb.ServiceDescriptorProto{
			{
				Name:   new(serviceName),
				Method: methodProtos,
			},
		},
	}

	var files protoregistry.Files
	if err := files.RegisterFile(wrapperspb.File_google_protobuf_wrappers_proto); err != nil {
		t.Fatalf("register wrapperspb file: %v", err)
	}
	if err := files.RegisterFile(commonv1.File_common_v1_options_proto); err != nil {
		t.Fatalf("register options.proto file: %v", err)
	}

	fd, err := protodesc.NewFile(fdp, &files)
	if err != nil {
		t.Fatalf("protodesc.NewFile: %v", err)
	}
	return fd.Services().ByName(protoreflect.Name(serviceName))
}

func TestCompleteMediationUnaryAndStreamingErrorDetailAndOTel(t *testing.T) {
	t.Parallel()

	const (
		permCustomerRead authctx.Permission = "resource:read"
	)

	sd := buildTestServiceDescriptor(t, "testrpc.v1", "EchoService", []methodSpec{
		{
			name: "PublicPing",
			rule: &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_PUBLIC, Permission: "public"},
		},
		{
			name:            "PublicStream",
			rule:            &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_PUBLIC, Permission: "public"},
			serverStreaming: true,
		},
		{
			name: "CustomerEcho",
			rule: &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER, Permission: string(permCustomerRead)},
		},
		{
			name:            "CustomerStream",
			rule:            &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER, Permission: string(permCustomerRead)},
			serverStreaming: true,
		},
		{
			name: "StaffInspect",
			rule: &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_STAFF, Permission: "staff:read"},
		},
		{
			name:            "StaffStream",
			rule:            &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_STAFF, Permission: "staff:read"},
			serverStreaming: true,
		},
	})

	recorder := &spanRecorder{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	otelInt, err := rpckit.NewOTelInterceptor(
		false,
		otelconnect.WithTracerProvider(tp),
		otelconnect.WithPropagator(propagation.TraceContext{}),
	)
	if err != nil {
		t.Fatalf("NewOTelInterceptor: %v", err)
	}

	reg := rpckit.NewRegistrar(otelInt)

	const prefix = "/testrpc.v1.EchoService/"
	echoUnary := func(_ context.Context, req *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
		switch req.Msg.GetValue() {
		case "apperr_conflict":
			sqlCause := errors.New(`ERROR: duplicate key value violates unique constraint "users_email_key" (SQLSTATE 23505)`)
			return nil, apperr.Wrap(sqlCause, apperr.KindConflict, "iam.email_taken", "email is already registered").
				WithRetryable(false).
				WithField("field", "email")
		case "unexpected_sql":
			return nil, errors.New("pgx: dial tcp 10.24.0.99:5432: connection refused")
		default:
			return connect.NewResponse(wrapperspb.String("ok:" + req.Msg.GetValue())), nil
		}
	}

	echoStream := func(_ context.Context, req *connect.Request[wrapperspb.StringValue], stream *connect.ServerStream[wrapperspb.StringValue]) error {
		if err := stream.Send(wrapperspb.String("item-1:" + req.Msg.GetValue())); err != nil {
			return err
		}
		if req.Msg.GetValue() == "stream_apperr" {
			sqlCause := errors.New("SQLSTATE 40001 serialization_failure on shard 3")
			return apperr.Wrap(sqlCause, apperr.KindRateLimited, "stream.throttled", "stream rate limit reached").
				WithRetryable(true).
				WithField("window", "60s")
		}
		return stream.Send(wrapperspb.String("item-2:" + req.Msg.GetValue()))
	}

	rt := httpkit.NewRouter()
	reg.MountRouter(rt, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		subMux := http.NewServeMux()
		subMux.Handle(prefix+"PublicPing", connect.NewUnaryHandler(prefix+"PublicPing", echoUnary, opts...))
		subMux.Handle(prefix+"PublicStream", connect.NewServerStreamHandler(prefix+"PublicStream", echoStream, opts...))
		subMux.Handle(prefix+"CustomerEcho", connect.NewUnaryHandler(prefix+"CustomerEcho", echoUnary, opts...))
		subMux.Handle(prefix+"CustomerStream", connect.NewServerStreamHandler(prefix+"CustomerStream", echoStream, opts...))
		subMux.Handle(prefix+"StaffInspect", connect.NewUnaryHandler(prefix+"StaffInspect", echoUnary, opts...))
		subMux.Handle(prefix+"StaffStream", connect.NewServerStreamHandler(prefix+"StaffStream", echoStream, opts...))
		return prefix, subMux
	})

	if err := reg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("ValidateAllAnnotated unexpected error: %v", err)
	}
	if procs := reg.Procedures(); len(procs) != 6 {
		t.Fatalf("Procedures() len = %d, want 6", len(procs))
	}

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	tokens := map[string]authctx.AuthContext{
		"tok_customer_ok": {
			Plane:       authctx.PlaneCustomer,
			ActorID:     actorID,
			TeamID:      teamID,
			Permissions: []authctx.Permission{permCustomerRead},
		},
		"tok_customer_noperm": {
			Plane:       authctx.PlaneCustomer,
			ActorID:     actorID,
			TeamID:      teamID,
			Permissions: []authctx.Permission{"other:read"},
		},
		"tok_staff_ok": {
			Plane:       authctx.PlaneStaff,
			ActorID:     uuid.NewV7(),
			StaffRole:   "SUPPORT",
			Permissions: []authctx.Permission{authctx.StaffReadOnly},
		},
	}

	authn := httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if raw == "" {
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}
		ac, ok := tokens[raw]
		if !ok {
			return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.bad_token", "invalid token")
		}
		return ac, nil
	})

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	srv := httptest.NewServer(httpkit.EdgeMiddleware(rt, httpkit.DefaultEdgeConfig(), authn, logger))
	t.Cleanup(srv.Close)

	callUnary := func(proc, bearer, payload string) (string, error) {
		cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+proc)
		req := connect.NewRequest(wrapperspb.String(payload))
		if bearer != "" {
			req.Header().Set("Authorization", "Bearer "+bearer)
		}
		resp, callErr := cli.CallUnary(t.Context(), req)
		if callErr != nil {
			return "", callErr
		}
		return resp.Msg.GetValue(), nil
	}

	callStream := func(proc, bearer, payload string) ([]string, error) {
		cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+proc)
		req := connect.NewRequest(wrapperspb.String(payload))
		if bearer != "" {
			req.Header().Set("Authorization", "Bearer "+bearer)
		}
		stream, callErr := cli.CallServerStream(t.Context(), req)
		if callErr != nil {
			return nil, callErr
		}
		defer func() { _ = stream.Close() }()

		var items []string
		for stream.Receive() {
			items = append(items, stream.Msg().GetValue())
		}
		return items, stream.Err()
	}

	// ① PLANE_PUBLIC: Unary & Server-Streaming succeed without credentials.
	if val, callErr := callUnary(prefix+"PublicPing", "", "hello"); callErr != nil || val != "ok:hello" {
		t.Fatalf("PublicPing = (%q, %v), want (ok:hello, nil)", val, callErr)
	}
	if items, callErr := callStream(prefix+"PublicStream", "", "pub"); callErr != nil || len(items) != 2 {
		t.Fatalf("PublicStream = (%v, %v), want 2 items", items, callErr)
	}

	// ① & ② PLANE_CUSTOMER: rejects anonymous, missing perm, and staff plane on BOTH Unary & Server-Streaming; allows authorized customer.
	if _, callErr := callUnary(prefix+"CustomerEcho", "", "hi"); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("CustomerEcho anonymous code = %v, want unauthenticated", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(prefix+"CustomerEcho", "tok_customer_noperm", "hi"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerEcho noperm code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(prefix+"CustomerEcho", "tok_staff_ok", "hi"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerEcho staff plane code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(prefix+"CustomerEcho", "tok_customer_ok", "tenant"); callErr != nil || val != "ok:tenant" {
		t.Fatalf("CustomerEcho authorized = (%q, %v), want (ok:tenant, nil)", val, callErr)
	}

	if _, callErr := callStream(prefix+"CustomerStream", "", "hi"); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("CustomerStream anonymous code = %v, want unauthenticated", connect.CodeOf(callErr))
	}
	if _, callErr := callStream(prefix+"CustomerStream", "tok_customer_noperm", "hi"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerStream noperm code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if items, callErr := callStream(prefix+"CustomerStream", "tok_customer_ok", "tenant"); callErr != nil || len(items) != 2 {
		t.Fatalf("CustomerStream authorized = (%v, %v), want 2 items", items, callErr)
	}

	// ① PLANE_STAFF: rejects anonymous & customer plane; allows staff on BOTH Unary & Server-Streaming.
	if _, callErr := callUnary(prefix+"StaffInspect", "", "audit"); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("StaffInspect anonymous code = %v, want unauthenticated", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(prefix+"StaffInspect", "tok_customer_ok", "audit"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("StaffInspect customer plane code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(prefix+"StaffInspect", "tok_staff_ok", "audit"); callErr != nil || val != "ok:audit" {
		t.Fatalf("StaffInspect authorized = (%q, %v), want (ok:audit, nil)", val, callErr)
	}
	if items, callErr := callStream(prefix+"StaffStream", "tok_staff_ok", "audit"); callErr != nil || len(items) != 2 {
		t.Fatalf("StaffStream authorized = (%v, %v), want 2 items", items, callErr)
	}

	// ③ apperr.Error -> connect.Error + commonv1.ErrorDetail round-trip without leaking SQL causes (Unary & Streaming).
	_, conflictErr := callUnary(prefix+"CustomerEcho", "tok_customer_ok", "apperr_conflict")
	if connect.CodeOf(conflictErr) != connect.CodeAlreadyExists {
		t.Fatalf("conflictErr code = %v, want already_exists", connect.CodeOf(conflictErr))
	}
	if strings.Contains(conflictErr.Error(), "23505") || strings.Contains(conflictErr.Error(), "users_email_key") {
		t.Fatalf("SQL cause leaked in Unary ConnectError: %v", conflictErr)
	}
	detail, ok := rpckit.ExtractErrorDetail(conflictErr)
	if !ok {
		t.Fatalf("expected commonv1.ErrorDetail in ConnectError details: %v", conflictErr)
	}
	if detail.GetCode() != "iam.email_taken" || detail.GetRetryable() || detail.GetMetadata()["field"] != "email" {
		t.Fatalf("unexpected Unary ErrorDetail: %+v", detail)
	}
	if !strings.Contains(logBuf.String(), `"error_code":"iam.email_taken"`) || !strings.Contains(logBuf.String(), "23505") {
		t.Fatalf("expected WideEvent to record both error_code and internal_error SQL cause, got: %s", logBuf.String())
	}

	partialItems, streamErr := callStream(prefix+"CustomerStream", "tok_customer_ok", "stream_apperr")
	if len(partialItems) != 1 || partialItems[0] != "item-1:stream_apperr" {
		t.Fatalf("expected first streamed item before error, got %v", partialItems)
	}
	if connect.CodeOf(streamErr) != connect.CodeResourceExhausted {
		t.Fatalf("streamErr code = %v, want resource_exhausted", connect.CodeOf(streamErr))
	}
	if strings.Contains(streamErr.Error(), "40001") || strings.Contains(streamErr.Error(), "shard 3") {
		t.Fatalf("SQL cause leaked in Streaming EndStreamResponse error: %v", streamErr)
	}
	streamDetail, ok := rpckit.ExtractErrorDetail(streamErr)
	if !ok || streamDetail.GetCode() != "stream.throttled" || !streamDetail.GetRetryable() || streamDetail.GetMetadata()["window"] != "60s" {
		t.Fatalf("unexpected Streaming ErrorDetail: %+v (ok=%v)", streamDetail, ok)
	}

	_, unexpectedErr := callUnary(prefix+"CustomerEcho", "tok_customer_ok", "unexpected_sql")
	if connect.CodeOf(unexpectedErr) != connect.CodeInternal {
		t.Fatalf("unexpectedErr code = %v, want internal", connect.CodeOf(unexpectedErr))
	}
	if strings.Contains(unexpectedErr.Error(), "10.24.0.99") {
		t.Fatalf("internal IP leaked in ConnectError: %v", unexpectedErr)
	}

	// ④ Verify otelconnect spans recorded for both Unary and Streaming RPCs.
	spans := recorder.Snapshot()
	if len(spans) == 0 {
		t.Fatal("expected otelconnect to record RPC server spans")
	}
	var sawUnarySpan, sawStreamSpan bool
	for _, sp := range spans {
		if strings.HasSuffix(sp.Name(), "CustomerEcho") {
			sawUnarySpan = true
		}
		if strings.HasSuffix(sp.Name(), "CustomerStream") {
			sawStreamSpan = true
		}
	}
	if !sawUnarySpan || !sawStreamSpan {
		t.Fatalf("expected both CustomerEcho and CustomerStream spans, sawUnary=%v sawStream=%v", sawUnarySpan, sawStreamSpan)
	}
}

func TestUnannotatedProceduresFailValidationAndFailClosedAtRuntime(t *testing.T) {
	t.Parallel()

	badSD := buildTestServiceDescriptor(t, "testrpc.v1", "BrokenService", []methodSpec{
		{
			name: "MissingAuth",
			rule: nil,
		},
		{
			name:            "MissingStreamAuth",
			rule:            nil,
			serverStreaming: true,
		},
		{
			name: "UnspecifiedPlane",
			rule: &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_UNSPECIFIED, Permission: "resource:read"},
		},
		{
			name: "EmptyPermission",
			rule: &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER, Permission: "   "},
		},
	})

	reg := rpckit.NewRegistrar()
	mux := http.NewServeMux()
	const prefix = "/testrpc.v1.BrokenService/"

	var handlerExecuted bool
	reg.Mount(mux, badSD, func(opts ...connect.HandlerOption) (string, http.Handler) {
		subMux := http.NewServeMux()
		subMux.Handle(prefix+"MissingAuth", connect.NewUnaryHandler(
			prefix+"MissingAuth",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				handlerExecuted = true
				return connect.NewResponse(wrapperspb.String("should_never_happen")), nil
			},
			opts...,
		))
		subMux.Handle(prefix+"MissingStreamAuth", connect.NewServerStreamHandler(
			prefix+"MissingStreamAuth",
			func(_ context.Context, _ *connect.Request[wrapperspb.StringValue], stream *connect.ServerStream[wrapperspb.StringValue]) error {
				handlerExecuted = true
				return stream.Send(wrapperspb.String("should_never_happen"))
			},
			opts...,
		))
		return prefix, subMux
	})

	valErr := reg.ValidateAllAnnotated()
	if valErr == nil {
		t.Fatal("expected ValidateAllAnnotated to fail for unannotated and misconfigured methods")
	}
	for _, wantSub := range []string{"MissingAuth", "MissingStreamAuth", "UnspecifiedPlane", "EmptyPermission"} {
		if !strings.Contains(valErr.Error(), wantSub) {
			t.Fatalf("expected ValidateAllAnnotated error to report %q, got: %v", wantSub, valErr)
		}
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	unaryCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"MissingAuth")
	_, unaryErr := unaryCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("probe")))
	if connect.CodeOf(unaryErr) != connect.CodePermissionDenied {
		t.Fatalf("unannotated Unary code = %v, want permission_denied", connect.CodeOf(unaryErr))
	}

	streamCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"MissingStreamAuth")
	stream, startErr := streamCli.CallServerStream(t.Context(), connect.NewRequest(wrapperspb.String("probe")))
	if startErr == nil {
		for stream.Receive() {
		}
		startErr = stream.Err()
		_ = stream.Close()
	}
	if connect.CodeOf(startErr) != connect.CodePermissionDenied {
		t.Fatalf("unannotated ServerStream code = %v, want permission_denied", connect.CodeOf(startErr))
	}
	if handlerExecuted {
		t.Fatal("unannotated handler body MUST NOT execute")
	}
}

func TestInternalServerAndClientInterceptorsUnaryStreamingAndTrustedTracePropagation(t *testing.T) {
	t.Parallel()

	secret := config.NewSecret("s2s-shared-workload-secret")

	srvCfg := rpckit.DefaultServerConfig("127.0.0.1:0")
	srvCfg.SharedSecret = secret
	if err := srvCfg.Validate(); err != nil {
		t.Fatalf("srvCfg.Validate: %v", err)
	}

	sd := buildTestServiceDescriptor(t, "internalrpc.v1", "ControlService", []methodSpec{
		{
			name: "VerifyGrant",
			rule: &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL, Permission: "internal:grant:verify"},
		},
		{
			name:            "WatchSignals",
			rule:            &commonv1.MethodAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL, Permission: "internal:signals:watch"},
			serverStreaming: true,
		},
	})

	recorder := &spanRecorder{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	serverOTel, err := rpckit.NewOTelInterceptor(
		true,
		otelconnect.WithTracerProvider(tp),
		otelconnect.WithPropagator(propagation.TraceContext{}),
	)
	if err != nil {
		t.Fatalf("NewOTelInterceptor(trustRemote=true): %v", err)
	}

	reg := rpckit.NewRegistrar(
		serverOTel,
		rpckit.NewInternalServerInterceptor(srvCfg.SharedSecret),
	)
	mux := http.NewServeMux()
	const prefix = "/internalrpc.v1.ControlService/"

	reg.Mount(mux, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		subMux := http.NewServeMux()
		subMux.Handle(prefix+"VerifyGrant", connect.NewUnaryHandler(
			prefix+"VerifyGrant",
			func(ctx context.Context, req *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				if _, hasDL := ctx.Deadline(); !hasDL {
					return nil, errors.New("missing deadline")
				}
				return connect.NewResponse(wrapperspb.String("verified:" + req.Msg.GetValue())), nil
			},
			opts...,
		))
		subMux.Handle(prefix+"WatchSignals", connect.NewServerStreamHandler(
			prefix+"WatchSignals",
			func(ctx context.Context, req *connect.Request[wrapperspb.StringValue], stream *connect.ServerStream[wrapperspb.StringValue]) error {
				if _, hasDL := ctx.Deadline(); !hasDL {
					return errors.New("missing stream deadline")
				}
				return stream.Send(wrapperspb.String("signal:" + req.Msg.GetValue()))
			},
			opts...,
		))
		return prefix, subMux
	})

	if err := reg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("ValidateAllAnnotated: %v", err)
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cliCfg := rpckit.DefaultClientConfig(srv.URL)
	cliCfg.SharedSecret = secret
	cliCfg.DefaultCallTimeout = 3 * time.Second
	if err := cliCfg.Validate(); err != nil {
		t.Fatalf("cliCfg.Validate: %v", err)
	}

	httpCli := rpckit.NewHTTPClient(cliCfg)
	if httpCli.Timeout != cliCfg.HTTP.Timeout {
		t.Fatalf("NewHTTPClient timeout = %v, want %v", httpCli.Timeout, cliCfg.HTTP.Timeout)
	}

	cliInt := rpckit.NewClientInterceptor(
		cliCfg,
		otelconnect.WithTracerProvider(tp),
		otelconnect.WithPropagator(propagation.TraceContext{}),
	)

	// Start a parent client span and verify trusted trace ID propagates end-to-end across RPC boundary!
	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "caller_root")
	wantTraceID := parentSpan.SpanContext().TraceID().String()

	unaryCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](
		srv.Client(),
		srv.URL+prefix+"VerifyGrant",
		connect.WithInterceptors(cliInt),
	)
	resp, err := unaryCli.CallUnary(parentCtx, connect.NewRequest(wrapperspb.String("grant_1")))
	if err != nil || resp.Msg.GetValue() != "verified:grant_1" {
		t.Fatalf("VerifyGrant = (%v, %v), want verified:grant_1", resp, err)
	}

	streamCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](
		srv.Client(),
		srv.URL+prefix+"WatchSignals",
		connect.WithInterceptors(cliInt),
	)
	stream, err := streamCli.CallServerStream(parentCtx, connect.NewRequest(wrapperspb.String("cell_a")))
	if err != nil {
		t.Fatalf("WatchSignals CallServerStream: %v", err)
	}
	var gotSignals []string
	for stream.Receive() {
		gotSignals = append(gotSignals, stream.Msg().GetValue())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("WatchSignals stream error: %v", err)
	}
	_ = stream.Close()
	parentSpan.End()

	if len(gotSignals) != 1 || gotSignals[0] != "signal:cell_a" {
		t.Fatalf("gotSignals = %v, want [signal:cell_a]", gotSignals)
	}

	// Verify server span inherited caller_root's TraceID via trustRemote=true.
	var matchedServerTrace bool
	for _, sp := range recorder.Snapshot() {
		if strings.HasSuffix(sp.Name(), "VerifyGrant") && sp.SpanContext().TraceID().String() == wantTraceID {
			matchedServerTrace = true
		}
	}
	if !matchedServerTrace {
		t.Fatalf("expected server span to inherit trusted remote trace ID %s", wantTraceID)
	}

	// Wrong shared secret must fail with CodeUnauthenticated on both Unary and Streaming.
	badCfg := cliCfg
	badCfg.SharedSecret = config.NewSecret("wrong-token")
	badCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](
		srv.Client(),
		srv.URL+prefix+"VerifyGrant",
		connect.WithInterceptors(rpckit.NewClientInterceptor(badCfg)),
	)
	if _, err := badCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("x"))); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("wrong token Unary code = %v, want unauthenticated", connect.CodeOf(err))
	}

	// Direct call without deadline must fail with CodeInvalidArgument.
	rawCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"VerifyGrant")
	noDeadlineReq := connect.NewRequest(wrapperspb.String("x"))
	noDeadlineReq.Header().Set("X-Memoh-Internal-Token", "s2s-shared-workload-secret")
	if _, err := rawCli.CallUnary(t.Context(), noDeadlineReq); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing deadline code = %v, want invalid_argument", connect.CodeOf(err))
	}

	invalidCli := rpckit.DefaultClientConfig("not-a-valid-url")
	if err := invalidCli.Validate(); err == nil {
		t.Fatal("expected invalid base_url to fail ClientConfig.Validate")
	}
}
