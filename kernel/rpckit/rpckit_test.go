package rpckit_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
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

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type (
	spanRecorder struct {
		mu    sync.Mutex
		spans []sdktrace.ReadOnlySpan
	}

	methodSpec struct {
		name            string
		rule            *commonv1.MethodAuthRule
		serverStreaming bool
	}
)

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

func buildTestServiceDescriptor(
	t *testing.T,
	pkg, serviceName string,
	svcRule *commonv1.ServiceAuthRule,
	methods []methodSpec,
) protoreflect.ServiceDescriptor {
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

	var svcOpts *descriptorpb.ServiceOptions
	if svcRule != nil {
		svcOpts = &descriptorpb.ServiceOptions{}
		proto.SetExtension(svcOpts, commonv1.E_ServiceAuth, svcRule)
	}

	optionsFile := commonv1.E_MethodAuth.TypeDescriptor().ParentFile()

	fdp := &descriptorpb.FileDescriptorProto{
		Syntax:  new("proto3"),
		Name:    new(pkg + "/" + strings.ToLower(serviceName) + ".proto"),
		Package: new(pkg),
		Dependency: []string{
			"google/protobuf/wrappers.proto",
			optionsFile.Path(),
		},
		Service: []*descriptorpb.ServiceDescriptorProto{
			{
				Name:    new(serviceName),
				Method:  methodProtos,
				Options: svcOpts,
			},
		},
	}

	var files protoregistry.Files
	if err := files.RegisterFile(wrapperspb.File_google_protobuf_wrappers_proto); err != nil {
		t.Fatalf("register wrapperspb file: %v", err)
	}
	if err := files.RegisterFile(optionsFile); err != nil {
		t.Fatalf("register options.proto file: %v", err)
	}

	fd, err := protodesc.NewFile(fdp, &files)
	if err != nil {
		t.Fatalf("protodesc.NewFile: %v", err)
	}
	return fd.Services().ByName(protoreflect.Name(serviceName))
}

func TestNewRegistrarPanicsOnUnspecifiedPlane(t *testing.T) {
	t.Parallel()

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected NewRegistrar(PLANE_UNSPECIFIED) to panic")
		}
	}()
	_ = rpckit.NewRegistrar(commonv1.Plane_PLANE_UNSPECIFIED)
}

func TestCompleteMediationUnaryAndStreamingErrorDetailAndOTel(t *testing.T) {
	t.Parallel()

	const (
		permCustomerRead   authctx.Permission = "resource:read"
		permCustomerDelete authctx.Permission = "resource:delete"
		permAccountRead    authctx.Permission = "iam:self:read"
	)

	custSD := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"EchoService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
		[]methodSpec{
			{
				name: "PublicPing",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
			{
				name:            "PublicStream",
				rule:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
				serverStreaming: true,
			},
			{
				name: "AccountSessionOnly",
				rule: &commonv1.MethodAuthRule{
					Auth:  commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED,
					Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT,
				},
			},
			{
				name: "AccountMachineRead",
				rule: &commonv1.MethodAuthRule{
					Auth:         commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED,
					Scope:        commonv1.AuthScope_AUTH_SCOPE_ACCOUNT,
					AllowMachine: true,
					Permission:   string(permAccountRead),
				},
			},
			{
				name: "CustomerEcho",
				rule: &commonv1.MethodAuthRule{
					Auth:         commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED,
					Scope:        commonv1.AuthScope_AUTH_SCOPE_TEAM,
					AllowMachine: true,
					Permission:   string(permCustomerRead),
				},
			},
			{
				name: "CustomerHumanTeamDelete",
				rule: &commonv1.MethodAuthRule{
					Auth:       commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED,
					Scope:      commonv1.AuthScope_AUTH_SCOPE_TEAM,
					Permission: string(permCustomerDelete),
				},
			},
			{
				name:            "CustomerStream",
				rule:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM, AllowMachine: true, Permission: string(permCustomerRead)},
				serverStreaming: true,
			},
		},
	)

	staffSD := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"AdminEchoService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_STAFF},
		[]methodSpec{
			{
				name: "StaffPublicLogin",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
			{
				name: "StaffSessionOnly",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
			},
			{
				name: "StaffInspect",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: string(authctx.StaffReadOnly)},
			},
			{
				name: "StaffMutate",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: string(authctx.StaffWrite)},
			},
			{
				name:            "StaffStream",
				rule:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: string(authctx.StaffReadOnly)},
				serverStreaming: true,
			},
		},
	)

	recorder := &spanRecorder{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.WithoutCancel(t.Context())) })

	otelInt, err := rpckit.NewOTelInterceptor(
		false,
		otelconnect.WithTracerProvider(tp),
		otelconnect.WithPropagator(propagation.TraceContext{}),
	)
	if err != nil {
		t.Fatalf("NewOTelInterceptor: %v", err)
	}

	custReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER, otelInt)
	staffReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF, otelInt)
	if custReg.Plane() != commonv1.Plane_PLANE_CUSTOMER || staffReg.Plane() != commonv1.Plane_PLANE_STAFF {
		t.Fatalf("registrar planes = (%v, %v)", custReg.Plane(), staffReg.Plane())
	}

	const (
		custPrefix  = "/testrpc.v1.EchoService/"
		staffPrefix = "/testrpc.v1.AdminEchoService/"
	)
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

	custRT := httpkit.NewRouter()
	custReg.MountRouter(custRT, custSD, func(opts ...connect.HandlerOption) (string, http.Handler) {
		subMux := http.NewServeMux()
		subMux.Handle(custPrefix+"PublicPing", connect.NewUnaryHandler(custPrefix+"PublicPing", echoUnary, opts...))
		subMux.Handle(custPrefix+"PublicStream", connect.NewServerStreamHandler(custPrefix+"PublicStream", echoStream, opts...))
		subMux.Handle(custPrefix+"AccountSessionOnly", connect.NewUnaryHandler(custPrefix+"AccountSessionOnly", echoUnary, opts...))
		subMux.Handle(custPrefix+"AccountMachineRead", connect.NewUnaryHandler(custPrefix+"AccountMachineRead", echoUnary, opts...))
		subMux.Handle(custPrefix+"CustomerEcho", connect.NewUnaryHandler(custPrefix+"CustomerEcho", echoUnary, opts...))
		subMux.Handle(custPrefix+"CustomerHumanTeamDelete", connect.NewUnaryHandler(custPrefix+"CustomerHumanTeamDelete", echoUnary, opts...))
		subMux.Handle(custPrefix+"CustomerStream", connect.NewServerStreamHandler(custPrefix+"CustomerStream", echoStream, opts...))
		return custPrefix, subMux
	})

	staffRT := httpkit.NewRouter()
	staffReg.MountRouter(staffRT, staffSD, func(opts ...connect.HandlerOption) (string, http.Handler) {
		subMux := http.NewServeMux()
		subMux.Handle(staffPrefix+"StaffPublicLogin", connect.NewUnaryHandler(staffPrefix+"StaffPublicLogin", echoUnary, opts...))
		subMux.Handle(staffPrefix+"StaffSessionOnly", connect.NewUnaryHandler(staffPrefix+"StaffSessionOnly", echoUnary, opts...))
		subMux.Handle(staffPrefix+"StaffInspect", connect.NewUnaryHandler(staffPrefix+"StaffInspect", echoUnary, opts...))
		subMux.Handle(staffPrefix+"StaffMutate", connect.NewUnaryHandler(staffPrefix+"StaffMutate", echoUnary, opts...))
		subMux.Handle(staffPrefix+"StaffStream", connect.NewServerStreamHandler(staffPrefix+"StaffStream", echoStream, opts...))
		return staffPrefix, subMux
	})

	if err := custReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("custReg.ValidateAllAnnotated unexpected error: %v", err)
	}
	if err := staffReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("staffReg.ValidateAllAnnotated unexpected error: %v", err)
	}
	if procs := custReg.Procedures(); len(procs) != 7 {
		t.Fatalf("custReg.Procedures() len = %d, want 7", len(procs))
	}
	if procs := staffReg.Procedures(); len(procs) != 5 {
		t.Fatalf("staffReg.Procedures() len = %d, want 5", len(procs))
	}

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	tokens := map[string]authctx.AuthContext{
		"tok_customer_ok": {
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			TeamID:         teamID,
			Permissions:    []authctx.Permission{permAccountRead, permCustomerRead, permCustomerDelete},
		},
		"tok_customer_noperm": {
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			TeamID:         teamID,
			Permissions:    []authctx.Permission{"other:read"},
		},
		"tok_customer_noteam": {
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			Permissions:    []authctx.Permission{permAccountRead},
		},
		"tok_customer_suspended": {
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			TeamID:         teamID,
			TeamStatus:     authctx.TeamStatusSuspended,
			Permissions:    []authctx.Permission{permCustomerRead},
		},
		"tok_machine_ok": {
			Plane:          authctx.PlaneMachine,
			CredentialKind: authctx.CredentialPAT,
			ActorID:        actorID,
			TeamID:         teamID,
			Permissions:    []authctx.Permission{permAccountRead, permCustomerRead, permCustomerDelete},
		},
		"tok_staff_noperm": {
			Plane:     authctx.PlaneStaff,
			ActorID:   uuid.NewV7(),
			StaffRole: "READONLY",
		},
		"tok_staff_read": {
			Plane:       authctx.PlaneStaff,
			ActorID:     uuid.NewV7(),
			StaffRole:   "READONLY",
			Permissions: []authctx.Permission{authctx.StaffReadOnly},
		},
		"tok_staff_write": {
			Plane:       authctx.PlaneStaff,
			ActorID:     uuid.NewV7(),
			StaffRole:   "SUPERADMIN",
			Permissions: []authctx.Permission{authctx.StaffReadOnly, authctx.StaffWrite},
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
	custSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(custRT, httpkit.DefaultEdgeConfig(), authn, logger))
	custSrv.Start()
	staffSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(staffRT, httpkit.DefaultEdgeConfig(), authn, logger))
	staffSrv.Start()

	callUnary := func(srv *httptest.Server, proc, bearer, payload string) (string, error) {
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

	callStream := func(srv *httptest.Server, proc, bearer, payload string) ([]string, error) {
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

	// ① Customer-plane AUTH_REQUIREMENT_PUBLIC: Unary & Server-Streaming succeed anonymously.
	if val, callErr := callUnary(custSrv, custPrefix+"PublicPing", "", "hello"); callErr != nil || val != "ok:hello" {
		t.Fatalf("PublicPing = (%q, %v), want (ok:hello, nil)", val, callErr)
	}
	if items, callErr := callStream(custSrv, custPrefix+"PublicStream", "", "pub"); callErr != nil || len(items) != 2 {
		t.Fatalf("PublicStream = (%v, %v), want 2 items", items, callErr)
	}

	// ② Customer-plane AUTH_SCOPE_ACCOUNT (human-only vs machine-allowed).
	if val, callErr := callUnary(custSrv, custPrefix+"AccountSessionOnly", "tok_customer_noteam", "me"); callErr != nil || val != "ok:me" {
		t.Fatalf("AccountSessionOnly customer = (%q, %v), want ok:me", val, callErr)
	}
	if _, callErr := callUnary(custSrv, custPrefix+"AccountSessionOnly", "tok_machine_ok", "me"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("AccountSessionOnly machine code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(custSrv, custPrefix+"AccountMachineRead", "tok_machine_ok", "pat"); callErr != nil || val != "ok:pat" {
		t.Fatalf("AccountMachineRead machine = (%q, %v), want ok:pat", val, callErr)
	}
	// Customer without iam:self:read MUST fail closed on AccountMachineRead (zero magic SelfRead bypass!).
	if _, callErr := callUnary(custSrv, custPrefix+"AccountMachineRead", "tok_customer_noperm", "me"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("AccountMachineRead customer without perm code = %v, want permission_denied", connect.CodeOf(callErr))
	}

	// ③ Customer-plane AUTH_SCOPE_TEAM (allow_machine=true vs allow_machine=false + suspended lifeline).
	if _, callErr := callUnary(custSrv, custPrefix+"CustomerEcho", "", "hi"); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("CustomerEcho anonymous code = %v, want unauthenticated", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_customer_noperm", "hi"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerEcho noperm code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_staff_read", "hi"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerEcho staff plane code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_machine_ok", "pat"); callErr != nil || val != "ok:pat" {
		t.Fatalf("CustomerEcho machine = (%q, %v), want ok:pat", val, callErr)
	}
	if val, callErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_customer_ok", "tenant"); callErr != nil || val != "ok:tenant" {
		t.Fatalf("CustomerEcho authorized = (%q, %v), want (ok:tenant, nil)", val, callErr)
	}
	// Human-only team RPC rejects machine credentials even when carrying the permission!
	if _, callErr := callUnary(custSrv, custPrefix+"CustomerHumanTeamDelete", "tok_machine_ok", "del"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerHumanTeamDelete machine code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(custSrv, custPrefix+"CustomerHumanTeamDelete", "tok_customer_ok", "del"); callErr != nil || val != "ok:del" {
		t.Fatalf("CustomerHumanTeamDelete customer = (%q, %v), want ok:del", val, callErr)
	}
	// Suspended team lifeline vs non-lifeline error code.
	if val, callErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_customer_suspended", "life"); callErr != nil || val != "ok:life" {
		t.Fatalf("CustomerEcho suspended lifeline = (%q, %v), want ok:life", val, callErr)
	}
	if _, callErr := callUnary(custSrv, custPrefix+"CustomerHumanTeamDelete", "tok_customer_suspended", "del"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerHumanTeamDelete suspended code = %v, want permission_denied", connect.CodeOf(callErr))
	} else if ed, ok := rpckit.ExtractErrorDetail(callErr); !ok || ed.GetCode() != authctx.CodeTeamSuspended {
		t.Fatalf("expected %s ErrorDetail, got %+v (ok=%v)", authctx.CodeTeamSuspended, ed, ok)
	}

	if _, callErr := callStream(custSrv, custPrefix+"CustomerStream", "", "hi"); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("CustomerStream anonymous code = %v, want unauthenticated", connect.CodeOf(callErr))
	}
	if _, callErr := callStream(custSrv, custPrefix+"CustomerStream", "tok_customer_noperm", "hi"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("CustomerStream noperm code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if items, callErr := callStream(custSrv, custPrefix+"CustomerStream", "tok_customer_ok", "tenant"); callErr != nil || len(items) != 2 {
		t.Fatalf("CustomerStream authorized = (%v, %v), want 2 items", items, callErr)
	}

	// ④ PLANE_STAFF: public login, session-only, staff:read WITHOUT perm fails closed, staff:read & staff:write enforced uniformly.
	if val, callErr := callUnary(staffSrv, staffPrefix+"StaffPublicLogin", "", "bg"); callErr != nil || val != "ok:bg" {
		t.Fatalf("StaffPublicLogin anonymous = (%q, %v), want ok:bg", val, callErr)
	}
	if val, callErr := callUnary(staffSrv, staffPrefix+"StaffSessionOnly", "tok_staff_noperm", "me"); callErr != nil || val != "ok:me" {
		t.Fatalf("StaffSessionOnly staff without perms = (%q, %v), want ok:me", val, callErr)
	}
	if _, callErr := callUnary(staffSrv, staffPrefix+"StaffInspect", "", "audit"); connect.CodeOf(callErr) != connect.CodeUnauthenticated {
		t.Fatalf("StaffInspect anonymous code = %v, want unauthenticated", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(staffSrv, staffPrefix+"StaffInspect", "tok_customer_ok", "audit"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("StaffInspect customer plane code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if _, callErr := callUnary(staffSrv, staffPrefix+"StaffInspect", "tok_staff_noperm", "audit"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("StaffInspect staff WITHOUT staff:read MUST fail closed, got %v", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(staffSrv, staffPrefix+"StaffInspect", "tok_staff_read", "audit"); callErr != nil || val != "ok:audit" {
		t.Fatalf("StaffInspect authorized = (%q, %v), want (ok:audit, nil)", val, callErr)
	}
	if _, callErr := callUnary(staffSrv, staffPrefix+"StaffMutate", "tok_staff_read", "mut"); connect.CodeOf(callErr) != connect.CodePermissionDenied {
		t.Fatalf("StaffMutate readonly staff code = %v, want permission_denied", connect.CodeOf(callErr))
	}
	if val, callErr := callUnary(staffSrv, staffPrefix+"StaffMutate", "tok_staff_write", "mut"); callErr != nil || val != "ok:mut" {
		t.Fatalf("StaffMutate write staff = (%q, %v), want ok:mut", val, callErr)
	}
	if items, callErr := callStream(staffSrv, staffPrefix+"StaffStream", "tok_staff_read", "audit"); callErr != nil || len(items) != 2 {
		t.Fatalf("StaffStream authorized = (%v, %v), want 2 items", items, callErr)
	}

	// ⑤ apperr.Error -> connect.Error + commonv1.ErrorDetail round-trip without leaking SQL causes (Unary & Streaming).
	_, conflictErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_customer_ok", "apperr_conflict")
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

	partialItems, streamErr := callStream(custSrv, custPrefix+"CustomerStream", "tok_customer_ok", "stream_apperr")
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

	_, unexpectedErr := callUnary(custSrv, custPrefix+"CustomerEcho", "tok_customer_ok", "unexpected_sql")
	if connect.CodeOf(unexpectedErr) != connect.CodeInternal {
		t.Fatalf("unexpectedErr code = %v, want internal", connect.CodeOf(unexpectedErr))
	}
	if strings.Contains(unexpectedErr.Error(), "10.24.0.99") {
		t.Fatalf("internal IP leaked in ConnectError: %v", unexpectedErr)
	}

	// ⑥ Verify otelconnect spans recorded for both Unary and Streaming RPCs.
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

func TestServiceAuthMismatchAndMissingFailClosed(t *testing.T) {
	t.Parallel()

	staffSD := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"WrongPlaneService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_STAFF},
		[]methodSpec{
			{
				name: "Ping",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
		},
	)
	noSvcAuthSD := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"MissingSvcAuthService",
		nil,
		[]methodSpec{
			{
				name: "Ping",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
		},
	)
	unspecifiedSvcSD := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"UnspecifiedSvcAuthService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_UNSPECIFIED},
		[]methodSpec{
			{
				name: "Ping",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
		},
	)

	reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	mux := http.NewServeMux()
	const wrongPrefix = "/testrpc.v1.WrongPlaneService/"
	var executed bool
	reg.Mount(mux, staffSD, func(opts ...connect.HandlerOption) (string, http.Handler) {
		sub := http.NewServeMux()
		sub.Handle(wrongPrefix+"Ping", connect.NewUnaryHandler(
			wrongPrefix+"Ping",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				executed = true
				return connect.NewResponse(wrapperspb.String("nope")), nil
			},
			opts...,
		))
		return wrongPrefix, sub
	})
	reg.Mount(nil, noSvcAuthSD, nil)
	reg.Mount(nil, unspecifiedSvcSD, nil)

	valErr := reg.ValidateAllAnnotated()
	if valErr == nil {
		t.Fatal("expected ValidateAllAnnotated to reject mismatched/missing/unspecified service_auth")
	}
	for _, want := range []string{"WrongPlaneService", "MissingSvcAuthService", "UnspecifiedSvcAuthService"} {
		if !strings.Contains(valErr.Error(), want) {
			t.Fatalf("ValidateAllAnnotated error missing %q: %v", want, valErr)
		}
	}

	srv := httptest.NewTestServer(t, mux)
	srv.Start()
	cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+wrongPrefix+"Ping")
	if _, err := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("probe"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("mismatched plane runtime code = %v, want permission_denied", connect.CodeOf(err))
	}
	if executed {
		t.Fatal("handler on mismatched plane service MUST NOT execute")
	}
}

func TestMethodAuthValidationMatrixRejectsAllInvalidCombinations(t *testing.T) {
	t.Parallel()

	t.Run("customer_plane_invalid_rules", func(t *testing.T) {
		t.Parallel()
		badSD := buildTestServiceDescriptor(
			t,
			"testrpc.v1",
			"BadCustomerService",
			&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
			[]methodSpec{
				{name: "MissingAuth", rule: nil},
				{name: "MissingStreamAuth", rule: nil, serverStreaming: true},
				{name: "UnspecifiedAuth", rule: &commonv1.MethodAuthRule{}},
				{name: "PublicWithScope", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC, Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT}},
				{name: "PublicWithMachine", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC, AllowMachine: true}},
				{name: "PublicWithPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC, Permission: "public"}},
				{name: "CustomerNoScope", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: "resource:read"}},
				{name: "AccountHumanWithPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT, Permission: "iam:self:read"}},
				{name: "AccountMachineNoPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT, AllowMachine: true}},
				{name: "AccountMachineStaffPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT, AllowMachine: true, Permission: "staff:read"}},
				{name: "AccountMachineReservedAuth", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT, AllowMachine: true, Permission: "authenticated"}},
				{name: "TeamNoPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM}},
				{name: "TeamPublicPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM, Permission: "public"}},
				{name: "TeamAuthPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM, Permission: "authenticated"}},
				{name: "TeamStaffPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM, Permission: "staff:read"}},
				{name: "WhitespacePerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM, Permission: " resource:read "}},
			},
		)

		reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
		mux := http.NewServeMux()
		const prefix = "/testrpc.v1.BadCustomerService/"
		var handlerExecuted bool
		reg.Mount(mux, badSD, func(opts ...connect.HandlerOption) (string, http.Handler) {
			sub := http.NewServeMux()
			sub.Handle(prefix+"MissingAuth", connect.NewUnaryHandler(
				prefix+"MissingAuth",
				func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
					handlerExecuted = true
					return connect.NewResponse(wrapperspb.String("never")), nil
				},
				opts...,
			))
			sub.Handle(prefix+"MissingStreamAuth", connect.NewServerStreamHandler(
				prefix+"MissingStreamAuth",
				func(_ context.Context, _ *connect.Request[wrapperspb.StringValue], stream *connect.ServerStream[wrapperspb.StringValue]) error {
					handlerExecuted = true
					return stream.Send(wrapperspb.String("never"))
				},
				opts...,
			))
			return prefix, sub
		})

		valErr := reg.ValidateAllAnnotated()
		joined, ok := errors.AsType[interface {
			error
			Unwrap() []error
		}](valErr)
		if !ok {
			t.Fatalf("expected joined annotation errors, got %v", valErr)
		}
		if len(joined.Unwrap()) != 16 {
			t.Fatalf("got %d validation errors, want 16: %v", len(joined.Unwrap()), valErr)
		}
		for _, err := range joined.Unwrap() {
			if _, ok := errors.AsType[*rpckit.ProcedureAnnotationTestError](err); !ok {
				t.Fatalf("expected ProcedureAnnotationTestError, got %T: %v", err, err)
			}
		}

		srv := httptest.NewTestServer(t, mux)
		srv.Start()

		unaryCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"MissingAuth")
		if _, err := unaryCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("probe"))); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("unannotated Unary code = %v, want permission_denied", connect.CodeOf(err))
		}
		streamCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"MissingStreamAuth")
		st, err := streamCli.CallServerStream(t.Context(), connect.NewRequest(wrapperspb.String("probe")))
		if err == nil {
			for st.Receive() {
			}
			err = st.Err()
			_ = st.Close()
		}
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("unannotated Stream code = %v, want permission_denied", connect.CodeOf(err))
		}
		if handlerExecuted {
			t.Fatal("unannotated handler body MUST NOT execute")
		}
	})

	t.Run("staff_plane_invalid_rules", func(t *testing.T) {
		t.Parallel()
		badSD := buildTestServiceDescriptor(
			t,
			"testrpc.v1",
			"BadStaffService",
			&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_STAFF},
			[]methodSpec{
				{name: "StaffWithScope", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_ACCOUNT}},
				{name: "StaffWithMachine", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, AllowMachine: true}},
				{name: "StaffNonStaffPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: "iam:team:read"}},
				{name: "StaffBarePrefix", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: "staff:"}},
			},
		)
		reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
		reg.Mount(nil, badSD, nil)
		joined, ok := errors.AsType[interface {
			error
			Unwrap() []error
		}](reg.ValidateAllAnnotated())
		if !ok || len(joined.Unwrap()) != 4 {
			t.Fatalf("expected 4 staff validation errors, got %v", reg.ValidateAllAnnotated())
		}
	})

	t.Run("internal_plane_invalid_rules", func(t *testing.T) {
		t.Parallel()
		badSD := buildTestServiceDescriptor(
			t,
			"testrpc.v1",
			"BadInternalService",
			&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL},
			[]methodSpec{
				{name: "InternalPublic", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC}},
				{name: "InternalWithScope", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Scope: commonv1.AuthScope_AUTH_SCOPE_TEAM}},
				{name: "InternalWithMachine", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, AllowMachine: true}},
				{name: "InternalWithPerm", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, Permission: "internal:run"}},
			},
		)
		reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL)
		reg.Mount(nil, badSD, nil)
		joined, ok := errors.AsType[interface {
			error
			Unwrap() []error
		}](reg.ValidateAllAnnotated())
		if !ok || len(joined.Unwrap()) != 4 {
			t.Fatalf("expected 4 internal validation errors, got %v", reg.ValidateAllAnnotated())
		}
	})
}

func TestInternalServerAndClientInterceptorsUnaryStreamingAndTrustedTracePropagation(t *testing.T) {
	t.Parallel()

	secret := config.NewSecret("s2s-shared-workload-secret")

	srvCfg := rpckit.DefaultServerConfig("127.0.0.1:0")
	srvCfg.SharedSecret = secret
	if err := srvCfg.Validate(); err != nil {
		t.Fatalf("srvCfg.Validate: %v", err)
	}

	sd := buildTestServiceDescriptor(
		t,
		"internalrpc.v1",
		"ControlService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL},
		[]methodSpec{
			{
				name: "VerifyGrant",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
			},
			{
				name:            "WatchSignals",
				rule:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
				serverStreaming: true,
			},
		},
	)

	recorder := &spanRecorder{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.WithoutCancel(t.Context())) })

	serverOTel, err := rpckit.NewOTelInterceptor(
		true,
		otelconnect.WithTracerProvider(tp),
		otelconnect.WithPropagator(propagation.TraceContext{}),
	)
	if err != nil {
		t.Fatalf("NewOTelInterceptor(trustRemote=true): %v", err)
	}

	reg := rpckit.NewRegistrar(
		commonv1.Plane_PLANE_INTERNAL,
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

	if valErr := reg.ValidateAllAnnotated(); valErr != nil {
		t.Fatalf("ValidateAllAnnotated: %v", valErr)
	}

	srv := httptest.NewTestServer(t, mux)
	srv.Start()

	cliCfg := rpckit.DefaultClientConfig(srv.URL)
	cliCfg.SharedSecret = secret
	cliCfg.DefaultCallTimeout = 3 * time.Second
	if valErr := cliCfg.Validate(); valErr != nil {
		t.Fatalf("cliCfg.Validate: %v", valErr)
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

	var matchedServerTrace bool
	for _, sp := range recorder.Snapshot() {
		if strings.HasSuffix(sp.Name(), "VerifyGrant") && sp.SpanContext().TraceID().String() == wantTraceID {
			matchedServerTrace = true
		}
	}
	if !matchedServerTrace {
		t.Fatalf("expected server span to inherit trusted remote trace ID %s", wantTraceID)
	}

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

func TestInternalPlaneFailsClosedOnEmptySecretAndRejectsPlaneMachineShortcut(t *testing.T) {
	t.Parallel()

	sd := buildTestServiceDescriptor(
		t,
		"internalrpc.v1",
		"GuardService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL},
		[]methodSpec{
			{
				name: "InternalUnary",
				rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
			},
			{
				name:            "InternalStream",
				rule:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
				serverStreaming: true,
			},
		},
	)
	const prefix = "/internalrpc.v1.GuardService/"

	emptySecretReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL, rpckit.NewInternalServerInterceptor(config.Secret{}))
	emptyMux := http.NewServeMux()
	emptySecretReg.Mount(emptyMux, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		sub := http.NewServeMux()
		sub.Handle(prefix+"InternalUnary", connect.NewUnaryHandler(
			prefix+"InternalUnary",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				return connect.NewResponse(wrapperspb.String("unexpected")), nil
			},
			opts...,
		))
		sub.Handle(prefix+"InternalStream", connect.NewServerStreamHandler(
			prefix+"InternalStream",
			func(_ context.Context, _ *connect.Request[wrapperspb.StringValue], s *connect.ServerStream[wrapperspb.StringValue]) error {
				return s.Send(wrapperspb.String("unexpected"))
			},
			opts...,
		))
		return prefix, sub
	})
	emptySrv := httptest.NewTestServer(t, emptyMux)
	emptySrv.Start()

	dlCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	uCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](emptySrv.Client(), emptySrv.URL+prefix+"InternalUnary")
	_, uErr := uCli.CallUnary(dlCtx, connect.NewRequest(wrapperspb.String("ping")))
	if connect.CodeOf(uErr) != connect.CodeUnauthenticated {
		t.Fatalf("empty secret Unary err = %v, want unauthenticated", uErr)
	}

	sCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](emptySrv.Client(), emptySrv.URL+prefix+"InternalStream")
	st, sErr := sCli.CallServerStream(dlCtx, connect.NewRequest(wrapperspb.String("ping")))
	if sErr == nil {
		for st.Receive() {
		}
		sErr = st.Err()
		_ = st.Close()
	}
	if connect.CodeOf(sErr) != connect.CodeUnauthenticated {
		t.Fatalf("empty secret Stream err = %v, want unauthenticated", sErr)
	}

	machineReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL)
	machineRt := httpkit.NewRouter()
	machineReg.MountRouter(machineRt, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		sub := http.NewServeMux()
		sub.Handle(prefix+"InternalUnary", connect.NewUnaryHandler(
			prefix+"InternalUnary",
			func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				return connect.NewResponse(wrapperspb.String("unexpected")), nil
			},
			opts...,
		))
		sub.Handle(prefix+"InternalStream", connect.NewServerStreamHandler(
			prefix+"InternalStream",
			func(_ context.Context, _ *connect.Request[wrapperspb.StringValue], s *connect.ServerStream[wrapperspb.StringValue]) error {
				return s.Send(wrapperspb.String("unexpected"))
			},
			opts...,
		))
		return prefix, sub
	})
	machineAuth := httpkit.AuthenticatorFunc(func(*http.Request) (authctx.AuthContext, error) {
		return authctx.AuthContext{
			Plane:          authctx.PlaneMachine,
			ActorID:        uuid.NewV7(),
			TeamID:         uuid.NewV7(),
			CredentialKind: authctx.CredentialTeamAPIKey,
		}, nil
	})
	machineSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(machineRt, httpkit.DefaultEdgeConfig(), machineAuth, nil))
	machineSrv.Start()

	muCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](machineSrv.Client(), machineSrv.URL+prefix+"InternalUnary")
	_, muErr := muCli.CallUnary(dlCtx, connect.NewRequest(wrapperspb.String("ping")))
	if connect.CodeOf(muErr) != connect.CodePermissionDenied {
		t.Fatalf("PlaneMachine on PLANE_INTERNAL Unary code = %v, want permission_denied", connect.CodeOf(muErr))
	}
	if ed, ok := rpckit.ExtractErrorDetail(muErr); !ok || ed.GetCode() != "auth.internal_only" {
		t.Fatalf("expected auth.internal_only ErrorDetail, got %+v (ok=%v)", ed, ok)
	}

	msCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](machineSrv.Client(), machineSrv.URL+prefix+"InternalStream")
	mst, msErr := msCli.CallServerStream(dlCtx, connect.NewRequest(wrapperspb.String("ping")))
	if msErr == nil {
		for mst.Receive() {
		}
		msErr = mst.Err()
		_ = mst.Close()
	}
	if connect.CodeOf(msErr) != connect.CodePermissionDenied {
		t.Fatalf("PlaneMachine on PLANE_INTERNAL Stream code = %v, want permission_denied", connect.CodeOf(msErr))
	}
}

func TestPreInterceptorAndCanonicalErrorDetailParity(t *testing.T) {
	t.Parallel()

	sd := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"ParityService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
		[]methodSpec{
			{name: "Echo", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC}},
		},
	)
	const prefix = "/testrpc.v1.ParityService/"

	reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	rt := httpkit.NewRouter()
	reg.MountRouter(rt, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		opts = append(opts, connect.WithReadMaxBytes(32))
		sub := http.NewServeMux()
		sub.Handle(prefix+"Echo", connect.NewUnaryHandler(
			prefix+"Echo",
			func(_ context.Context, req *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				switch req.Msg.GetValue() {
				case "soft_locked":
					return nil, apperr.New(apperr.KindSoftLocked, "billing.soft_locked", "team is soft locked")
				case "precondition":
					return nil, apperr.New(apperr.KindPrecondition, "team.invalid_state", "team cannot be modified in current state")
				case "dependency":
					return nil, apperr.New(apperr.KindDependency, "upstream.down", "upstream unavailable").WithRetryAfter(4 * time.Second)
				case "canceled":
					return nil, context.Canceled
				case "deadline":
					return nil, context.DeadlineExceeded
				case "raw_connect":
					return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("precondition failed"))
				default:
					return connect.NewResponse(wrapperspb.String("ok")), nil
				}
			},
			opts...,
		))
		return prefix, sub
	})

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(context.WithoutCancel(t.Context())) })
	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(rt, httpkit.DefaultEdgeConfig(), nil, nil, otelhttp.WithTracerProvider(tp)))
	srv.Start()

	cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"Echo", connect.WithProtoJSON())

	postJSON := func(path, contentType, body, method string) (int, []byte) {
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("X-Request-ID", "req-rpc-pre")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}

	for _, tc := range []struct {
		name       string
		path       string
		method     string
		ct         string
		body       string
		wantStatus int
		wantCode   string
	}{
		{name: "unknown_procedure_404", path: prefix + "DoesNotExist", method: http.MethodPost, ct: "application/json", body: `{}`, wantStatus: http.StatusNotFound, wantCode: "rpc.procedure_not_found"},
		{name: "wrong_method_405", path: prefix + "Echo", method: http.MethodGet, ct: "application/json", body: "", wantStatus: http.StatusMethodNotAllowed, wantCode: "http.method_not_allowed"},
		{name: "unsupported_media_415", path: prefix + "Echo", method: http.MethodPost, ct: "text/plain", body: "hi", wantStatus: http.StatusUnsupportedMediaType, wantCode: "http.unsupported_media_type"},
		{name: "malformed_json_400", path: prefix + "Echo", method: http.MethodPost, ct: "application/json", body: "{not json", wantStatus: http.StatusBadRequest, wantCode: "rpc.invalid_argument"},
		{name: "max_bytes_413", path: prefix + "Echo", method: http.MethodPost, ct: "application/json", body: `{"value":"` + strings.Repeat("x", 128) + `"}`, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "http.payload_too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusCode, raw := postJSON(tc.path, tc.ct, tc.body, tc.method)
			if statusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", statusCode, tc.wantStatus, raw)
			}
			var decoded struct {
				Details []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"details"`
			}
			if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded.Details) == 0 {
				t.Fatalf("expected Connect JSON ErrorDetail, got %q (%v)", raw, err)
			}
		})
	}

	_, softErr := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("soft_locked")))
	if ed, ok := rpckit.ExtractErrorDetail(softErr); !ok || ed.GetKind() != "soft_locked" || ed.GetHttpStatus() != http.StatusPaymentRequired || ed.GetRequestId() == "" || ed.GetTraceId() == "" {
		t.Fatalf("unexpected soft_locked ErrorDetail: %+v (ok=%v)", ed, ok)
	}

	_, depErr := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("dependency")))
	if ed, ok := rpckit.ExtractErrorDetail(depErr); !ok || connect.CodeOf(depErr) != connect.CodeUnavailable || ed.GetHttpStatus() != http.StatusServiceUnavailable || ed.GetRetryAfterMs() != 4000 || !ed.GetRetryable() {
		t.Fatalf("unexpected dependency ErrorDetail: %+v (err=%v)", ed, depErr)
	}
	ceDep, ok := errors.AsType[*connect.Error](depErr)
	if !ok || ceDep.Meta().Get("Retry-After") != "4" {
		t.Fatalf("expected Retry-After=4 on Connect error meta, got %v", depErr)
	}

	_, cancErr := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("canceled")))
	if ed, ok := rpckit.ExtractErrorDetail(cancErr); !ok || ed.GetCode() != "rpc.canceled" || ed.GetKind() != "canceled" {
		t.Fatalf("unexpected canceled ErrorDetail: %+v", ed)
	}

	_, dlErr := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("deadline")))
	if ed, ok := rpckit.ExtractErrorDetail(dlErr); !ok || ed.GetCode() != "rpc.deadline_exceeded" || ed.GetKind() != "timeout" {
		t.Fatalf("unexpected deadline ErrorDetail: %+v", ed)
	}

	_, preErr := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("precondition")))
	if connect.CodeOf(preErr) != connect.CodeFailedPrecondition {
		t.Fatalf("precondition code = %v, want failed_precondition", connect.CodeOf(preErr))
	}
	if ed, ok := rpckit.ExtractErrorDetail(preErr); !ok || ed.GetCode() != "team.invalid_state" || ed.GetKind() != "failed_precondition" || ed.GetHttpStatus() != http.StatusConflict {
		t.Fatalf("unexpected precondition ErrorDetail: %+v (ok=%v)", ed, ok)
	}

	_, rawErr := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("raw_connect")))
	if ed, ok := rpckit.ExtractErrorDetail(rawErr); !ok || ed.GetCode() != "rpc.failed_precondition" || ed.GetKind() != "failed_precondition" || ed.GetHttpStatus() != http.StatusConflict {
		t.Fatalf("expected enriched ErrorDetail on raw *connect.Error, got %+v (ok=%v)", ed, ok)
	}
}

func TestMetricsOnlyOTelInterceptorPreservesRecordingSpanAndRecordsMetrics(t *testing.T) {
	t.Parallel()

	sd := buildTestServiceDescriptor(
		t,
		"testrpc.v1",
		"EdgeSpanService",
		&commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
		[]methodSpec{
			{name: "UnaryFail", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC}},
			{name: "StreamFail", rule: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC}, serverStreaming: true},
		},
	)
	const prefix = "/testrpc.v1.EdgeSpanService/"

	recorder := &spanRecorder{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(recorder))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	otelInt, err := rpckit.NewMetricsOnlyOTelInterceptor(otelconnect.WithMeterProvider(mp))
	if err != nil {
		t.Fatalf("NewMetricsOnlyOTelInterceptor failed: %v", err)
	}

	reg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	rt := httpkit.NewRouter()
	reg.MountRouter(rt, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		opts = append(opts, connect.WithInterceptors(otelInt, rpckit.NewAuthInterceptor(reg)))
		sub := http.NewServeMux()
		sub.Handle(prefix+"UnaryFail", connect.NewUnaryHandler(
			prefix+"UnaryFail",
			func(ctx context.Context, _ *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				sp := trace.SpanFromContext(ctx)
				if !sp.IsRecording() {
					return nil, errors.New("expected recording edge span on unary ctx")
				}
				sp.AddEvent("feature_flag.evaluation", trace.WithAttributes(
					attribute.String("feature_flag.key", "exp.unary"),
					attribute.Bool("feature_flag.result.value", true),
				))
				return nil, apperr.New(apperr.KindInvalidInput, "iam.bad_input", "invalid input")
			},
			opts...,
		))
		sub.Handle(prefix+"StreamFail", connect.NewServerStreamHandler(
			prefix+"StreamFail",
			func(ctx context.Context, _ *connect.Request[wrapperspb.StringValue], stream *connect.ServerStream[wrapperspb.StringValue]) error {
				sp := trace.SpanFromContext(ctx)
				if !sp.IsRecording() {
					return errors.New("expected recording edge span on stream ctx")
				}
				sp.AddEvent("feature_flag.evaluation", trace.WithAttributes(
					attribute.String("feature_flag.key", "exp.stream"),
					attribute.Bool("feature_flag.result.value", false),
				))
				if sendErr := stream.Send(wrapperspb.String("chunk1")); sendErr != nil {
					return sendErr
				}
				return apperr.Wrap(errors.New("downstream broken pipe"), apperr.KindInternal, "stream.boom", "stream failed").WithRetryable(true)
			},
			opts...,
		))
		return prefix, sub
	})

	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		rt,
		httpkit.DefaultEdgeConfig(),
		nil,
		nil,
		otelhttp.WithTracerProvider(tp),
		otelhttp.WithMeterProvider(mp),
	))
	srv.Start()

	unaryCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"UnaryFail")
	if _, uErr := unaryCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("go"))); connect.CodeOf(uErr) != connect.CodeInvalidArgument {
		t.Fatalf("UnaryFail code = %v, want invalid_argument", connect.CodeOf(uErr))
	}

	streamCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL+prefix+"StreamFail")
	st, sErr := streamCli.CallServerStream(t.Context(), connect.NewRequest(wrapperspb.String("go")))
	if sErr == nil {
		for st.Receive() {
		}
		sErr = st.Err()
		_ = st.Close()
	}
	if connect.CodeOf(sErr) != connect.CodeInternal {
		t.Fatalf("StreamFail code = %v, want internal", connect.CodeOf(sErr))
	}

	spans := recorder.Snapshot()
	if len(spans) != 2 {
		t.Fatalf("expected exactly 2 server spans (1 unary + 1 stream), got %d", len(spans))
	}

	wantCodes := []string{"iam.bad_input", "stream.boom"}
	wantKinds := []string{"invalid_input", "internal"}
	wantFlags := []string{"exp.unary", "exp.stream"}
	for i, sp := range spans {
		if sp.Status().Code != codes.Error {
			t.Fatalf("span[%d] Status.Code = %v, want codes.Error", i, sp.Status().Code)
		}
		attrs := make(map[string]string, len(sp.Attributes()))
		for _, kv := range sp.Attributes() {
			attrs[string(kv.Key)] = kv.Value.String()
		}
		if attrs["apperr.code"] != wantCodes[i] || attrs["apperr.kind"] != wantKinds[i] {
			t.Fatalf("span[%d] apperr = (%q, %q), want (%q, %q) (attrs=%v)", i, attrs["apperr.code"], attrs["apperr.kind"], wantCodes[i], wantKinds[i], attrs)
		}
		var sawException, sawFlag bool
		for _, ev := range sp.Events() {
			switch ev.Name {
			case "exception":
				sawException = true
			case "feature_flag.evaluation":
				for _, kv := range ev.Attributes {
					if string(kv.Key) == "feature_flag.key" && kv.Value.AsString() == wantFlags[i] {
						sawFlag = true
					}
				}
			}
		}
		if !sawFlag {
			t.Fatalf("span[%d] missing feature_flag.evaluation event (events=%+v)", i, sp.Events())
		}
		if i == 1 && !sawException {
			t.Fatalf("stream span missing exception event from span.RecordError (events=%+v)", sp.Events())
		}
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}
	var sawRPCCallDuration bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "rpc.server.call.duration" {
				sawRPCCallDuration = true
			}
		}
	}
	if !sawRPCCallDuration {
		t.Fatal("expected otelconnect to record rpc.server.call.duration metric")
	}
}
