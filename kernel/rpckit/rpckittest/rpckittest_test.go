package rpckittest_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/wrapperspb"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type spyTB struct {
	testing.TB
	failed atomic.Bool
	msg    string
}

func (s *spyTB) Helper() {}

func (s *spyTB) Fatalf(format string, args ...any) {
	s.failed.Store(true)
	s.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func runExpectFail(t *testing.T, fn func(tb testing.TB)) string {
	t.Helper()
	spy := &spyTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(spy)
	}()
	<-done
	if !spy.failed.Load() {
		t.Fatal("expected helper assertion to fail, but it succeeded")
	}
	return spy.msg
}

func mountEchoHandlers(
	reg *rpckit.ServiceRegistrar,
	router *httpkit.Router,
	sd protoreflect.ServiceDescriptor,
	handler func(context.Context, *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error),
) string {
	prefix := "/" + string(sd.FullName()) + "/"
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		subMux := http.NewServeMux()
		methods := sd.Methods()
		for i := range methods.Len() {
			proc := prefix + string(methods.Get(i).Name())
			subMux.Handle(proc, connect.NewUnaryHandler(proc, handler, opts...))
		}
		return prefix, subMux
	})
	return prefix
}

func TestNewEdgeServerHeaderAuthAndStaticAuth(t *testing.T) {
	t.Parallel()

	const permRead authctx.Permission = "resource:read"
	sd := rpckittest.BuildServiceDescriptor(t, rpckittest.ServiceSpec{
		Auth: &commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
		Methods: []rpckittest.MethodSpec{
			{
				Name: "PublicPing",
				Auth: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
			},
			{
				Name: "TeamEcho",
				Auth: &commonv1.MethodAuthRule{
					Auth:         commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED,
					Scope:        commonv1.AuthScope_AUTH_SCOPE_TEAM,
					AllowMachine: true,
					Permission:   string(permRead),
				},
			},
		},
	})

	echoFn := func(ctx context.Context, req *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
		if req.Msg.GetValue() == "conflict" {
			return nil, apperr.New(apperr.KindConflict, "demo.conflict", "duplicate item")
		}
		actor := "anon"
		if ac, ok := authctx.FromContext(ctx); ok {
			actor = ac.ActorID.String()
		}
		return connect.NewResponse(wrapperspb.String(actor + ":" + req.Msg.GetValue())), nil
	}

	actorID := uuid.NewV7()
	teamID := uuid.NewV7()
	principals := map[string]authctx.AuthContext{
		"ok-token": {
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			TeamID:         teamID,
			Permissions:    []authctx.Permission{permRead},
		},
		"noperm-token": {
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			TeamID:         teamID,
			Permissions:    []authctx.Permission{"other:read"},
		},
	}

	var prefix string
	srv := rpckittest.NewEdgeServer(
		t,
		func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
			prefix = mountEchoHandlers(reg, router, sd, echoFn)
		},
		rpckittest.WithHeaderAuth("X-Test-Auth", principals),
	)

	// Mutating caller's map after server construction must not affect registered principals.
	delete(principals, "ok-token")

	pubCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL()+prefix+"PublicPing")
	teamCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL()+prefix+"TeamEcho")

	// Public procedure works anonymously and with an unrecognized header value.
	pubResp, err := pubCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("hi")))
	if got := rpckittest.Must(t, pubResp, err).GetValue(); got != "anon:hi" {
		t.Fatalf("PublicPing anonymous = %q, want anon:hi", got)
	}
	unknownPubReq := connect.NewRequest(wrapperspb.String("guest"))
	unknownPubReq.Header().Set("X-Test-Auth", "unknown-token")
	pubResp, err = pubCli.CallUnary(t.Context(), unknownPubReq)
	if got := rpckittest.Must(t, pubResp, err).GetValue(); got != "anon:guest" {
		t.Fatalf("PublicPing unknown header = %q, want anon:guest", got)
	}

	// Missing or unknown header fails closed on authenticated procedure.
	_, err = teamCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("denied")))
	rpckittest.RequireCode(t, err, connect.CodeUnauthenticated, authctx.CodeUnauthenticated)

	unknownTeamReq := connect.NewRequest(wrapperspb.String("denied"))
	unknownTeamReq.Header().Set("X-Test-Auth", "unknown-token")
	_, err = teamCli.CallUnary(t.Context(), unknownTeamReq)
	rpckittest.RequireCode(t, err, connect.CodeUnauthenticated, authctx.CodeUnauthenticated)

	// Missing permission fails closed with CodePermissionDenied + auth.forbidden.
	noPermReq := connect.NewRequest(wrapperspb.String("denied"))
	noPermReq.Header().Set("X-Test-Auth", "noperm-token")
	_, err = teamCli.CallUnary(t.Context(), noPermReq)
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, authctx.CodeForbidden)

	// Authorized call succeeds and structured apperr errors propagate ErrorDetail.
	okReq := connect.NewRequest(wrapperspb.String("hello"))
	okReq.Header().Set("X-Test-Auth", "ok-token")
	teamResp, err := teamCli.CallUnary(t.Context(), okReq)
	if got := rpckittest.Must(t, teamResp, err).GetValue(); got != actorID.String()+":hello" {
		t.Fatalf("TeamEcho authorized = %q, want %s:hello", got, actorID)
	}

	conflictReq := connect.NewRequest(wrapperspb.String("conflict"))
	conflictReq.Header().Set("X-Test-Auth", "ok-token")
	_, err = teamCli.CallUnary(t.Context(), conflictReq)
	rpckittest.RequireCode(t, err, connect.CodeAlreadyExists, "demo.conflict")

	// Standalone HeaderAuth defaults empty header to Authorization.
	defaultAuth := rpckittest.HeaderAuth("", map[string]authctx.AuthContext{
		"Bearer default-tok": {
			Plane:   authctx.PlaneCustomer,
			ActorID: actorID,
		},
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.test", http.NoBody)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set(httpkit.HeaderAuthorization, "Bearer default-tok")
	gotAC, err := defaultAuth.Authenticate(req)
	if err != nil || gotAC.Plane != authctx.PlaneCustomer || gotAC.ActorID != actorID {
		t.Fatalf("default HeaderAuth = (%+v, %v), want customer actor %s", gotAC, err, actorID)
	}
	anonAC, err := defaultAuth.Authenticate(nil)
	if err != nil || anonAC.Plane != authctx.PlaneAnonymous {
		t.Fatalf("HeaderAuth(nil) = (%+v, %v), want anonymous", anonAC, err)
	}

	// WithStaticAuth authenticates every request without headers.
	staticSrv := rpckittest.NewEdgeServer(
		t,
		func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
			mountEchoHandlers(reg, router, sd, echoFn)
		},
		rpckittest.WithStaticAuth(authctx.AuthContext{
			Plane:          authctx.PlaneCustomer,
			CredentialKind: authctx.CredentialSession,
			ActorID:        actorID,
			TeamID:         teamID,
			Permissions:    []authctx.Permission{permRead},
		}),
	)
	staticCli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](staticSrv.Client(), staticSrv.URL()+prefix+"TeamEcho")
	staticResp, err := staticCli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("static")))
	if got := rpckittest.Must(t, staticResp, err).GetValue(); got != actorID.String()+":static" {
		t.Fatalf("WithStaticAuth TeamEcho = %q, want %s:static", got, actorID)
	}
}

func TestNewEdgeServerPlaneTLSConfigLoggerAndInterceptors(t *testing.T) {
	t.Parallel()

	sd := rpckittest.BuildServiceDescriptor(t, rpckittest.ServiceSpec{
		Package: "demo.admin.v1",
		Name:    "AdminEchoService",
		Auth:    &commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_STAFF},
		Methods: []rpckittest.MethodSpec{
			{
				Name: "Inspect",
				Auth: &commonv1.MethodAuthRule{
					Auth:       commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED,
					Permission: string(authctx.StaffReadOnly),
				},
			},
		},
	})

	var interceptorHits atomic.Int32
	markerInterceptor := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			interceptorHits.Add(1)
			resp, err := next(ctx, req)
			if resp != nil {
				resp.Header().Set("X-Test-Interceptor", "hit")
			}
			return resp, err
		}
	})

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	edgeCfg := httpkit.DefaultEdgeConfig()
	edgeCfg.TrustedOrigins = []string{"https://app.example.test"}

	var prefix string
	srv := rpckittest.NewEdgeServer(
		t,
		func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
			prefix = mountEchoHandlers(reg, router, sd, func(_ context.Context, req *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				return connect.NewResponse(wrapperspb.String("staff:" + req.Msg.GetValue())), nil
			})
		},
		rpckittest.WithPlane(commonv1.Plane_PLANE_STAFF),
		rpckittest.WithStaticAuth(authctx.AuthContext{
			Plane:       authctx.PlaneStaff,
			ActorID:     uuid.NewV7(),
			StaffRole:   "READONLY",
			Permissions: []authctx.Permission{authctx.StaffReadOnly},
		}),
		rpckittest.WithEdgeConfig(edgeCfg),
		rpckittest.WithLogger(logger),
		rpckittest.WithInterceptors(markerInterceptor),
		rpckittest.WithTLS(),
	)

	if !strings.HasPrefix(srv.URL(), "https://") {
		t.Fatalf("TLS EdgeServer URL = %q, want https:// prefix", srv.URL())
	}
	if srv.Registrar.Plane() != commonv1.Plane_PLANE_STAFF {
		t.Fatalf("Registrar.Plane() = %v, want PLANE_STAFF", srv.Registrar.Plane())
	}

	cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL()+prefix+"Inspect")
	req := connect.NewRequest(wrapperspb.String("check"))
	req.Header().Set(httpkit.HeaderOrigin, "https://app.example.test")
	resp, err := cli.CallUnary(t.Context(), req)
	got := rpckittest.Must(t, resp, err)
	if got.GetValue() != "staff:check" {
		t.Fatalf("Inspect = %q, want staff:check", got.GetValue())
	}
	if resp.Header().Get("X-Test-Interceptor") != "hit" || interceptorHits.Load() != 1 {
		t.Fatalf("expected custom interceptor to run once, hits=%d header=%q", interceptorHits.Load(), resp.Header().Get("X-Test-Interceptor"))
	}
	if resp.Header().Get("Access-Control-Allow-Origin") != "https://app.example.test" {
		t.Fatalf("expected CORS header from WithEdgeConfig, got %q", resp.Header().Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(logBuf.String(), "AdminEchoService/Inspect") {
		t.Fatalf("expected WideEvent log entry from WithLogger, got: %s", logBuf.String())
	}
}

func TestNewEdgeServerWithoutAnnotationCheckFailsClosedAtRuntime(t *testing.T) {
	t.Parallel()

	sd := rpckittest.BuildServiceDescriptor(t, rpckittest.ServiceSpec{
		Name: "UnannotatedService",
		Auth: &commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
		Methods: []rpckittest.MethodSpec{
			{Name: "MissingAuth", Auth: nil},
		},
	})

	if msg := runExpectFail(t, func(tb testing.TB) {
		tb.Helper()
		rpckittest.NewEdgeServer(tb, func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
			mountEchoHandlers(reg, router, sd, func(_ context.Context, _ *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				return connect.NewResponse(wrapperspb.String("never")), nil
			})
		})
	}); !strings.Contains(msg, "service annotations invalid") {
		t.Fatalf("expected annotation check failure, got %q", msg)
	}

	var prefix string
	var executed atomic.Bool
	srv := rpckittest.NewEdgeServer(
		t,
		func(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
			prefix = mountEchoHandlers(reg, router, sd, func(_ context.Context, _ *connect.Request[wrapperspb.StringValue]) (*connect.Response[wrapperspb.StringValue], error) {
				executed.Store(true)
				return connect.NewResponse(wrapperspb.String("never")), nil
			})
		},
		rpckittest.WithoutAnnotationCheck(),
	)

	if srv.Registrar.ValidateAllAnnotated() == nil {
		t.Fatal("expected ValidateAllAnnotated to report missing method_auth")
	}

	cli := connect.NewClient[wrapperspb.StringValue, wrapperspb.StringValue](srv.Client(), srv.URL()+prefix+"MissingAuth")
	_, err := cli.CallUnary(t.Context(), connect.NewRequest(wrapperspb.String("probe")))
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "rpc.unannotated_procedure")
	if executed.Load() {
		t.Fatal("unannotated handler body must not execute")
	}
}

func TestRequireCodeAndMustFailureCases(t *testing.T) {
	t.Parallel()

	ce := connect.NewError(connect.CodeNotFound, errors.New("missing"))
	detail, err := connect.NewErrorDetail(&commonv1.ErrorDetail{Code: "demo.not_found"})
	if err != nil {
		t.Fatalf("connect.NewErrorDetail: %v", err)
	}
	ce.AddDetail(detail)
	wrapped := fmt.Errorf("rpc call: %w", ce)

	// Happy paths.
	rpckittest.RequireCode(t, wrapped, connect.CodeNotFound, "")
	rpckittest.RequireCode(t, wrapped, connect.CodeNotFound, "demo.not_found")
	gotMsg := rpckittest.Must(t, connect.NewResponse(wrapperspb.String("ok")), nil)
	if gotMsg.GetValue() != "ok" {
		t.Fatalf("Must = %q, want ok", gotMsg.GetValue())
	}

	// Failure paths for RequireCode.
	requireCodeFailures := []struct {
		name           string
		err            error
		wantCode       connect.Code
		wantDetailCode string
		wantSubstr     string
	}{
		{
			name:       "nil_error",
			err:        nil,
			wantCode:   connect.CodeNotFound,
			wantSubstr: "got nil",
		},
		{
			name:       "non_connect_error",
			err:        errors.New("plain"),
			wantCode:   connect.CodeUnknown,
			wantSubstr: "expected *connect.Error",
		},
		{
			name:       "wrong_code",
			err:        ce,
			wantCode:   connect.CodePermissionDenied,
			wantSubstr: "connect code = not_found, want permission_denied",
		},
		{
			name:           "wrong_detail_code",
			err:            ce,
			wantCode:       connect.CodeNotFound,
			wantDetailCode: "demo.other",
			wantSubstr:     `want "demo.other"`,
		},
		{
			name:           "missing_detail",
			err:            connect.NewError(connect.CodeInvalidArgument, errors.New("bad")),
			wantCode:       connect.CodeInvalidArgument,
			wantDetailCode: "demo.invalid",
			wantSubstr:     "present=false",
		},
	}
	for _, tc := range requireCodeFailures {
		msg := runExpectFail(t, func(tb testing.TB) {
			tb.Helper()
			rpckittest.RequireCode(tb, tc.err, tc.wantCode, tc.wantDetailCode)
		})
		if !strings.Contains(msg, tc.wantSubstr) {
			t.Fatalf("%s: failure message = %q, want substring %q", tc.name, msg, tc.wantSubstr)
		}
	}

	// Failure paths for Must.
	mustFailures := []struct {
		name       string
		resp       *connect.Response[wrapperspb.StringValue]
		err        error
		wantSubstr string
	}{
		{
			name:       "non_nil_error",
			resp:       nil,
			err:        ce,
			wantSubstr: "unexpected RPC error",
		},
		{
			name:       "nil_response",
			resp:       nil,
			err:        nil,
			wantSubstr: "unexpected nil Connect response",
		},
	}
	for _, tc := range mustFailures {
		msg := runExpectFail(t, func(tb testing.TB) {
			tb.Helper()
			rpckittest.Must(tb, tc.resp, tc.err)
		})
		if !strings.Contains(msg, tc.wantSubstr) {
			t.Fatalf("%s: failure message = %q, want substring %q", tc.name, msg, tc.wantSubstr)
		}
	}
}

func TestBuildServiceDescriptorAndBuildFileDescriptor(t *testing.T) {
	t.Parallel()

	defaultSD := rpckittest.BuildServiceDescriptor(t, rpckittest.ServiceSpec{
		Methods: []rpckittest.MethodSpec{
			{Name: "Ping"},
		},
	})
	if got := string(defaultSD.FullName()); got != "demo.v1.EchoService" {
		t.Fatalf("default FullName = %q, want demo.v1.EchoService", got)
	}
	if proto.HasExtension(defaultSD.Options(), commonv1.E_ServiceAuth) {
		t.Fatal("expected nil ServiceSpec.Auth to omit service_auth extension")
	}
	if proto.HasExtension(defaultSD.Methods().Get(0).Options(), commonv1.E_MethodAuth) {
		t.Fatal("expected nil MethodSpec.Auth to omit method_auth extension")
	}

	fd := rpckittest.BuildFileDescriptor(
		t,
		"demo.multi.v1",
		rpckittest.ServiceSpec{
			Name: "AlphaService",
			Auth: &commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_CUSTOMER},
			Methods: []rpckittest.MethodSpec{
				{
					Name:            "Stream",
					Auth:            &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC},
					ClientStreaming: true,
					ServerStreaming: true,
				},
			},
		},
		rpckittest.ServiceSpec{
			Name: "BetaService",
			Auth: &commonv1.ServiceAuthRule{Plane: commonv1.Plane_PLANE_INTERNAL},
			Methods: []rpckittest.MethodSpec{
				{
					Name: "Sync",
					Auth: &commonv1.MethodAuthRule{Auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED},
				},
			},
		},
	)
	if fd.Services().Len() != 2 {
		t.Fatalf("Services().Len() = %d, want 2", fd.Services().Len())
	}
	alphaStream := fd.Services().ByName("AlphaService").Methods().ByName("Stream")
	if !alphaStream.IsStreamingClient() || !alphaStream.IsStreamingServer() {
		t.Fatalf("expected bidi streaming flags on Stream, got client=%v server=%v", alphaStream.IsStreamingClient(), alphaStream.IsStreamingServer())
	}
	betaSvc := fd.Services().ByName("BetaService")
	betaAuth, ok := proto.GetExtension(betaSvc.Options(), commonv1.E_ServiceAuth).(*commonv1.ServiceAuthRule)
	if !ok || betaAuth.GetPlane() != commonv1.Plane_PLANE_INTERNAL {
		t.Fatalf("unexpected BetaService service_auth: %+v (ok=%v)", betaAuth, ok)
	}

	emptyPkgFD := rpckittest.BuildFileDescriptor(t, "")
	if emptyPkgFD.Package() != "" {
		t.Fatalf("empty pkg FileDescriptor.Package() = %q, want empty", emptyPkgFD.Package())
	}

	unnamedFD := rpckittest.BuildFileDescriptor(t, "demo.v1", rpckittest.ServiceSpec{}, rpckittest.ServiceSpec{})
	if unnamedFD.Services().Len() != 2 ||
		unnamedFD.Services().Get(0).Name() != "EchoService" ||
		unnamedFD.Services().Get(1).Name() != "EchoService2" {
		t.Fatalf("unexpected unnamed services: %d (%q, %q)",
			unnamedFD.Services().Len(),
			unnamedFD.Services().Get(0).Name(),
			unnamedFD.Services().Get(1).Name(),
		)
	}

	if msg := runExpectFail(t, func(tb testing.TB) {
		tb.Helper()
		rpckittest.BuildServiceDescriptor(tb, rpckittest.ServiceSpec{
			Methods: []rpckittest.MethodSpec{{Name: ""}},
		})
	}); !strings.Contains(msg, "method name must not be empty") {
		t.Fatalf("unexpected empty method name failure: %q", msg)
	}
}
